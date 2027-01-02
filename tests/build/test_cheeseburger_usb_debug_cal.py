from __future__ import annotations

import base64
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
LOG_SCRIPT = ROOT / "scripts/unixnu/log.py"
SPEC = importlib.util.spec_from_file_location("uxlog_r278", LOG_SCRIPT)
uxlog = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = uxlog
SPEC.loader.exec_module(uxlog)


def find_compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    for name in ("clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            return [found]
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local.is_file():
        return [str(local), "c++"]
    found = shutil.which("zig")
    return [found, "c++"] if found else None


def make_envelope(nonce: int = 0x27800000000000A1, bad_outer_crc: bool = False) -> bytes:
    env = bytearray(472)
    struct.pack_into("<QIIQ", env, 0, 0x314C4143444E5555, 1, 472, nonce)
    struct.pack_into("<I", env, 24, 2)  # copied
    struct.pack_into("<I", env, 32, 1)  # Darwin copied
    struct.pack_into("<IIII", env, 48, 0x36373252, 2, 1, 1)  # magic/version/completed/pass
    inner = zlib.crc32(env[48:464]) & 0xFFFFFFFF
    struct.pack_into("<Q", env, 40, inner)
    outer = zlib.crc32(env[:464]) & 0xFFFFFFFF
    struct.pack_into("<Q", env, 464, outer ^ (1 if bad_outer_crc else 0))
    return bytes(env)


def make_payload(status: int, failure: int = 0, nonce: int = 0,
                 envelope: bytes = b"") -> bytes:
    record_crc = struct.unpack_from("<Q", envelope, 40)[0] if len(envelope) == 472 else 0
    envelope_crc = struct.unpack_from("<Q", envelope, 464)[0] if len(envelope) == 472 else 0
    return (struct.pack("<4sHHHHQII", b"DCAL", 1, status, len(envelope), failure,
                        nonce, record_crc & 0xFFFFFFFF, envelope_crc & 0xFFFFFFFF)
            + envelope)


class UsbDebugCalibrationTests(unittest.TestCase):
    compiler: list[str] | None = None

    @classmethod
    def setUpClass(cls):
        cls.compiler = find_compiler()

    def require_compiler(self):
        if self.compiler is None:
            self.skipTest("host C++ compiler unavailable")

    def test_compact_first_frame_core(self):
        self.require_compiler()
        source = ROOT / "tests/macos/cheeseburger_usb_debug_cal_core.cpp"
        with tempfile.TemporaryDirectory(prefix="r278-core-") as td:
            tmp = Path(td)
            for kind, extra in (("normal", []), ("asan_ubsan", [
                    "-O1", "-g", "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer"])):
                exe = tmp / f"core-{kind}"
                cmd = [*self.compiler, "-std=c++17", "-Wall", "-Wextra",
                       "-Werror", *extra,
                       "-I", str(ROOT / "drivers/CheeseburgerUsb"),
                       "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                       str(source), "-o", str(exe)]
                cp = subprocess.run(cmd, cwd=ROOT, capture_output=True,
                                    text=True, timeout=120)
                self.assertEqual(cp.returncode, 0, cp.stderr)
                rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True,
                                    text=True, timeout=60)
                self.assertEqual(rp.returncode, 0, rp.stderr)
                self.assertIn("complete record is first", rp.stdout)
                self.assertIn("short-window offer", rp.stdout)
                self.assertIn("ordinary mode never emits", rp.stdout)

    def test_uxnl1_raw_and_printable_decoding(self):
        envelope = make_envelope()
        payload = make_payload(0, 0, 0x27800000000000A1, envelope)
        record = {"type": uxlog.FRAME_TYPE_DEBUG_CAL, "flags": 1,
                  "boot_id": 0x12345678, "sequence": 1, "dropped_bytes": 0,
                  "payload": payload}
        raw = uxlog.pack_usb_frame(record)
        decoded = list(uxlog.UsbStreamDecoder().feed(raw))
        self.assertEqual(len(decoded), 1)
        fields = uxlog.debug_cal_record_fields(decoded[0]["payload"])
        self.assertTrue(fields["valid"], fields)
        self.assertEqual(fields["status"], "complete")
        self.assertEqual(fields["envelope"], envelope)
        text = uxlog.payload_text(decoded[0]).decode("ascii")
        self.assertIn("CB-DCALX v=1 status=complete", text)
        self.assertIn("valid=1", text)
        marker = "env_b64="
        encoded = text.split(marker, 1)[1].strip()
        self.assertEqual(base64.b64decode(encoded), envelope)
        self.assertEqual(uxlog.decode_records(decoded), text.encode("ascii"))

    def test_missing_invalid_and_truncated_markers(self):
        absent = make_payload(1)
        fields = uxlog.debug_cal_record_fields(absent)
        self.assertEqual(fields["status"], "absent")
        self.assertFalse(fields["valid"])
        invalid = make_payload(2, 0x8002)
        rendered = uxlog.payload_text({"type": 4, "payload": invalid}).decode("ascii")
        self.assertIn("status=invalid", rendered)
        self.assertIn("failure=32770", rendered)
        bad = make_envelope(bad_outer_crc=True)
        bad_fields = uxlog.debug_cal_record_fields(make_payload(0, 0, 0x27800000000000A1, bad))
        self.assertFalse(bad_fields["valid"])
        self.assertEqual(bad_fields["error"], "envelope_validation_mismatch")
        truncated = make_payload(0, 0, 0x27800000000000A1, make_envelope()[:-1])
        self.assertFalse(uxlog.debug_cal_record_fields(truncated)["valid"])

    def test_native_priority_wiring(self):
        usb_log = (ROOT / "drivers/CheeseburgerUsb/NativeCheeseburgerUsbLog.cpp").read_text()
        reader = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmDebugCal.h").read_text()
        self.assertIn("RpmEbsBootArgIsOne(PE_boot_args(),\"cb-dbgcal\")", usb_log)
        build = usb_log.index("CheeseburgerUsbDebugCalBuildNext")
        status = usb_log.index("buildStatusFrame(nowUs,now)", build)
        self.assertLess(build, status)
        self.assertIn("if(debugCalResult<0)return 0;", usb_log)
        offer = reader.index("ml_usb_console_debug_cal_offer")
        thread = reader.index("kernel_thread_start(reportThread", offer)
        self.assertLess(offer, thread)
        self.assertIn("ml_usb_console_debug_cal_offer(", usb_log)


if __name__ == "__main__":
    unittest.main()
