from __future__ import annotations

import base64
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "unixnu"))
import cheeseburger_rpm_r297_bundle as bundle  # noqa: E402
import log as uxlog  # noqa: E402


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


class UsbLogDropCoreTests(unittest.TestCase):
    compiler: list[str] | None = None

    @classmethod
    def setUpClass(cls):
        cls.compiler = find_compiler()

    def require_compiler(self):
        if self.compiler is None:
            self.skipTest("host C++ compiler unavailable")

    def test_source_isolated_ring_marker_lock_and_saturation(self):
        self.require_compiler()
        source = ROOT / "tests/macos/cheeseburger_usb_log_drop_core.cpp"
        with tempfile.TemporaryDirectory(prefix="r2102-drop-") as td:
            tmp = Path(td)
            for kind, extra in (
                ("normal", []),
                ("asan_ubsan", [
                    "-O1", "-g", "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer",
                ]),
            ):
                exe = tmp / f"drop-{kind}"
                cmd = [
                    *self.compiler, "-std=c++17", "-Wall", "-Wextra",
                    "-Werror", *extra,
                    "-I", str(ROOT / "drivers/CheeseburgerUsb"),
                    "-I", str(ROOT / "kits/UniXNULog"),
                    str(source), "-o", str(exe),
                ]
                cp = subprocess.run(cmd, cwd=ROOT, capture_output=True,
                                    text=True, timeout=120)
                self.assertEqual(cp.returncode, 0, cp.stderr)
                rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True,
                                    text=True, timeout=60)
                self.assertEqual(rp.returncode, 0, rp.stderr)
                self.assertIn("first changed header is R2102DROP marker: ok", rp.stdout)
                self.assertIn("ring/marker/lock isolated and mixed: ok", rp.stdout)
                self.assertIn("saturation and header clamp: ok", rp.stdout)
                self.assertIn("reconnect baseline and bounded formatting: ok", rp.stdout)

    def test_native_producer_uses_one_reported_total_and_preempts_changed_header(self):
        source = (ROOT / "drivers/CheeseburgerUsb/NativeCheeseburgerUsbLog.cpp").read_text()
        self.assertIn('#include "CheeseburgerUsbLogDrop.h"', source)
        self.assertIn("volatile uint64_t markerDrops;", source)
        self.assertIn("volatile uint64_t ringLockWriterDrops;", source)
        self.assertIn("volatile uint64_t ringLockDrainerDrops;", source)
        self.assertIn("volatile uint64_t ringLockUnknownDrops;", source)
        self.assertIn("volatile uint64_t markerLockWriterDrops;", source)
        self.assertIn("volatile uint64_t markerLockDrainerDrops;", source)
        self.assertIn("volatile uint64_t markerLockUnknownDrops;", source)
        self.assertIn("CheeseburgerUsbLogDropReportState dropReportState;", source)
        self.assertIn("CheeseburgerUsbLogDropCounterAdd(&markerDrops,markers[markerHead].length)", source)
        self.assertIn("accountMarkerLockFailure(observed,n)", source)
        self.assertIn("accountRingLockFailure(observed,n)", source)
        self.assertIn("CheeseburgerUsbLogLockHeldClass(observed)", source)
        self.assertNotIn("CheeseburgerUsbLogDropCounterAdd(&markerLockDrops,n)", source)
        self.assertNotIn("CheeseburgerUsbLogDropCounterAdd(&ringLockDrops,n)", source)
        self.assertNotIn("ring.dropped_bytes+=markers", source)
        self.assertNotIn("volatile uint64_t lockDrops;", source)
        self.assertNotIn("ring.dropped_bytes+__atomic_load_n(&ringLockDrops", source)
        self.assertNotIn("dropped+=ring.dropped_bytes", source)
        self.assertIn('p=appendText(p," rdrop=");p=appendU64(p,ds.ring_bytes);', source)
        self.assertIn('p=appendText(p," mdrop=");p=appendU64(p,ds.marker_bytes);', source)
        self.assertIn('p=appendText(p," ldrop=");p=appendU64(p,ds.lock_bytes);', source)
        self.assertIn('p=appendText(p," dtotal=");p=appendU64(p,ds.total_bytes);', source)
        for field in ("rlw", "rld", "rlu", "mlw", "mld", "mlu"):
            self.assertIn(f'p=appendText(p," {field}=");p=appendU64(p,ds.', source)
        self.assertEqual(source.count("CheeseburgerUsbLogDropHeaderDropped(&dropReportState)"), 6)
        debug_cal = source.index("CheeseburgerUsbDebugCalBuildNext")
        drop_report = source.index("if(buildDropDiagnosticFrame(nowUs))", debug_cal)
        rpm_bundle = source.index("CheeseburgerUsbRpmBundleSelect", drop_report)
        rpm_tail = source.index("CheeseburgerUsbRpmTailSelect", rpm_bundle)
        status_poll = source.index("++pollCount", rpm_tail)
        self.assertLess(debug_cal, drop_report)
        self.assertLess(drop_report, rpm_bundle)
        self.assertLess(rpm_bundle, rpm_tail)
        self.assertLess(rpm_tail, status_poll)
        self.assertIn("CheeseburgerUsbLogDropAcceptReport(&dropReportState,&now,session)", source)
        self.assertEqual(
            source.count("CheeseburgerUsbLogDropSampleClassified(&ring.dropped_bytes,&markerDrops,"),
            2,
        )
        self.assertEqual(
            source.count("&ringLockWriterDrops,&ringLockDrainerDrops,&ringLockUnknownDrops,"),
            2,
        )
        self.assertEqual(
            source.count("&markerLockWriterDrops,&markerLockDrainerDrops,&markerLockUnknownDrops,"),
            2,
        )

    def test_nonblocking_split_locks_stress_and_fault_accounting(self):
        self.require_compiler()
        source = ROOT / "tests/macos/cheeseburger_usb_log_lock_stress.cpp"
        with tempfile.TemporaryDirectory(prefix="r2103-lock-") as td:
            tmp = Path(td)
            for kind, extra in (
                ("normal", []),
                ("asan_ubsan", [
                    "-O1", "-g", "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer",
                ]),
            ):
                exe = tmp / f"lock-stress-{kind}"
                cmd = [
                    *self.compiler, "-std=c++17", "-O1", "-Wall", "-Wextra",
                    "-Werror", "-pthread", *extra,
                    "-I", str(ROOT / "drivers/CheeseburgerUsb"),
                    "-I", str(ROOT / "kits/UniXNULog"),
                    str(source), "-o", str(exe),
                ]
                cp = subprocess.run(cmd, cwd=ROOT, capture_output=True,
                                    text=True, timeout=120)
                self.assertEqual(cp.returncode, 0, cp.stderr)
                rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True,
                                    text=True, timeout=120)
                self.assertEqual(rp.returncode, 0, rp.stderr)
                self.assertIn("lock reentry and fault injection: ok", rp.stdout)
                self.assertIn("split ring/marker locks independent: ok", rp.stdout)
                self.assertIn("concurrent attempts accounted without silent loss: ok", rp.stdout)
                self.assertIn("consumer order unique and checksum-valid: ok", rp.stdout)
                self.assertIn("split lock failure accounting and mixed totals: ok", rp.stdout)

    def test_native_uses_role_nonblocking_locks_and_shortens_ring_critical_section(self):
        source = (ROOT / "drivers/CheeseburgerUsb/NativeCheeseburgerUsbLog.cpp").read_text()
        self.assertIn('#include "CheeseburgerUsbLogLock.h"', source)
        self.assertIn("CheeseburgerUsbLogLock ringLock;", source)
        self.assertIn("CheeseburgerUsbLogLock markerLock;", source)
        self.assertIn("CheeseburgerUsbLogLockTryRole(", source)
        self.assertIn("CHEESEBURGER_USB_LOG_LOCK_WRITER", source)
        self.assertIn("CHEESEBURGER_USB_LOG_LOCK_DRAINER", source)
        self.assertIn("CheeseburgerUsbLogLockReleaseRole(", source)
        self.assertNotIn("CheeseburgerUsbLogLockTry(&ringLock)", source)
        self.assertNotIn("CheeseburgerUsbLogLockRelease(&ringLock)", source)
        self.assertNotIn("__atomic_exchange_n(&ringLock", source)
        self.assertNotIn("volatile uint32_t ringLock", source)
        queue_marker = source.index("void queueMarkerLocked")
        queue_end = source.index("void buildCpuSummary", queue_marker)
        queue_body = source[queue_marker:queue_end]
        self.assertIn("lockMarkerWriter(&observed)", queue_body)
        self.assertIn("accountMarkerLockFailure(observed,n)", queue_body)
        self.assertIn("unlockMarkerWriter()", queue_body)
        self.assertNotIn("lockRing", queue_body)
        pop_marker = source.index("bool popMarker")
        pop_end = source.index("bool buildStatusFrame", pop_marker)
        pop_body = source[pop_marker:pop_end]
        self.assertIn("lockMarkerDrainer()", pop_body)
        self.assertIn("unlockMarkerDrainer()", pop_body)
        self.assertNotIn("lockRing", pop_body)
        build_log = source.index("bool buildLogFrame")
        lock_at = source.index("if(!lockRingDrainer())", build_log)
        prefix_body = source[build_log:lock_at]
        self.assertIn('appendText(p,"tx=")', prefix_body)
        self.assertIn("appendU64(p,nowUs)", prefix_body)
        encode_at = source.index("const uint32_t dropped", lock_at)
        critical = source[lock_at:encode_at]
        self.assertNotIn('appendText(p,"tx=")', critical)
        self.assertIn("UNIXNU_LOG_DRAIN_CHUNK_BYTES", critical)
        self.assertIn("unlockRingDrainer()", critical)
        kprintf = source.index("void unixnu_log_capture_kprintf")
        kprintf_end = source.index("void unixnu_log_cpu_tick", kprintf)
        kprintf_body = source[kprintf:kprintf_end]
        self.assertIn("lockRingWriter(&observed)", kprintf_body)
        self.assertIn("accountRingLockFailure(observed,n)", kprintf_body)
        self.assertIn("unlockRingWriter()", kprintf_body)
        self.assertNotIn("lockMarker", kprintf_body)
    def test_strict_losslessness_rejects_first_changed_header_even_with_source_marker(self):
        boot = 0x020E87CA
        marker = (
            "t=123456789 R2102DROP v=1 sess=9 boot=0x020e87ca cause=4 "
            "hdr=58 ring=0 marker=0 lock=58 total=58 dr=0 dm=0 dl=58 dt=58\n"
        ).encode("ascii")
        rows = [
            {"boot_id": boot, "sequence": 1, "dropped_bytes": 0,
             "flags": uxlog.FLAG_INCREMENTAL, "type": uxlog.FRAME_TYPE_STATUS,
             "payload_b64": base64.b64encode(b"HB=1 stage=18\n").decode("ascii"),
             "source": "synthetic-test"},
            {"boot_id": boot, "sequence": 2, "dropped_bytes": 58,
             "flags": uxlog.FLAG_INCREMENTAL, "type": uxlog.FRAME_TYPE_MARKER,
             "payload_b64": base64.b64encode(marker).decode("ascii"),
             "source": "synthetic-test"},
            {"boot_id": boot, "sequence": 3, "dropped_bytes": 58,
             "flags": uxlog.FLAG_INCREMENTAL, "type": uxlog.FRAME_TYPE_STATUS,
             "payload_b64": base64.b64encode(b"HB=2 stage=18\n").decode("ascii"),
             "source": "synthetic-test"},
        ]
        with tempfile.TemporaryDirectory(prefix="r2102-loss-") as td:
            tmp = Path(td)
            jsonl = tmp / "com.jsonl"
            raw = tmp / "com.raw"
            jsonl.write_text("".join(json.dumps(row) + "\n" for row in rows))
            wire = []
            for row in rows:
                item = dict(row)
                item["payload"] = base64.b64decode(row["payload_b64"])
                wire.append(uxlog.pack_usb_frame(item))
            raw.write_bytes(b"".join(wire))
            result = bundle.parse_jsonl(jsonl, raw)
        self.assertTrue(result["raw_verified"])
        self.assertTrue(result["window_contiguous"])
        self.assertFalse(result["capture_window_lossless"])
        self.assertFalse(result["raw_capture_lossless"])
        self.assertEqual(len(result["dropped_changes"]), 1)
        change = result["dropped_changes"][0]
        self.assertEqual((change["after"], change["next"], change["from"], change["to"]),
                         (1, 2, 0, 58))
        changed_row = rows[change["next"] - 1]
        self.assertEqual(changed_row["type"], uxlog.FRAME_TYPE_MARKER)
        self.assertIn("R2102DROP", base64.b64decode(changed_row["payload_b64"]).decode("ascii"))

    def test_eight_byte_partial_header_matches_r2101_stop_and_is_not_raw_verified(self):
        partial = bytes.fromhex("55 58 4e 4c 01 00 20 00")
        decoder = uxlog.UsbStreamDecoder()
        self.assertEqual(list(decoder.feed(partial)), [])
        self.assertEqual(bytes(decoder.buffer), partial)
        self.assertTrue(decoder.has_partial_frame())
        frames, consumed, exact, error = bundle.parse_raw_exact(partial)
        self.assertEqual(frames, [])
        self.assertEqual(consumed, 0)
        self.assertFalse(exact)
        self.assertEqual(error, "invalid-or-truncated-frame")

        frame = uxlog.pack_usb_frame({
            "boot_id": 0x020E87CA, "sequence": 7,
            "type": uxlog.FRAME_TYPE_STATUS,
            "flags": uxlog.FLAG_INCREMENTAL,
            "dropped_bytes": 0, "payload": b"HB=7\n",
        })
        frames, consumed, exact, error = bundle.parse_raw_exact(frame + partial)
        self.assertEqual(len(frames), 1)
        self.assertEqual(consumed, len(frame))
        self.assertFalse(exact)
        self.assertEqual(error, "invalid-or-truncated-frame")


if __name__ == "__main__":
    unittest.main()