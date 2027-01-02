from __future__ import annotations

import base64
import json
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
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2120_local_quiescence as r2120  # noqa: E402
import cheeseburger_rpm_r2121_clq1 as q  # noqa: E402

NONCE = 0x4DF5836C9681E819
BOOT_ID = 0x12345678
ATTEMPT = 1
PREFIX = "cb-rebs=1 cb-rpm-desc=1"


def _compiler() -> list[str] | None:
    for name in ("clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            return [found]
    zig = ROOT.parent / "img/wifi-w0-deps/ziglang" / ("zig.exe" if os.name == "nt" else "zig")
    if zig.is_file():
        return [str(zig), "c++"]
    return None


def _record(*, boot_id: int = BOOT_ID, nonce: int = NONCE,
            attempt: int = ATTEMPT, aflags: int | None = None,
            bflags: int | None = None, cflags: int | None = None,
            indices: dict[str, int] | None = None,
            prefix: bytes = b"", prefix_length: int | None = None,
            tx_length: int = 0x6F8, rx_length: int = 0x6F8) -> bytes:
    raw = bytearray(q.RECORD_BYTES)
    if aflags is None:
        aflags = sum(1 << bit for bit in range(11))  # all A observations
    if bflags is None:
        bflags = 0x0F
    if cflags is None:
        cflags = (q.C_TOC1 | q.C_TOC2 | q.C_TOC_STRUCTURAL | q.C_TOC_STABLE |
                  q.C_DESC1 | q.C_DESC2 | q.C_AP_STABLE |
                  q.C_LOCAL_OPS_ZERO | q.C_TX_EMPTY | q.C_RX_DERIVED_ZERO)
    values = indices or {
        "tx_read_first": 0, "tx_write_first": 0,
        "rx_read_first": 0, "rx_write_first": 0,
        "tx_read_second": 0, "tx_write_second": 0,
        "rx_read_second": 0, "rx_write_second": 0,
    }
    toc_digest = bytes(range(1, 33))
    prefix_len = len(prefix) if prefix_length is None else prefix_length
    observed = bool(cflags & q.C_PREFIX_OBSERVED)
    source_mask = 0xFF if observed else 0xBF
    tx_pending = (int(values["tx_write_first"]) - int(values["tx_read_first"])) % tx_length
    rx_queued_first = (int(values["rx_write_first"]) - int(values["rx_read_first"])) % rx_length
    rx_queued_second = (int(values["rx_write_second"]) - int(values["rx_read_second"])) % rx_length
    ap_changed = (values["tx_write_first"] != values["tx_write_second"] or
                  values["rx_read_first"] != values["rx_read_second"])
    peer_changed = (values["tx_read_first"] != values["tx_read_second"] or
                    values["rx_write_first"] != values["rx_write_second"])
    struct.pack_into("<I", raw, q.OFF["magic"], q.MAGIC)
    struct.pack_into("<HH", raw, q.OFF["version"], q.VERSION, q.HEADER_BYTES)
    struct.pack_into("<I", raw, q.OFF["total_size"], q.RECORD_BYTES)
    top_flags = q.FLAG_A | q.FLAG_B_COPY | q.FLAG_C_RECORDED | q.FLAG_SEALED
    common = (
        q.C_TOC1 | q.C_TOC2 | q.C_TOC_STRUCTURAL | q.C_TOC_STABLE |
        q.C_DESC1 | q.C_DESC2 | q.C_AP_STABLE | q.C_LOCAL_OPS_ZERO | q.C_TX_EMPTY
    )
    observed_complete = (
        observed and (cflags & q.C_PREFIX_COMPLETE) and
        (cflags & q.C_PREFIX_NO_ACK) and rx_queued_first > 0 and
        rx_queued_first == rx_queued_second and not peer_changed and
        not ap_changed and tx_pending == 0
    )
    derived_zero_complete = (
        not observed and bool(cflags & q.C_RX_DERIVED_ZERO) and
        rx_queued_first == 0 and rx_queued_second == 0 and
        not peer_changed and not ap_changed and tx_pending == 0
    )
    if (cflags & common) == common and (observed_complete or derived_zero_complete):
        top_flags |= q.FLAG_C_COMPLETE
    struct.pack_into("<I", raw, q.OFF["flags"], top_flags)
    struct.pack_into("<I", raw, q.OFF["failure"], 0)
    struct.pack_into("<I", raw, q.OFF["source_mask"], source_mask)
    struct.pack_into("<Q", raw, q.OFF["boot_nonce"], nonce)
    struct.pack_into("<Q", raw, q.OFF["boot_id"], boot_id)
    struct.pack_into("<I", raw, q.OFF["attempt"], attempt)
    struct.pack_into("<I", raw, q.OFF["ebs_status"], 0)
    struct.pack_into("<Q", raw, q.OFF["a_tick"], 0x123456789)
    struct.pack_into("<Q", raw, q.OFF["c_tick"], 0x987654321)
    struct.pack_into("<HH", raw, q.OFF["protocol_handles"], 2, 1)
    struct.pack_into("<I", raw, q.OFF["glink_image_size"], 0xC000)
    struct.pack_into("<III", raw, q.OFF["a_flags"], aflags, bflags, cflags)
    raw[q.OFF["glink_instance_sha"]:q.OFF["glink_instance_sha"] + 32] = bytes([1]) * 32
    raw[q.OFF["glink_interface_sha"]:q.OFF["glink_interface_sha"] + 32] = bytes([2]) * 32
    raw[q.OFF["npa_instance_sha"]:q.OFF["npa_instance_sha"] + 32] = bytes([3]) * 32
    raw[q.OFF["usb_image_sha"]:q.OFF["usb_image_sha"] + 32] = bytes([4]) * 32
    raw[q.OFF["toc_sha"]:q.OFF["toc_sha"] + 32] = toc_digest
    raw[q.OFF["toc_second_sha"]:q.OFF["toc_second_sha"] + 32] = toc_digest
    struct.pack_into("<IIII", raw, q.OFF["tx_offset"], 0x200, tx_length, 0x900, rx_length)
    for name in ("tx_read_first", "tx_write_first", "rx_read_first", "rx_write_first",
                 "tx_read_second", "tx_write_second", "rx_read_second", "rx_write_second"):
        struct.pack_into("<I", raw, q.OFF[name], int(values[name]))
    struct.pack_into("<I", raw, q.OFF["local_write_ops"], 0)
    struct.pack_into("<I", raw, q.OFF["prefix_length"], prefix_len)
    if prefix:
        raw[q.PREFIX_OFFSET:q.PREFIX_OFFSET + len(prefix)] = prefix
    if observed:
        raw[q.OFF["prefix_sha"]:q.OFF["prefix_sha"] + 32] = __import__("hashlib").sha256(prefix).digest()
    struct.pack_into("<I", raw, q.OFF["crc32"], zlib.crc32(raw[:q.CRC_OFFSET]) & 0xFFFFFFFF)
    return bytes(raw)


def _console(record: bytes, *, corrupt_chunk: bool = False,
             missing_chunk: bool = False, header_mismatch: bool = False) -> str:
    parsed = q.parse_record(record)
    valid = 0 if not parsed.get("format_valid") else 1
    hdr = (
        f"CB-CLQ1 hdr chosen=1 present=1 len={q.RECORD_BYTES} zero=0 valid={valid} "
        f"fail={parsed['failure']} flags={parsed['flags']:08x} a={parsed['a_flags']:08x} "
        f"b={parsed['b_flags']:08x} c={parsed['c_flags']:08x} "
        f"nonce={parsed['boot_nonce']:016x} bootid={parsed['boot_id']:08x} "
        f"attempt={parsed['attempt']} ebsret={parsed['ebs_status']} "
        f"handles={parsed['protocol_handles']} unique={parsed['unique_interfaces']} "
        f"imgsize={parsed['glink_image_size']} source={parsed['source_mask']:08x} "
        f"toc={parsed['toc_sha256'][:8]}/{parsed['toc_second_sha256'][:8]} "
        f"prefix={parsed['prefix_length']} crc={parsed['stored_crc32']:08x}/{parsed['actual_crc32']:08x}"
    )
    if header_mismatch:
        hdr = hdr.replace("nonce=", "nonce=0", 1)
    lines = [hdr]
    for off in range(0, q.RECORD_BYTES, 64):
        if missing_chunk and off == 64:
            continue
        data = bytearray(record[off:off + 64])
        if corrupt_chunk and off == 0:
            data[0] ^= 1
        lines.append(f"CB-CLQ1 chunk off={off} len=64 hex={bytes(data).hex()}")
    lines.append("CB-CLQ1 end admission=0 r3=0 stop=0 note=local-quiescence-evidence-only")
    return "\n".join(lines) + "\n"


class R2121Clq1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler = _compiler()
        cls.native_source = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
            encoding="utf-8")
        cls.r2118 = json.loads((ROOT / "tools/rpm-trace-probe/uefi-rpm-r2118-handoff-evidence-20270102.json").read_text(
            encoding="utf-8"))

    def test_layout_constants_match_r2120_wire_layout(self):
        by_name = {name: offset for name, offset, _size in r2120.RECORD_FIELDS}
        pairs = {
            "magic": "magic", "version": "version", "header_size": "header_size",
            "total_size": "total_size", "flags": "flags", "failure": "first_failure",
            "source_mask": "source_mask", "boot_nonce": "boot_nonce",
            "boot_id": "boot_id", "attempt": "attempt", "ebs_status": "ebs_status",
            "a_tick": "a_tick", "b_tick": "b_tick", "c_tick": "c_tick",
            "protocol_handles": "protocol_handle_count",
            "unique_interfaces": "unique_interface_count",
            "glink_image_size": "glink_image_size", "a_flags": "a_flags",
            "b_flags": "b_flags", "c_flags": "c_flags",
            "glink_instance_sha": "glink_runtime_instance_sha256",
            "glink_interface_sha": "glink_interface_sha256",
            "npa_instance_sha": "npa_runtime_instance_sha256",
            "usb_image_sha": "usb_image_sha256", "toc_sha": "toc_sha256",
            "toc_second_sha": "toc_second_sha256",
            "tx_offset": "tx_offset", "tx_length": "tx_length",
            "rx_offset": "rx_offset", "rx_length": "rx_length",
            "local_write_ops": "local_write_ops", "prefix_length": "rx_prefix_length",
            "prefix_sha": "rx_prefix_sha256", "prefix": "rx_prefix",
            "crc32": "crc32", "reserved_tail": "reserved_tail",
        }
        for left, right in pairs.items():
            self.assertEqual(q.OFF[left], by_name[right], left)
        self.assertEqual(q.RECORD_BYTES, r2120.RECORD_BYTES)
        self.assertEqual(q.CRC_OFFSET, r2120.RECORD_BYTES - 8)

    def test_host_core_cpp_two_reads_wrap_and_delta_rules(self):
        if self.compiler is None:
            self.skipTest("host C++ compiler unavailable")
        source = ROOT / "tests/macos/cheeseburger_rpm_local_quiescence.cpp"
        with tempfile.TemporaryDirectory(prefix="r2122-core-") as td:
            exe = Path(td) / ("r2121.exe" if os.name == "nt" else "r2121")
            cmd = [*self.compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-I", str(ROOT / "drivers/CheeseburgerInput"),
                   "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                   "-I", str(ROOT / "drivers/CheeseburgerUsb"),
                   "-I", str(ROOT / "drivers/CheeseburgerUsb/native"),
                   str(source), "-o", str(exe)]
            cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(rp.returncode, 0, rp.stdout + rp.stderr)
            self.assertIn("R2.122 CLQ1 host core passed", rp.stdout)
            # Same C++ production record builders are consumed by the Python
            # parser.  The empty RX queue must remain derived-zero without a
            # payload observation; a wrapped non-empty queue must be observed
            # and bracketed; a stale ACK must remain falsified.
            expectations = {
                "--emit-derived-zero": (True, False, None),
                "--emit-normal-request": (False, True, None),
                "--emit-ack": (False, True, "prequeued_version_ack"),
            }
            for option, (derived, observed, blocker) in expectations.items():
                ep = subprocess.run([str(exe), option], cwd=ROOT,
                                    capture_output=True, text=True, timeout=30)
                self.assertEqual(ep.returncode, 0, ep.stdout + ep.stderr)
                raw = bytes.fromhex(ep.stdout.strip())
                parsed = q.parse_record(raw)
                self.assertTrue(parsed["format_valid"], (option, parsed["issues"]))
                result = q.assess_record(
                    raw, expected_boot_id=parsed["boot_id"],
                    expected_nonce=NONCE, expected_attempt=ATTEMPT,
                    source_kind="record_only")
                self.assertEqual(result["rx_evidence"]["derived_queue_zero"], derived)
                self.assertEqual(result["rx_evidence"]["payload_observed"], observed)
                if blocker is None:
                    self.assertFalse(any(
                        name.startswith("c_") or name.startswith("rx_")
                        for name in result["blockers"]), (option, result["blockers"]))
                else:
                    self.assertEqual(result["classification"], "falsified")
                    self.assertIn(blocker, result["blockers"])
                # The current RHE1-only producer never fabricates NPA/USB A identity.
                self.assertIn("a_npa_instance_missing", result["blockers"])
                self.assertIn("a_usb_image_missing", result["blockers"])

    def test_xnu_adapter_compiles_with_host_stubs(self):
        if self.compiler is None:
            self.skipTest("host C++ compiler unavailable")
        source = ROOT / "tests/macos/cheeseburger_rpm_r2121_xnu_compile.cpp"
        with tempfile.TemporaryDirectory(prefix="r2121-xnu-") as td:
            obj = Path(td) / ("r2121.o" if os.name == "nt" else "r2121.o")
            cmd = [*self.compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-c",
                   "-I", str(ROOT / "tests/macos/r249_stubs"),
                   "-I", str(ROOT / "drivers/CheeseburgerInput"),
                   "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                   "-I", str(ROOT / "drivers/CheeseburgerUsb"),
                   "-I", str(ROOT / "drivers/CheeseburgerUsb/native"),
                   str(source), "-o", str(obj)]
            cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)

    def test_synthetic_positive_and_console_round_trip(self):
        record = _record()
        parsed = q.parse_record(record)
        self.assertTrue(parsed["format_valid"], parsed["issues"])
        assessment = q.assess_record(record, expected_boot_id=BOOT_ID,
                                     expected_nonce=NONCE, expected_attempt=ATTEMPT,
                                     source_kind="synthetic_only")
        self.assertEqual(assessment["classification"], "ready_for_human_review")
        self.assertTrue(assessment["rx_evidence"]["derived_queue_zero"])
        self.assertFalse(assessment["rx_evidence"]["payload_observed"])
        self.assertFalse(assessment["source_is_real_capture"])
        self.assertFalse(assessment["version_send_authorized"])
        self.assertFalse(assessment["production_gate_changed"])
        text = _console(record)
        report = q.parse_console_text(text, expected_boot_id=BOOT_ID,
                                      expected_nonce=NONCE, expected_attempt=ATTEMPT,
                                      source_kind="synthetic_only")
        self.assertTrue(report["complete"], report)
        self.assertEqual(report["assessment"]["classification"], "ready_for_human_review")
        self.assertEqual(report["record"]["boot_nonce"], NONCE)

    def test_console_corruption_and_header_conflict_reject(self):
        record = _record()
        corrupt = q.parse_console_text(_console(record, corrupt_chunk=True),
                                       expected_boot_id=BOOT_ID,
                                       expected_nonce=NONCE, expected_attempt=ATTEMPT,
                                       source_kind="synthetic_only")
        self.assertFalse(corrupt["complete"])
        self.assertEqual(corrupt["assessment"]["classification"], "falsified")
        missing = q.parse_console_text(_console(record, missing_chunk=True),
                                       expected_boot_id=BOOT_ID,
                                       expected_nonce=NONCE, expected_attempt=ATTEMPT,
                                       source_kind="synthetic_only")
        self.assertFalse(missing["complete"])
        self.assertEqual(missing["assessment"]["classification"], "falsified")
        bad_header = q.parse_console_text(_console(record, header_mismatch=True),
                                          expected_boot_id=BOOT_ID,
                                          expected_nonce=NONCE, expected_attempt=ATTEMPT,
                                          source_kind="synthetic_only")
        self.assertFalse(bad_header["complete"])
        self.assertTrue(any("header_mismatch:nonce" in x for x in bad_header["conflicts"]))

    def test_prefix_ack_normal_request_wrap_and_missing(self):
        ack = struct.pack("<II", 1 | (1 << 16), 0)
        request = struct.pack("<II", 0 | (1 << 16), 0)
        wrap_indices = {
            "tx_read_first": 0, "tx_write_first": 0,
            "rx_read_first": 0x6F0, "rx_write_first": 8,
            "tx_read_second": 0, "tx_write_second": 0,
            "rx_read_second": 0x6F0, "rx_write_second": 8,
        }
        common = (q.C_TOC1 | q.C_TOC2 | q.C_TOC_STRUCTURAL | q.C_TOC_STABLE |
                  q.C_DESC1 | q.C_DESC2 | q.C_AP_STABLE |
                  q.C_LOCAL_OPS_ZERO | q.C_TX_EMPTY)

        ack_flags = common | q.C_PREFIX_OBSERVED | q.C_PREQUEUED_ACK
        ack_record = _record(cflags=ack_flags, prefix=ack + request,
                             indices=wrap_indices)
        ack_result = q.assess_record(ack_record, source_kind="synthetic_only")
        self.assertEqual(ack_result["classification"], "falsified")
        self.assertIn("prequeued_version_ack", ack_result["blockers"])
        self.assertTrue(ack_result["rx_evidence"]["payload_observed"])

        req_flags = (common | q.C_PREFIX_OBSERVED | q.C_PREFIX_COMPLETE |
                     q.C_PREFIX_NO_ACK | q.C_PEER_VERSION_REQUEST)
        req_record = _record(cflags=req_flags, prefix=request + request,
                             indices=wrap_indices)
        req_result = q.assess_record(req_record, source_kind="synthetic_only")
        self.assertEqual(req_result["classification"], "ready_for_human_review", req_result)
        self.assertNotIn("prequeued_version_ack", req_result["blockers"])
        self.assertTrue(req_result["rx_evidence"]["payload_observed"])
        self.assertFalse(req_result["rx_evidence"]["derived_queue_zero"])

        # Non-empty RX without a reviewed prefix provider is unknown, not empty.
        missing = _record(cflags=common, prefix=b"", prefix_length=0,
                          indices=wrap_indices)
        missing_result = q.assess_record(missing, source_kind="synthetic_only")
        self.assertEqual(missing_result["classification"], "insufficient_evidence")
        self.assertIn("c_prefix_observed_missing", missing_result["blockers"])

        # Derived-zero is a separate state and may complete only at queue zero.
        empty_flags = common | q.C_RX_DERIVED_ZERO
        empty = _record(cflags=empty_flags, prefix=b"")
        empty_result = q.assess_record(empty, source_kind="synthetic_only")
        self.assertEqual(empty_result["classification"], "ready_for_human_review")
        self.assertTrue(empty_result["rx_evidence"]["derived_queue_zero"])
        self.assertFalse(empty_result["rx_evidence"]["payload_observed"])

        # A false payload-observation flag for an empty queue is a contradiction.
        fake_observed = _record(
            cflags=common | q.C_PREFIX_OBSERVED | q.C_PREFIX_COMPLETE |
                   q.C_PREFIX_NO_ACK,
            prefix=b"")
        fake_observed_result = q.assess_record(fake_observed,
                                                source_kind="synthetic_only")
        self.assertEqual(fake_observed_result["classification"], "falsified")
        self.assertIn("rx_prefix_observed_for_empty_queue",
                      fake_observed_result["blockers"])

        # Derived-zero for a non-empty queue is also a contradiction.
        fake_zero = _record(cflags=empty_flags, indices=wrap_indices)
        fake_zero_result = q.assess_record(fake_zero, source_kind="synthetic_only")
        self.assertEqual(fake_zero_result["classification"], "falsified")
        self.assertIn("rx_derived_zero_for_nonempty_queue",
                      fake_zero_result["blockers"])

        # Both flags at once cannot be repaired by an otherwise valid prefix.
        both = _record(cflags=empty_flags | q.C_PREFIX_OBSERVED |
                              q.C_PREFIX_COMPLETE | q.C_PREFIX_NO_ACK,
                       prefix=request + request, indices=wrap_indices)
        both_result = q.assess_record(both, source_kind="synthetic_only")
        self.assertEqual(both_result["classification"], "falsified")
        self.assertIn("rx_derived_zero_and_prefix_observed_conflict",
                      both_result["blockers"])

    def test_peer_change_during_prefix_window_is_not_ready(self):
        request = struct.pack("<II", 0 | (1 << 16), 0)
        indices = {
            "tx_read_first": 0, "tx_write_first": 0,
            "rx_read_first": 0x6F0, "rx_write_first": 0,
            "tx_read_second": 0, "tx_write_second": 0,
            "rx_read_second": 0x6F0, "rx_write_second": 8,
        }
        flags = (q.C_TOC1 | q.C_TOC2 | q.C_TOC_STRUCTURAL | q.C_TOC_STABLE |
                 q.C_DESC1 | q.C_DESC2 | q.C_PEER_MOVED |
                 q.C_LOCAL_OPS_ZERO | q.C_TX_EMPTY | q.C_PREFIX_OBSERVED |
                 q.C_PREFIX_COMPLETE | q.C_PREFIX_NO_ACK)
        record = _record(cflags=flags, prefix=request, indices=indices)
        result = q.assess_record(record, source_kind="synthetic_only")
        self.assertEqual(result["classification"], "insufficient_evidence")
        self.assertIn("peer_owned_index_changed_during_window",
                      result["blockers"])

    def test_ap_owned_change_falsifies_but_peer_change_is_not_ready(self):
        changed = _record(indices={
            "tx_read_first": 0, "tx_write_first": 0,
            "rx_read_first": 0, "rx_write_first": 0,
            "tx_read_second": 0, "tx_write_second": 8,
            "rx_read_second": 0, "rx_write_second": 0,
        })
        result = q.assess_record(changed, source_kind="synthetic_only")
        self.assertEqual(result["classification"], "falsified")
        self.assertIn("ap_owned_index_changed_without_local_ops", result["blockers"])
        peer = _record(indices={
            "tx_read_first": 0, "tx_write_first": 0,
            "rx_read_first": 0, "rx_write_first": 0,
            "tx_read_second": 0, "tx_write_second": 0,
            "rx_read_second": 0, "rx_write_second": 8,
        })
        peer_result = q.assess_record(peer, source_kind="synthetic_only")
        self.assertEqual(peer_result["classification"], "insufficient_evidence")
        self.assertIn("peer_owned_index_changed_during_window", peer_result["blockers"])

    def test_missing_a_identity_and_crc_reject(self):
        incomplete = _record(aflags=0x01)
        result = q.assess_record(incomplete, source_kind="synthetic_only")
        self.assertEqual(result["classification"], "insufficient_evidence")
        self.assertIn("a_fixed_pin_missing", result["blockers"])
        bad = bytearray(_record())
        bad[q.CRC_OFFSET] ^= 1
        result = q.assess_record(bytes(bad), source_kind="synthetic_only")
        self.assertEqual(result["classification"], "falsified")
        self.assertIn("record_format_or_crc_invalid", result["blockers"])

    def test_wrong_boot_nonce_attempt_instance_and_cross_boot(self):
        record = _record()
        for kwargs, code in (
            ({"expected_boot_id": BOOT_ID + 1}, "boot_id_binding_mismatch"),
            ({"expected_nonce": NONCE + 1}, "boot_nonce_binding_mismatch"),
            ({"expected_attempt": ATTEMPT + 1}, "attempt_binding_mismatch"),
        ):
            arguments = {"expected_boot_id": BOOT_ID, "expected_nonce": NONCE,
                         "expected_attempt": ATTEMPT}
            arguments.update(kwargs)
            result = q.assess_record(record, source_kind="synthetic_only", **arguments)
            self.assertEqual(result["classification"], "falsified")
            self.assertIn(code, result["blockers"])
        multi = _record()
        changed = bytearray(multi)
        struct.pack_into("<H", changed, q.OFF["unique_interfaces"], 2)
        struct.pack_into("<I", changed, q.OFF["a_flags"], q.A_RHE1_VALID)
        struct.pack_into("<I", changed, q.OFF["crc32"],
                         zlib.crc32(changed[:q.CRC_OFFSET]) & 0xFFFFFFFF)
        result = q.assess_record(bytes(changed), source_kind="synthetic_only")
        self.assertEqual(result["classification"], "falsified")
        self.assertIn("unique_protocol_interface_not_one", result["blockers"])

        # Two JSONL boot groups are analyzed separately and never joined.
        other_boot = 0x87654321
        other_nonce = NONCE + 0x1000
        other_record = _record(boot_id=other_boot, nonce=other_nonce)
        rows = []
        seq = 0
        for boot, text in ((BOOT_ID, _console(record)),
                           (other_boot, _console(other_record))):
            for part in (text[:700], text[700:]):
                seq += 1
                rows.append({
                    "type": 1, "boot_id": boot, "sequence": seq,
                    "payload_b64": base64.b64encode(part.encode()).decode(),
                    "dropped_bytes": 0,
                })
        with tempfile.TemporaryDirectory(prefix="r2121-cross-boot-") as td:
            path = Path(td) / "capture.jsonl"
            path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            report = q.parse_jsonl_file(path)
        self.assertEqual(report["boot_count"], 2)
        self.assertFalse(report["cross_boot_merge"])
        self.assertTrue(all(g["complete"] for g in report["boot_groups"]))
        self.assertEqual({g["boot_id"] for g in report["boot_groups"]},
                         {BOOT_ID, other_boot})

    def test_jsonl_single_boot_binding_and_cross_boot_isolation(self):
        record = _record()
        text = _console(record)
        rows = []
        for i, part in enumerate([text[:1000], text[1000:]], 1):
            rows.append({
                "type": 1, "boot_id": BOOT_ID, "sequence": i,
                "payload_b64": base64.b64encode(part.encode()).decode(),
                "dropped_bytes": 0,
            })
        with tempfile.TemporaryDirectory(prefix="r2121-jsonl-") as td:
            path = Path(td) / "capture.jsonl"
            path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            result = q.parse_jsonl_file(path, expected_nonce=NONCE, expected_attempt=ATTEMPT)
        self.assertEqual(result["boot_count"], 1)
        self.assertFalse(result["cross_boot_merge"])
        group = result["boot_groups"][0]
        self.assertTrue(group["complete"], group.get("conflicts"))
        self.assertEqual(group["assessment"]["classification"], "ready_for_human_review")
        self.assertFalse(group["assessment"]["source_is_real_capture"])

    def test_existing_gate_contradiction_is_explicit_in_audit(self):
        audit = q.audit_gate_contract(self.native_source, self.r2118)
        m = {row["name"]: row for row in audit["gate_matrix"]}
        self.assertFalse(m["cb-rebs only"]["existing_gate_run"])
        self.assertTrue(m["cb-rebs + cb-rpm-desc=1"]["existing_gate_run"])
        self.assertEqual(m["cb-rebs + cb-rpm-desc=1"]["existing_toc_reads_max"], 1)
        self.assertTrue(m["cb-rebs + cb-rpm-desc=1"]["layout_cache_would_reuse"])
        self.assertFalse(m["cb-rebs + desc + conflict"]["existing_gate_run"])
        budget = audit["budget"]
        self.assertEqual(budget["base_r2118"]["bytes_with_nul"], 993)
        self.assertEqual(budget["add_cb_rpm_desc"]["bytes_with_nul"], 1007)
        self.assertEqual(budget["add_cb_rpm_desc"]["margin"], 17)
        self.assertEqual(budget["add_cb_rpm_desc_and_bundle"]["bytes_with_nul"], 1023)
        self.assertEqual(budget["add_cb_rpm_desc_and_bundle"]["margin"], 1)

    def test_isolated_patch_applies_without_touching_main(self):
        with tempfile.TemporaryDirectory(prefix="r2121-patch-") as td:
            tree = Path(td)
            target = tree / "drivers/CheeseburgerInput"
            target.mkdir(parents=True)
            shutil.copyfile(ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
                            target / "NativeCheeseburgerInput.cpp")
            script = ROOT / "tools/rpm-trace-probe/uefi-r2121/patch_clq1_xnu.py"
            cp = subprocess.run([sys.executable, str(script), str(tree)], capture_output=True,
                                text=True, timeout=30)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            patched = (target / "NativeCheeseburgerInput.cpp").read_text(encoding="utf-8")
            self.assertIn('#include "CheeseburgerRpmLocalQuiescenceXnu.h"', patched)
            self.assertIn("w1RpmClq1PreLocalLocked", patched)
            helper = patched[patched.index("static void w1RpmClq1PreLocalLocked"):
                             patched.index("static bool gRpmDescPostEbsAttempted")]
            self.assertNotIn("gRpmDescLayoutKnown", helper)
            self.assertIn("capturePreLocal", helper)
            self.assertIn("auto readPrefix", helper)
            self.assertNotIn("false, false, nullptr, 0u", helper)
            self.assertIn("kCFlagRxDerivedZero", helper)
            self.assertIn('if (descExact && strcmp(phase, "prelocal") == 0)', patched)
            self.assertEqual((target / "CheeseburgerRpmLocalQuiescenceCore.h").is_file(), True)
            self.assertEqual((target / "CheeseburgerRpmLocalQuiescenceXnu.h").is_file(), True)
            cp2 = subprocess.run([sys.executable, str(script), str(tree)], capture_output=True,
                                 text=True, timeout=30)
            self.assertNotEqual(cp2.returncode, 0)


if __name__ == "__main__":
    unittest.main()
