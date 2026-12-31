from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/cheeseburger_rpm_r260_toc_diag.py"
SPEC = importlib.util.spec_from_file_location("rpm_r260_toc_diag_test_module", SCRIPT)
diag = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = diag
SPEC.loader.exec_module(diag)

CORE = ROOT / "tests/macos/cheeseburger_rpm_r260_toc_diag_core.cpp"
HEADER = ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmTocDiag.h"
NATIVE = ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp"
EBS = ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmEbs.h"
SMEM = ROOT / "drivers/CheeseburgerInput/CheeseburgerSmemProbe.h"
NONCE = "0123456789abcdef"


def render_log(rows, *, count=None, magic=diag.MAGIC, ap_rc=0, nonce=NONCE,
               cb_rebs_nonces=(NONCE,), include_end=True, corrupt_sum=False,
               omit_row_index=None, duplicate_row_index=None):
    if count is None:
        count = len(rows)
    analysis = diag.analyze_rows(magic, count, rows)
    declared_rows = analysis["rows"]
    lines = []
    for rebs_nonce in cb_rebs_nonces:
        lines.append(
            "t=100 CB-REBS status present=1 decoded=1 proto=1 sig=53424552 "
            "ver=2 stage=13 fail=0 efail=0 cb=f rec=2 ev=6 darwin=1 dfail=0 "
            f"slot=53424552/0/4608/2 nonce={rebs_nonce}"
        )
    lines.append(
        f"CB-RTC begin=1 tag=260 nonce={nonce} magic={magic:08x} count={count} "
        f"rows={declared_rows} ap={ap_rc} status={analysis['table_status']} "
        f"decision={analysis['decision']} sum={analysis['checksum']:08x}"
    )
    emitted = list(rows)
    if duplicate_row_index is not None:
        emitted.append(rows[duplicate_row_index])
    for index, row in enumerate(emitted):
        if omit_row_index is not None and index == omit_row_index:
            continue
        lines.append(
            f"CB-RTC i={index} id={row['id'] & 0xffffffff:08x} "
            f"off={row['offset'] & 0xffffffff:x} size={row['size'] & 0xffffffff:x}"
        )
    if include_end:
        checksum = analysis["checksum"]
        if corrupt_sum:
            checksum ^= 1
        lines.append(
            f"CB-RTC end=1 tag=260 nonce={nonce} rows={declared_rows} "
            f"status={analysis['table_status']} decision={analysis['decision']} "
            f"sum={checksum:08x}"
        )
    return "\n".join(lines) + "\n"


def make_rows(with_tz: bool = True):
    rows = [
        {"id": diag.AP_TX, "offset": 0x200, "size": 0x6F8},
        {"id": diag.AP_RX, "offset": 0x900, "size": 0x6F8},
    ]
    if with_tz:
        rows += [
            {"id": diag.TZ_TX, "offset": 0x3A00, "size": 0x6F8},
            {"id": diag.TZ_RX, "offset": 0x4100, "size": 0x6F8},
        ]
    return rows


class R260HostParserTests(unittest.TestCase):
    def test_valid_separate_and_not_listed_outcomes(self):
        separate = diag.parse_log_text(render_log(make_rows(True)))
        self.assertTrue(separate["diagnosis_complete"])
        self.assertTrue(separate["layout_clean"])
        self.assertEqual(separate["outcome"], "tz-present-separate")
        self.assertFalse(separate["runtime_exclusivity_proven"])
        self.assertFalse(separate["r3_authorized"])

        absent = diag.parse_log_text(render_log(make_rows(False), count=2))
        self.assertTrue(absent["diagnosis_complete"])
        self.assertTrue(absent["layout_clean"])
        self.assertEqual(absent["outcome"], "tz-not-listed")

    def test_cross_field_conflicts_and_boundary_failures_are_not_clean(self):
        cases = []
        overlap = make_rows(True)
        overlap[2]["offset"] = 0x200
        cases.append(("overlap-ap", render_log(overlap), "overlap", "tz-conflict-ap"))

        partial = make_rows(True)[:3]
        cases.append(("tz-partial", render_log(partial, count=3), "ok", "tz-partial"))

        bad_magic = render_log([], count=4, magic=0x12345678, ap_rc=0xffffffff)
        cases.append(("bad-magic", bad_magic, "bad-magic", "invalid"))

        bad_count = render_log([], count=21, ap_rc=1)
        cases.append(("bad-count", bad_count, "bad-count", "invalid"))

        oob = make_rows(True)
        oob[2]["offset"] = 0x6EF8
        cases.append(("out-of-bounds", render_log(oob), "out-of-bounds", "arr"))

        for name, text, _status, _decision in cases:
            with self.subTest(name=name):
                result = diag.parse_log_text(text)
                self.assertFalse(result["layout_clean"])
                self.assertFalse(result["r3_authorized"])
                if result["blocks"]:
                    block = result["blocks"][0]
                    self.assertFalse(block["layout_clean"])
                    if name in ("overlap-ap", "bad-magic", "bad-count"):
                        self.assertFalse(block["analysis"]["structural_ok"])

    def test_checksum_missing_row_missing_end_and_nonce_binding_are_integrity_failures(self):
        broken_cases = [
            render_log(make_rows(True), corrupt_sum=True),
            render_log(make_rows(True), omit_row_index=2),
            render_log(make_rows(True), include_end=False),
            render_log(make_rows(True), cb_rebs_nonces=()),
            render_log(make_rows(True), cb_rebs_nonces=("1111111111111111",)),
            render_log(make_rows(True), cb_rebs_nonces=(NONCE, "1111111111111111")),
        ]
        for index, text in enumerate(broken_cases):
            with self.subTest(index=index):
                result = diag.parse_log_text(text)
                self.assertFalse(result["layout_clean"], result)
                self.assertFalse(result["diagnosis_complete"], result)

    def test_transport_tx_marker_is_removed_before_line_completion(self):
        text = render_log(make_rows(True))
        split = text.replace(
            "CB-RTC i=2 id=747a3272 off=3a00 size=6f8",
            "CB-RTC i=2 id=747a3272 off=3a00 tx=16301621015\nsize=6f8",
        )
        self.assertNotEqual(split, text)
        result = diag.parse_log_text(split)
        self.assertTrue(result["layout_clean"], result)
        self.assertTrue(result["diagnosis_complete"], result)
        self.assertEqual(result["outcome"], "tz-present-separate")

    def test_skip_line_is_not_a_layout_result(self):
        text = render_log(make_rows(True), cb_rebs_nonces=()) + (
            "CB-RTC skip=1 tag=260 nonce=0123456789abcdef gate=conflict reads=0 writes=0\n"
        )
        result = diag.parse_log_text(text)
        self.assertEqual(result["outcome"], "ambiguous")
        self.assertFalse(result["layout_clean"])
        self.assertFalse(result["diagnosis_complete"])


class R260SourceAndHostCoreTests(unittest.TestCase):
    def test_native_readonly_branch_and_zero_access_gate_are_present(self):
        native = NATIVE.read_text(encoding="utf-8")
        self.assertIn('#include "CheeseburgerRpmTocDiag.h"', native)
        start = native.index("static void w1RpmTocDiagnosticOnce")
        end = native.index("\nstatic unsigned w1RpmTxAppend", start)
        body = native[start:end]
        self.assertEqual(body.count("w1RpmReadToc(dst, layout)"), 1)
        for forbidden in ("w1RpmSendFrame", "w1RpmOpen(", "ringWrite32", "w1RpmNotifyIrq"):
            self.assertNotIn(forbidden, body)
        self.assertIn('W1RpmAccessScope access("toc-diag")', body)
        self.assertIn("CB-RTC begin=1 tag=260 nonce=%08x%08x", body)
        self.assertIn("CB-RTC i=%u id=%08x off=%x size=%x", body)
        self.assertIn("CB-RTC end=1 tag=260 nonce=%08x%08x", body)
        self.assertIn("cheeseburger_rpm_toc_diag::executeOneShot(gateInput, words, readToc)", native)
        self.assertIn("w1RpmTocDiagnosticOnce(gateInput, nonce);", native)
        self.assertIn("if (!a2b14_guard_selected && !rpmDiagArgPresent", native)
        self.assertRegex(native, r'PE_parse_boot_argn\(\s*"cb-rpm-toc"')
        self.assertGreaterEqual(
            native.count('PE_parse_boot_argn(\n        "cb-rpm-toc"'), 1
        )
        self.assertIn(
            'RpmEbsBootArgIsOne(PE_boot_args(), "cb-rpm-toc")', native
        )

    def test_cb_rebs_nonce_accessor_and_original_ap_parser_remain(self):
        ebs = EBS.read_text(encoding="utf-8")
        self.assertIn("diagnosticBootNonce()", ebs)
        self.assertIn("gSummary.status.BootNonce", ebs)
        self.assertNotIn("gSummary.header.BootNonce", ebs[ebs.index("diagnosticBootNonce"):ebs.index("static inline void runOnce")])
        smem = SMEM.read_text(encoding="utf-8")
        self.assertIn("static inline unsigned rpmDirectory(const uint32_t (&words)[64], RpmLayout &out)", smem)
        self.assertIn("if (!tx && entry[0] != 0x72326170) continue;", smem)

    @unittest.skipUnless(shutil.which("clang++") or shutil.which("xcrun"),
                         "no host C++ compiler available")
    def test_real_cpp_header_diagnostic_core(self):
        compiler = "clang++" if shutil.which("clang++") else "xcrun"
        with tempfile.TemporaryDirectory(prefix="r260-toc-") as td:
            exe = Path(td) / "r260-toc-core"
            cmd = [compiler]
            if compiler == "xcrun":
                cmd += ["clang++"]
            cmd += [
                "-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-I", str(ROOT / "drivers/CheeseburgerInput"), str(CORE), "-o", str(exe),
            ]
            cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(rp.returncode, 0, rp.stdout + rp.stderr)
            self.assertIn("PASS: R2.60 TOC diagnostic host verification", rp.stdout)


if __name__ == "__main__":
    unittest.main()