from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "cb_rebs_interpret_r273", SCRIPTS / "cheeseburger_cb_rebs_interpret.py")
cb = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = cb
SPEC.loader.exec_module(cb)

SPEC2 = importlib.util.spec_from_file_location(
    "r249_reader_audit_r273", SCRIPTS / "cheeseburger_rpm_r249_reader_pipeline_audit.py")
r249 = importlib.util.module_from_spec(SPEC2)
sys.modules[SPEC2.name] = r249
SPEC2.loader.exec_module(r249)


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


def extract_scenario(text: str, name: str) -> str:
    start = text.index(f"R272-SCENARIO name={name}\n") + len(f"R272-SCENARIO name={name}\n")
    end = text.index(f"R272-END name={name}\n", start)
    return text[start:end]


def body_positive_fixture() -> bytes:
    return b'''SYNTHETIC FIXTURE - NOT DEVICE CAPTURE
CB-REBS slot present=1 len=4608 magic=53424552 zero=0 state=2 events=11 hdr=1 assess=1 crc=1234abcd/1234abcd
CB-REBS status present=1 decoded=1 proto=1 sig=53424552 ver=2 stage=13 fail=0 efail=0 cb=f rec=2 ev=11 darwin=1 dfail=0 slot=53424552/0/4608/2 nonce=0000000000000001
CB-REBS assess ok=1 fmt=1 sealed=1 crc=1 ident=1 complete=1 order=1 attempt=1 alloc=1
CB-REBS npa pre=0,0,0,50 post=0,0,0,50 waiter=0 msg=42 preV=1 postV=1 ctx=1
CB-REBS verdict empty=1 unfinished=0 completed=0 waiter=0 blockers=00700000
CB-REBS ev seq=1 att=1 stage=1 flags=0001 fail=0 c=4294967295,4294967295,4294967295,4294967295 w=4294967295 m=4294967295 gen=0 seq2=0
CB-REBS evx seq=1 c2=4294967295,4294967295,4294967295,4294967295 img=0 cb=0 tick=100
CB-REBS ev seq=2 att=1 stage=2 flags=01fd fail=0 c=0,0,0,50 w=0 m=42 gen=7 seq2=99
CB-REBS evx seq=2 c2=0,0,0,50 img=100000 cb=101548 tick=110
CB-REBS ev seq=3 att=1 stage=3 flags=01ff fail=0 c=0,0,0,50 w=0 m=42 gen=7 seq2=99
CB-REBS evx seq=3 c2=0,0,0,50 img=100000 cb=101548 tick=120
CB-REBS ev seq=4 att=1 stage=4 flags=0005 fail=0 c=4294967295,4294967295,4294967295,4294967295 w=4294967295 m=4294967295 gen=0 seq2=0
CB-REBS evx seq=4 c2=4294967295,4294967295,4294967295,4294967295 img=200000 cb=201464 tick=130
CB-REBS ev seq=5 att=1 stage=256 flags=30001 fail=0 c=2,1,0,1 w=0 m=0 gen=0 seq2=0
CB-REBS evx seq=5 c2=0,1,1,3 img=200000 cb=204c18 tick=140
CB-REBS ev seq=6 att=1 stage=257 flags=0c0001 fail=0 c=1,1,0,0 w=0 m=0 gen=0 seq2=0
CB-REBS evx seq=6 c2=0,0,0,0 img=200000 cb=204c18 tick=150
CB-REBS ev seq=7 att=1 stage=258 flags=2100001 fail=0 c=1,1,0,0 w=0 m=0 gen=0 seq2=0
CB-REBS evx seq=7 c2=0,0,0,0 img=200000 cb=204c18 tick=160
CB-REBS ev seq=8 att=1 stage=259 flags=2600001 fail=0 c=1,1,0,0 w=0 m=0 gen=0 seq2=0
CB-REBS evx seq=8 c2=0,0,0,0 img=200000 cb=204c18 tick=170
CB-REBS ev seq=9 att=1 stage=261 flags=4010001 fail=0 c=1,1,0,1 w=0 m=0 gen=0 seq2=0
CB-REBS evx seq=9 c2=1,1,0,0 img=200000 cb=204c18 tick=180
CB-REBS ev seq=10 att=1 stage=5 flags=0007 fail=0 c=4294967295,4294967295,4294967295,4294967295 w=4294967295 m=4294967295 gen=0 seq2=0
CB-REBS evx seq=10 c2=4294967295,4294967295,4294967295,4294967295 img=200000 cb=201464 tick=190
CB-REBS ev seq=11 att=1 stage=6 flags=0003 fail=0 c=4294967295,4294967295,4294967295,4294967295 w=4294967295 m=4294967295 gen=0 seq2=0
CB-REBS evx seq=11 c2=4294967295,4294967295,4294967295,4294967295 img=0 cb=0 tick=200
CB-REBS glink outcome=2 history=2 coverage=1 local=1 tx=1 zero=1 post=0 blockers=00003000 attempt=1 wrapper=0
'''


class R273StaticTests(unittest.TestCase):
    def test_reader_extension_formats_are_explicit_and_legacy_set_is_unchanged(self):
        legacy = r249.source_reader_format_strings()
        extended = r249.source_reader_format_strings(include_extensions=True)
        self.assertTrue(any("CB-REBS ev seq=" in item for item in legacy))
        self.assertFalse(any(item.startswith("CB-REBS evx ") for item in legacy))
        self.assertFalse(any(item.startswith("CB-REBS glink ") for item in legacy))
        self.assertTrue(any(item.startswith("CB-REBS evx ") for item in extended))
        self.assertTrue(any(item.startswith("CB-REBS glink ") for item in extended))
        source = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmEbs.h").read_text(encoding="utf-8")
        self.assertIn("RPM_EBS_CAPTURE_MAX_EVENTS", source)
        self.assertIn("RpmGlinkHandoffAssess(", source)
        self.assertIn("CB-REBS evx seq=", source)
        self.assertIn("CB-REBS glink outcome=", source)


@unittest.skipUnless(r244.default_fd() is not None and find_compiler() is not None,
                     "R2.72 pinned FD or host C++ compiler unavailable")
class R273ActualPipelineTests(unittest.TestCase):
    def test_actual_r272_record_darwin_xnu_python_separation(self):
        compiler = find_compiler()
        assert compiler is not None
        fd = r244.default_fd()
        assert fd is not None
        source = ROOT / "tests/macos/cheeseburger_rpm_r272_reader_pipeline.cpp"
        with tempfile.TemporaryDirectory(prefix="r273-pipeline-") as td:
            tmp = Path(td)
            modules = tmp / "modules"
            modules.mkdir()
            r244.extract_fixture_modules(fd, modules)
            exe = tmp / "pipeline"
            output = tmp / "pipeline.txt"
            cmd = [*compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-Wno-null-arithmetic", "-Wno-unused-function",
                   "-I", str(ROOT / "tests/macos/r249_stubs"),
                   "-I", str(ROOT / "tests/macos/r244_stubs"),
                   "-I", str(ROOT / "tools/rpm-trace-probe/uefi-r272"),
                   "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                   str(source), "-o", str(exe)]
            cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            rp = subprocess.run([str(exe), str(modules), str(output)],
                                cwd=ROOT, capture_output=True, text=True, timeout=120)
            self.assertEqual(rp.returncode, 0, rp.stderr)
            text = output.read_text(encoding="utf-8")

        wrapper = extract_scenario(text, "wrapper_only_valid_npa")
        self.assertIn("CB-REBS assess ok=1 fmt=1 sealed=1 crc=1 ident=1 complete=1 order=1 attempt=1 alloc=1", wrapper)
        self.assertIn("CB-REBS ev seq=5 att=1 stage=256 flags=8020001", wrapper)
        self.assertIn("CB-REBS evx seq=5 c2=1,0,0,3", wrapper)
        self.assertIn("CB-REBS glink outcome=6 history=0 coverage=0 local=0", wrapper)
        self.assertEqual(sum(1 for line in wrapper.splitlines() if "CB-REBS ev seq=" in line), 7)
        self.assertEqual(sum(1 for line in wrapper.splitlines() if "CB-REBS evx seq=" in line), 7)

        report = cb.interpret_bytes(wrapper.encode("utf-8"), source_name="r273-wrapper")
        self.assertEqual(report["block_count"], 1)
        block = report["blocks"][0]
        self.assertTrue(block["capture_valid"])
        self.assertTrue(block["record_integrity_valid"])
        self.assertTrue(block["identity_valid"])
        self.assertTrue(block["capture_complete"])
        self.assertTrue(block["allocation_verified"])
        self.assertFalse(block["acceptance_ready"])
        self.assertFalse(report["source_consistency_checked"])
        self.assertFalse(block["single_capture_ready"])
        self.assertFalse(block["source_consistency"]["checked"])
        self.assertEqual(block["contradictions"], [])
        self.assertIn("glink_wrapper_only_not_body", block["reasons"])
        self.assertTrue(block["event_audit"]["all_events_visible"])
        self.assertTrue(block["event_audit"]["event_extensions_consistent"])
        self.assertEqual(block["event_audit"]["extended_event_field_count"], 7)
        glink = block["glink_handoff"]
        self.assertTrue(glink["present"])
        self.assertTrue(glink["summary_present"])
        self.assertTrue(glink["wrapper_only"])
        self.assertFalse(glink["cleanup_coverage"])
        self.assertFalse(glink["body_coverage"])
        self.assertFalse(glink["body_path_complete"])
        self.assertEqual(glink["evidence_scope"], "wrapper_only_not_body")
        self.assertFalse(glink["raw_event_fields_complete"] is False)
        self.assertTrue(glink["supported_stages_only"])
        probe = next(e for e in block["events"] if e["stage"] == 0x100)
        self.assertEqual(probe["flags"], 0x08020001)
        self.assertEqual(probe["counts_second"], [1, 0, 0, 3])
        self.assertEqual(probe["callback_address"] - probe["image_base"], 0x1464)
        self.assertIsNotNone(probe["tick"])

        # An explicitly known wrapper cannot be promoted by changing only its
        # summary to a positive coverage claim.
        promoted = wrapper.replace(
            "CB-REBS glink outcome=6 history=0 coverage=0 local=0 tx=0 zero=0 post=0 blockers=00007180 attempt=1 wrapper=1",
            "CB-REBS glink outcome=2 history=2 coverage=1 local=1 tx=1 zero=1 post=0 blockers=00003000 attempt=1 wrapper=1",
        )
        pb = cb.interpret_bytes(promoted.encode("utf-8"))["blocks"][0]
        self.assertFalse(pb["acceptance_ready"])
        self.assertFalse(pb["glink_handoff"]["body_coverage"])
        self.assertIn("wrapper_claimed_cleanup_coverage", pb["glink_handoff"]["problems"])

        # Unknown stages are not admitted through a generic pass-through.
        unsupported = wrapper.replace("stage=256 flags=8020001", "stage=4660 flags=8020001")
        ub = cb.interpret_bytes(unsupported.encode("utf-8"))["blocks"][0]
        self.assertFalse(ub["acceptance_ready"])
        self.assertFalse(ub["glink_handoff"]["supported_stages_only"])
        self.assertFalse(ub["glink_handoff"]["body_coverage"])
        self.assertIn("glink_custom_stage_unsupported", ub["reasons"])

        # Missing the XNU handoff summary cannot be treated as body coverage.
        no_summary = "\n".join(
            line for line in wrapper.splitlines()
            if not line.startswith("CB-REBS glink ")
        ) + "\n"
        nb = cb.interpret_bytes(no_summary.encode("utf-8"))["blocks"][0]
        self.assertFalse(nb["acceptance_ready"])
        self.assertFalse(nb["glink_handoff"]["summary_present"])
        self.assertFalse(nb["glink_handoff"]["body_coverage"])
        self.assertIn("glink_assess_summary_missing", nb["reasons"])

        # Dropping only evx payload fields keeps the base record valid but
        # prevents positive body authorization.
        no_evx = "\n".join(
            line for line in wrapper.splitlines()
            if not line.startswith("CB-REBS evx ")
        ) + "\n"
        eb = cb.interpret_bytes(no_evx.encode("utf-8"))["blocks"][0]
        self.assertFalse(eb["acceptance_ready"])
        self.assertFalse(eb["glink_handoff"]["body_coverage"])
        self.assertIn("glink_event_extended_fields_missing", eb["reasons"])

        # Exact pre-adapter XNU shape: the old reader printed the 7 base event
        # lines (with stage=256 and full flags) but neither evx nor glink.
        old_xnu = "\n".join(
            line for line in wrapper.splitlines()
            if not line.startswith("CB-REBS evx ")
            and not line.startswith("CB-REBS glink ")
        ) + "\n"
        ob = cb.interpret_bytes(old_xnu.encode("utf-8"))["blocks"][0]
        self.assertTrue(ob["capture_valid"])
        self.assertFalse(ob["acceptance_ready"])
        self.assertTrue(ob["glink_handoff"]["wrapper_only"])
        self.assertFalse(ob["glink_handoff"]["summary_present"])
        self.assertFalse(ob["glink_handoff"]["raw_event_fields_complete"])
        self.assertFalse(ob["glink_handoff"]["body_coverage"])
        self.assertIn("glink_event_extended_fields_missing", ob["reasons"])
        self.assertIn("glink_assess_summary_missing", ob["reasons"])


class R273ParserSeparationTests(unittest.TestCase):
    def test_legacy_r264_style_record_has_no_glink_extension_requirement(self):
        raw = (ROOT / "tests/fixtures/rpm_ebs/synthetic_r241_positive.txt").read_bytes()
        block = cb.interpret_bytes(raw)["blocks"][0]
        self.assertTrue(block["capture_valid"])
        self.assertTrue(block["acceptance_ready"])
        self.assertFalse(block["glink_handoff"]["present"])
        self.assertTrue(block["glink_handoff"]["legacy_compatible"])

    def test_body_positive_cross_validation_rejects_summary_and_tick_conflicts(self):
        base = body_positive_fixture().decode("utf-8")
        cases = {
            "summary_tx_zero_mismatch": base.replace(
                "tx=1 zero=1", "tx=0 zero=0"),
            "summary_post_mismatch": base.replace(
                "tx=1 zero=1 post=0", "tx=1 zero=1 post=1"),
            "summary_history_mismatch": base.replace(
                "outcome=2 history=2", "outcome=2 history=0"),
            "event_tick_order_mismatch": base.replace("tick=160", "tick=99"),
            "summary_attempt_mismatch": base.replace(
                "attempt=1 wrapper=0", "attempt=2 wrapper=0"),
            "probe_exit_open_mismatch": base.replace(
                "CB-REBS ev seq=9 att=1 stage=261 flags=4010001 fail=0 c=1,1,0,1",
                "CB-REBS ev seq=9 att=1 stage=261 flags=4010001 fail=0 c=1,2,0,1"),
            "probe_exit_post_mismatch": base.replace(
                "CB-REBS evx seq=9 c2=1,1,0,0",
                "CB-REBS evx seq=9 c2=1,1,1,0"),
        }
        for name, raw in cases.items():
            with self.subTest(name=name):
                block = cb.interpret_bytes(raw.encode("utf-8"))["blocks"][0]
                self.assertTrue(block["capture_valid"])
                self.assertFalse(block["acceptance_ready"])
                glink = block["glink_handoff"]
                self.assertFalse(glink["body_coverage"])
                self.assertFalse(glink["body_path_complete"])
                self.assertTrue(glink["problems"] or block["reasons"])

    def test_synthetic_body_positive_is_distinct_from_wrapper_only(self):
        report = cb.interpret_bytes(body_positive_fixture())
        self.assertTrue(report["synthetic_marker"])
        block = report["blocks"][0]
        self.assertTrue(block["capture_valid"])
        self.assertTrue(block["acceptance_ready"])
        self.assertTrue(block["event_audit"]["all_events_visible"])
        self.assertEqual(block["event_audit"]["extended_event_field_count"], 11)
        self.assertEqual(block["contradictions"], [])
        self.assertEqual(block["reasons"], [])
        self.assertEqual(block["warnings"], [])
        glink = block["glink_handoff"]
        self.assertTrue(glink["present"])
        self.assertFalse(glink["wrapper_only"])
        self.assertTrue(glink["cleanup_coverage"])
        self.assertTrue(glink["body_coverage"])
        self.assertTrue(glink["body_path_complete"])
        self.assertEqual(glink["evidence_scope"], "body_coverage_complete")


if __name__ == "__main__":
    unittest.main()
