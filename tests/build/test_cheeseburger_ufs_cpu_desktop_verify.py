from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for entry in (str(ROOT / "scripts"), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import cheeseburger_ufs_cpu_desktop_verify as verifier  # noqa: E402
from unixnu.command_line import validate_entries  # noqa: E402

BASE = "rd=md0-ufs sheng-data-persist=2 cpus=8 smp=1 sheng-pmgr=2"
PREFIX = "cufsroot=1 offline-scaler-cpu=1 "


class UfsCpuDesktopReadbackTests(unittest.TestCase):
    def test_corrected_r232a_style_args_pass(self) -> None:
        report = verifier.evaluate(PREFIX + BASE)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["profile"], "cheeseburger-ufs-cpu-desktop")
        self.assertEqual(report["required_token_counts"]["cufsroot"], ["cufsroot=1"])
        self.assertEqual(report["required_token_counts"]["offline-scaler-cpu"],
                         ["offline-scaler-cpu=1"])

    def test_original_r232_missing_both_args_is_rejected(self) -> None:
        report = verifier.evaluate(BASE)
        self.assertFalse(report["ok"])
        self.assertIn("missing cufsroot=1", report["errors"])
        self.assertIn("missing offline-scaler-cpu=1", report["errors"])

    def test_missing_each_required_arg_is_rejected(self) -> None:
        missing_cufsroot = verifier.evaluate("offline-scaler-cpu=1 " + BASE)
        self.assertFalse(missing_cufsroot["ok"])
        self.assertTrue(any("cufsroot=1" in error for error in missing_cufsroot["errors"]))

        missing_scaler = verifier.evaluate("cufsroot=1 " + BASE)
        self.assertFalse(missing_scaler["ok"])
        self.assertTrue(any("offline-scaler-cpu=1" in error
                            for error in missing_scaler["errors"]))

    def test_duplicate_required_args_are_rejected(self) -> None:
        for prefix in (
                PREFIX + "cufsroot=1 ",
                PREFIX + "offline-scaler-cpu=1 "):
            report = verifier.evaluate(prefix + BASE)
            self.assertFalse(report["ok"], prefix)
            self.assertTrue(any("duplicate/ambiguous" in error
                                for error in report["errors"]))

    def test_conflicting_values_are_rejected(self) -> None:
        for tokens in ("cufsroot=0 offline-scaler-cpu=1",
                       "cufsroot=1 offline-scaler-cpu=0",
                       "-cufsroot=1 offline-scaler-cpu=1"):
            report = verifier.evaluate(tokens + " " + BASE)
            self.assertFalse(report["ok"], tokens)
            self.assertTrue(any("conflicting" in error for error in report["errors"]))

    def test_capacity_boundary_includes_nul(self) -> None:
        line = PREFIX + BASE
        exact = len(line.encode("ascii")) + 1
        self.assertTrue(verifier.evaluate(line, capacity=exact)["ok"])
        report = verifier.evaluate(line, capacity=exact - 1)
        self.assertFalse(report["ok"])
        self.assertTrue(any("including NUL" in error for error in report["errors"]))

    def test_embedded_nul_and_non_ascii_are_rejected(self) -> None:
        nul = verifier.evaluate(PREFIX + BASE + "\x00")
        self.assertFalse(nul["ok"])
        self.assertTrue(any("embedded NUL" in error for error in nul["errors"]))
        unicode = verifier.evaluate(PREFIX + BASE + " 参数")
        self.assertFalse(unicode["ok"])
        self.assertTrue(any("not ASCII" in error for error in unicode["errors"]))

    def test_generic_validator_does_not_force_the_profile_args(self) -> None:
        accepted = validate_entries({"entry": [{"type": "xnu", "id": "xnu",
                                                "args": "console=ttyS0 debug=1"}]})
        self.assertEqual(accepted[0]["line"], "console=ttyS0 debug=1")

    def test_cli_args_string_roundtrip_and_failure_exit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ufs-cpu-desktop-") as directory:
            output = Path(directory) / "report.json"
            good = subprocess.run([
                sys.executable, str(ROOT / "scripts/cheeseburger_ufs_cpu_desktop_verify.py"),
                "--args-string", PREFIX + BASE, "--output", str(output),
            ], capture_output=True, text=True, timeout=30)
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            self.assertTrue(json.loads(output.read_text(encoding="utf-8"))["ok"])
            bad = subprocess.run([
                sys.executable, str(ROOT / "scripts/cheeseburger_ufs_cpu_desktop_verify.py"),
                "--args-string", BASE, "--output", str(output),
            ], capture_output=True, text=True, timeout=30)
            self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
            self.assertFalse(json.loads(output.read_text(encoding="utf-8"))["ok"])


if __name__ == "__main__":
    unittest.main()
