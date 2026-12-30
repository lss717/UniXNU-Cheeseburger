from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for entry in (str(ROOT / "scripts"), str(ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from unixnu.devicetree import node as adt_node  # noqa: E402
import cheeseburger_bt_diag_verify as verifier  # noqa: E402


def _adt(debug: int = 1, serial: int = 1, include_log: bool = True) -> bytes:
    if not include_log:
        return adt_node("root", [], [adt_node("chosen", [], [])])
    log = adt_node("unixnu-log", [
        ("debug", struct.pack("<I", debug)),
        ("serial", struct.pack("<I", serial)),
    ])
    return adt_node("root", [], [adt_node("chosen", [], [log])])


def _board_args() -> list[str]:
    document = tomllib.loads((ROOT / "devices/cheeseburger/board.toml").read_text(encoding="utf-8"))

    def find(value, key):
        if isinstance(value, dict):
            for name, child in value.items():
                if name == key:
                    return child
                found = find(child, key)
                if found is not None:
                    return found
        return None

    kernel_args = find(document, "kernel_args")
    assert isinstance(kernel_args, list)
    # Each fixture supplies these separately to exercise missing arguments.
    return [arg for arg in kernel_args if arg.partition("=")[0] not in ("cufsroot", "offline-scaler-cpu")]


def _args(mode: str = "b2", prefix: tuple[str, ...] = ("cufsroot=1", "offline-scaler-cpu=1")) -> str:
    extra = [f"cb-bt-{mode}=1"] if mode else []
    return " ".join([*prefix, *extra, *_board_args()])


class BluetoothDiagReadbackTests(unittest.TestCase):
    def test_valid_b2_image_passes(self) -> None:
        report = verifier.evaluate(_args("b2"), _adt())
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["bt_mode"], "b2")
        self.assertEqual(report["debug"], 1)
        self.assertEqual(report["serial"], 1)
        self.assertTrue(report["cufsroot"])
        self.assertTrue(report["offline_scaler_cpu"])
        self.assertTrue(report["experiment_mutual_exclusion"])

    def test_valid_b3a_image_passes(self) -> None:
        report = verifier.evaluate(_args("b3a"), _adt(), required_mode="b3a")
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["bt_mode"], "b3a")

    def test_valid_b3b_image_passes(self) -> None:
        report = verifier.evaluate(_args("b3b"), _adt(), required_mode="b3b")
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["bt_mode"], "b3b")

    def test_valid_b3b2_image_passes(self) -> None:
        report = verifier.evaluate(_args("b3b2"), _adt(), required_mode="b3b2")
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["bt_mode"], "b3b2")

    def test_valid_b4_status_image_passes(self) -> None:
        report = verifier.evaluate(_args("b4-status"), _adt(),
                                   required_mode="b4-status")
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["bt_mode"], "b4-status")

    def test_required_mode_is_enforced(self) -> None:
        report = verifier.evaluate(_args("b2"), _adt(), required_mode="b3a")
        self.assertFalse(report["ok"])

    def test_missing_cufsroot_is_rejected(self) -> None:
        report = verifier.evaluate(
            _args("b2", prefix=("offline-scaler-cpu=1",)), _adt())
        self.assertFalse(report["ok"])
        self.assertTrue(any("cufsroot=1" in error for error in report["errors"]))

    def test_missing_offline_scaler_is_rejected(self) -> None:
        report = verifier.evaluate(
            _args("b2", prefix=("cufsroot=1",)), _adt())
        self.assertFalse(report["ok"])
        self.assertTrue(any("offline-scaler-cpu=1" in error for error in report["errors"]))

    def test_missing_bluetooth_diag_is_rejected(self) -> None:
        report = verifier.evaluate(_args("", ), _adt())
        self.assertFalse(report["ok"])
        self.assertTrue(any("Bluetooth diagnostic selection" in error for error in report["errors"]))

    def test_both_bluetooth_diags_are_rejected(self) -> None:
        for pair in (("cb-bt-b2=1", "cb-bt-b3a=1"),
                     ("cb-bt-b2=1", "cb-bt-b3b=1"),
                     ("cb-bt-b3a=1", "cb-bt-b3b=1"),
                     ("cb-bt-b3b=1", "cb-bt-b3b2=1"),
                     ("cb-bt-b3b2=1", "cb-bt-b4-status=1")):
            args = " ".join(["cufsroot=1", "offline-scaler-cpu=1", *pair, *_board_args()])
            report = verifier.evaluate(args, _adt())
            self.assertFalse(report["ok"], pair)
            self.assertTrue(any("conflicting Bluetooth diagnostics" in error
                                for error in report["errors"]))
            self.assertIsNone(report["bt_mode"])

    def test_zero_valued_bt_diag_is_rejected(self) -> None:
        args = " ".join(["cufsroot=1", "offline-scaler-cpu=1", "cb-bt-b2=0", *_board_args()])
        report = verifier.evaluate(args, _adt())
        self.assertFalse(report["ok"])

    def test_debug_and_serial_must_be_one(self) -> None:
        for debug, serial in ((0, 1), (1, 0), (0, 0)):
            report = verifier.evaluate(_args("b2"), _adt(debug=debug, serial=serial))
            self.assertFalse(report["ok"], (debug, serial))
        report = verifier.evaluate(_args("b2"), _adt(include_log=False))
        self.assertFalse(report["ok"])

    def test_oversized_command_line_is_rejected(self) -> None:
        args = _args("b2")
        capacity = len(args.encode("utf-8")) + 1 - 1  # one byte short with NUL
        report = verifier.evaluate(args, _adt(), capacity=capacity)
        self.assertFalse(report["ok"])
        self.assertTrue(any("over" in error for error in report["errors"]))

    def test_conflicting_experiments_are_rejected(self) -> None:
        for conflict in ("w1=1", "cufsmodem=1", "cufsmodemrehearse=1",
                         "cufsmodemverify=1", "cufsmodeminspect=1",
                         "cb-gpu-a2b24=1", "cb-bt-other=1"):
            args = _args("b2") + " " + conflict
            report = verifier.evaluate(args, _adt())
            self.assertFalse(report["ok"], conflict)

    def test_cli_args_string_roundtrip_and_failure_exit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-diag-verify-") as directory:
            adt_path = Path(directory) / "adt.bin"
            adt_path.write_bytes(_adt())
            output = Path(directory) / "report.json"
            ok = subprocess.run([
                sys.executable, str(ROOT / "scripts/cheeseburger_bt_diag_verify.py"),
                "--args-string", _args("b3a", prefix=("offline-scaler-cpu=1",)),
                "--adt", str(adt_path), "--output", str(output),
            ], capture_output=True, text=True, timeout=30)
            self.assertEqual(ok.returncode, 1, ok.stdout + ok.stderr)
            self.assertFalse(json.loads(output.read_text(encoding="utf-8"))["ok"])
            good = subprocess.run([
                sys.executable, str(ROOT / "scripts/cheeseburger_bt_diag_verify.py"),
                "--args-string", _args("b3a"), "--adt", str(adt_path),
                "--require-mode", "b3a", "--output", str(output),
            ], capture_output=True, text=True, timeout=30)
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            self.assertTrue(json.loads(output.read_text(encoding="utf-8"))["ok"])


if __name__ == "__main__":
    unittest.main()
