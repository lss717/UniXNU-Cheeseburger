from __future__ import annotations

import json
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import cheeseburger_bt_power_probe as probe  # noqa: E402


def _pad4(value: bytes) -> bytes:
    return value + bytes(-len(value) % 4)


def _fdt_blob() -> bytes:
    """Build a tiny FDT with one BT node, S3/S4 regulators and UART3."""
    strings = bytearray()

    def name_off(name: str) -> int:
        raw = name.encode() + b"\0"
        at = strings.find(raw)
        if at >= 0:
            return at
        at = len(strings)
        strings.extend(raw)
        return at

    def prop(name: str, value: bytes) -> bytes:
        return struct.pack(">III", 3, len(value), name_off(name)) + _pad4(value)

    def begin(name: str) -> bytes:
        return struct.pack(">I", 1) + _pad4(name.encode() + b"\0")

    def node(name: str, properties: list[tuple[str, bytes]], children: list[bytes]) -> bytes:
        out = begin(name)
        for key, value in properties:
            out += prop(key, value)
        out += b"".join(children)
        out += struct.pack(">I", 2)
        return out

    p_s3 = 101
    p_s4 = 102
    s3 = node("pm8998_s3", [
        ("phandle", struct.pack(">I", p_s3)),
        ("regulator-name", b"pm8998_s3\0"),
        ("regulator-min-microvolt", struct.pack(">I", 1352000)),
        ("regulator-max-microvolt", struct.pack(">I", 1352000)),
        ("qcom,set", struct.pack(">I", 3)),
    ], [])
    s4 = node("pm8998_s4", [
        ("phandle", struct.pack(">I", p_s4)),
        ("regulator-name", b"pm8998_s4\0"),
        ("regulator-min-microvolt", struct.pack(">I", 1800000)),
        ("regulator-max-microvolt", struct.pack(">I", 1800000)),
        ("qcom,set", struct.pack(">I", 3)),
    ], [])
    regulators = node("regulators", [], [s3, s4])
    bt = node("bt_wcn3990", [
        ("phandle", struct.pack(">I", 10)),
        ("compatible", b"qca,wcn3990\0"),
        ("qca,bt-vdd-io-supply", struct.pack(">I", p_s3)),
        ("qca,bt-vdd-io-voltage-level", struct.pack(">II", 1352000, 1352000)),
        ("serial-number", b"DEVICE-SERIAL-LEAK\0"),
    ], [])
    vendor = node("vendor", [], [bt])
    camera = node("camera@0", [
        ("cam_vdig-supply", struct.pack(">I", p_s3)),
    ], [])
    uart = node("serial@c171000", [
        ("compatible", b"qcom,msm-hsuart-v14\0"),
        ("reg", struct.pack(">III", 0, 0x0C171000, 0x200)),
        ("status", b"okay\0"),
    ], [])
    soc = node("soc", [
        ("#address-cells", struct.pack(">I", 2)),
        ("#size-cells", struct.pack(">I", 1)),
    ], [uart, camera])
    root = node("", [
        ("model", b"OnePlus 5\0"),
        ("compatible", b"oneplus,cheeseburger\0qcom,msm8998\0"),
        ("qcom,board-id", struct.pack(">IIII", 8, 0, 16859, 24)),
        ("serial-number", b"DEVICE-SERIAL-LEAK\0"),
    ], [vendor, regulators, soc])
    struct_blob = root + struct.pack(">I", 9)
    header_size = 40
    rsv = bytes(16)
    off_struct = header_size + len(rsv)
    off_strings = off_struct + len(struct_blob)
    total = off_strings + len(strings)
    header = struct.pack(">10I", 0xD00DFEED, total, off_struct, off_strings,
                         header_size, 17, 16, 0, len(strings), len(struct_blob))
    return header + rsv + struct_blob + bytes(strings)


def _summary_text(use_s3: int, use_s4: int, s3_consumer: str = "bt_wcn3990") -> str:
    return f''' regulator                      use open bypass voltage current     min     max
-------------------------------------------------------------------------------
 pm8998_s3                       {use_s3:3d}    {use_s3:2d}      0  1352mV    0mA  1352mV  1352mV
    {s3_consumer:<30s}      1352mV  1352mV
    camera@0                          1352mV  1352mV
 pm8998_s4                       {use_s4:3d}    {use_s4:2d}      0  1800mV    0mA  1800mV  1800mV
    ufshc                             1800mV  1800mV
'''


def _tagged(items: list[dict[str, object]], tag: str) -> str:
    out = []
    for item in items:
        first = item.get("sysfs_path", "/sys/class/x/0")
        out.append(f"{tag} {first}")
        for key, value in item.items():
            if key == "sysfs_path":
                continue
            out.append(f"@@FIELD {key}={value}")
    return "\n".join(out) + "\n"


def _fake_outputs(*, regulators_rc: int = 0, debug_rc: int = 0,
                  fdt_ok: bool = True) -> dict[str, probe.RunResult]:
    reg = [
        {"sysfs_path": "/sys/class/regulator/regulator.1", "name": "pm8998_s3",
         "type": "voltage", "state": "enabled", "microvolts": 1352000,
         "min_microvolts": 1352000, "max_microvolts": 1352000,
         "num_users": 2},
        {"sysfs_path": "/sys/class/regulator/regulator.2", "name": "pm8998_s4",
         "type": "voltage", "state": "disabled", "microvolts": 0,
         "min_microvolts": 1800000, "max_microvolts": 1800000,
         "num_users": 0},
    ]
    rfk = [
        {"sysfs_path": "/sys/class/rfkill/rfkill0", "name": "phy0", "type": "wlan",
         "soft": 0, "hard": 0},
        {"sysfs_path": "/sys/class/rfkill/rfkill1", "name": "hci0", "type": "bluetooth",
         "soft": 0, "hard": 0},
    ]
    reg_summary = _summary_text(2, 0)
    reg_debug = f"@@BEGIN /sys/kernel/debug/regulator/regulator_summary\n{reg_summary}\n@@END /sys/kernel/debug/regulator/regulator_summary\n"
    clock = ("@@BEGIN /sys/kernel/debug/clk/clk_summary\n"
             "   clk_gcc_blsp1_uart3_apps_clk  0 0 7372800 0 0\n"
             "   clk_gcc_blsp1_ahb_clk         1 1 19200000 0 0\n"
             "   unrelated_clk                  1 1 1000000 0 0\n"
             "@@END /sys/kernel/debug/clk/clk_summary\n")
    pin = ("@@BEGIN /sys/kernel/debug/pinctrl/3400000.pinctrl/pinmux-pins\n"
           "pin 45 (gpio45): mux blsp_uart3_a\n"
           "pin 46 (gpio46): mux blsp_uart3_a\n"
           "pin 47 (gpio47): mux blsp_uart3_a\n"
           "pin 48 (gpio48): mux blsp_uart3_a\n"
           "pin 49 (gpio49): gpio\n"
           "@@END /sys/kernel/debug/pinctrl/3400000.pinctrl/pinmux-pins\n")
    net = "@@NET /sys/class/net/wlan0\n@@FIELD operstate=up\n@@FIELD flags=0x1003\n"
    dmesg = ("[ 1.0] bluetooth wcn3990 pm8998_s3 enabled serial=DEVICE-SERIAL-LEAK "
             "mac=AA:BB:CC:DD:EE:FF\n"
             "[ 2.0] unrelated line\n")
    logcat = "I bt: hci0 rfkill bluetooth on\n"
    base = {
        "get_state": probe.RunResult(0, b"device\n", b""),
        "getprop ro.product.device": probe.RunResult(0, b"cheeseburger\n", b""),
        "getprop ro.product.model": probe.RunResult(0, b"ONEPLUS A5000\n", b""),
        "getprop ro.product.name": probe.RunResult(0, b"OnePlus5\n", b""),
        "getprop ro.boot.hardware": probe.RunResult(0, b"qcom\n", b""),
        "cat /proc/sys/kernel/random/boot_id": probe.RunResult(
            0, b"11111111-2222-3333-4444-555555555555\n", b""),
        "cat /sys/firmware/fdt": probe.RunResult(0, _fdt_blob() if fdt_ok else b"denied", b""),
        "cat /proc/device-tree/model": probe.RunResult(0, b"OnePlus 5\0", b""),
        "cat /proc/device-tree/compatible": probe.RunResult(
            0, b"oneplus,cheeseburger\0qcom,msm8998\0", b""),
        "cat /proc/device-tree/qcom,board-id": probe.RunResult(
            0, struct.pack(">IIII", 8, 0, 16859, 24), b""),
    }
    base.update({
        probe._REGULATOR_SCRIPT: probe.RunResult(0, _tagged(reg, "@@REGULATOR").encode(), b""),
        probe._RFKILL_SCRIPT: probe.RunResult(0, _tagged(rfk, "@@RFKILL").encode(), b""),
        probe._REGULATOR_DEBUG_SCRIPT: probe.RunResult(0, reg_debug.encode(), b""),
        probe._CLOCK_DEBUG_SCRIPT: probe.RunResult(0, clock.encode(), b""),
        probe._PINCTRL_DEBUG_SCRIPT: probe.RunResult(0, pin.encode(), b""),
        probe._NET_WIFI_SCRIPT: probe.RunResult(0, net.encode(), b""),
        "settings get global bluetooth_on": probe.RunResult(0, b"0\n", b""),
        "settings get global wifi_on": probe.RunResult(0, b"1\n", b""),
        "dumpsys bluetooth_manager": probe.RunResult(
            0, b"Bluetooth Status\n  enabled: false\n  state: OFF\n", b""),
        "dmesg": probe.RunResult(0, dmesg.encode(), b""),
        "logcat -d -b main -b system -b kernel -t 400": probe.RunResult(
            0, logcat.encode(), b""),
    })
    if regulators_rc:
        base[probe._REGULATOR_SCRIPT] = probe.RunResult(
            regulators_rc, b"", b"permission denied")
    if debug_rc:
        for key in (probe._REGULATOR_DEBUG_SCRIPT, probe._CLOCK_DEBUG_SCRIPT,
                    probe._PINCTRL_DEBUG_SCRIPT):
            base[key] = probe.RunResult(debug_rc, b"", b"permission denied")
    return base


def _minimal_snapshot(*, phase: str, boot: str, board_match: str = "expected",
                      s3_state: str = "enabled", s3_use: int = 2,
                      s4_state: str = "disabled", s4_use: int = 0,
                      include_s4_binding: bool = False,
                      wifi_soft: int = 0) -> dict:
    supplies = [
        {"property": "qca,bt-vdd-io-supply", "regulator_name": "pm8998_s3",
         "regulator_path": "/soc/regulator/s3", "rail": "s3",
         "voltage_level_uv": [1352000, 1352000],
         "min_microvolt": 1352000, "max_microvolt": 1352000,
         "qcom_set": 3,
         "shared_consumers": [{"path": "/soc/camera@0",
                               "property": "cam_vdig-supply"}]},
    ]
    if include_s4_binding:
        supplies.append({
            "property": "vddio-supply", "regulator_name": "pm8998_s4",
            "regulator_path": "/soc/regulator/s4", "rail": "s4",
            "min_microvolt": 1800000, "max_microvolt": 1800000,
            "qcom_set": 3, "shared_consumers": [],
        })
    regions = [
        {"name": "pm8998_s3", "rail": "s3", "state": s3_state,
         "use_count": s3_use, "num_users": s3_use,
         "microvolts": 1352000 if s3_state == "enabled" else 0},
        {"name": "pm8998_s4", "rail": "s4", "state": s4_state,
         "use_count": s4_use, "num_users": s4_use,
         "microvolts": 1800000 if s4_state == "enabled" else 0},
    ]
    summary = [
        {"name": "pm8998_s3", "rail": "s3", "use_count": s3_use,
         "children": [{"text": "bt_wcn3990 1352mV 1352mV"},
                      {"text": "camera@0 1352mV 1352mV"}]},
        {"name": "pm8998_s4", "rail": "s4", "use_count": s4_use,
         "children": [{"text": "ufshc 1800mV 1800mV"}]},
    ]
    return {
        "schema": probe.SCHEMA,
        "kind": probe.KIND_SNAPSHOT,
        "phase": phase,
        "captured_utc": "2026-12-28T08:00:00Z",
        "device_identity": {"boot_id_sha256": boot,
                            "serial_persisted": False,
                            "boot_id_persisted": False},
        "board": {"match": {"match": board_match, "reasons": ["test"]}},
        "device_tree": {"status": "ok",
                        "summary": {"bluetooth_nodes": [{"supplies": supplies}]}},
        "regulators": {"status": "ok", "entries": regions, "summary": summary},
        "rfkill": {"status": "ok", "entries": [
            {"name": "phy0", "type": "wlan", "soft": wifi_soft, "hard": 0},
            {"name": "hci0", "type": "bluetooth", "soft": 0, "hard": 0},
        ]},
        "android_settings": {"bluetooth_on": 0, "wifi_on": 1},
        "bluetooth_service": {"status": "ok", "state_lines": []},
        "wifi": {"rfkill": [
            {"name": "phy0", "type": "wlan", "soft": wifi_soft, "hard": 0},
        ], "net": [{"interface": "wlan0", "operstate": "up", "flags": 4099}]},
        "bluetooth": {"rfkill": [
            {"name": "hci0", "type": "bluetooth", "soft": 0, "hard": 0},
        ]},
        "pinctrl": {"status": "ok", "gpio45_48_lines": [
            "pin 45 (gpio45): mux blsp_uart3_a",
            "pin 46 (gpio46): mux blsp_uart3_a",
            "pin 47 (gpio47): mux blsp_uart3_a",
            "pin 48 (gpio48): mux blsp_uart3_a",
        ]},
        "clocks": {"status": "ok", "uart3_related_lines": [
            "clk_gcc_blsp1_uart3_apps_clk 1 1 7372800",
            "clk_gcc_blsp1_ahb_clk 1 1 19200000",
        ]},
        "sources": {
            "regulators": {"status": "ok"},
            "regulator_debug": {"status": "ok"},
            "rfkill": {"status": "ok"},
            "clock_debug": {"status": "ok"},
            "pinctrl_debug": {"status": "ok"},
            "fdt": {"status": "ok"},
            "settings_bluetooth": {"status": "ok"},
            "settings_wifi": {"status": "ok"},
            "bluetooth_dumpsys": {"status": "ok"},
        },
    }


class BluetoothPowerProbeTests(unittest.TestCase):
    def test_static_reference_records_s3_s4_and_pin_preconditions(self) -> None:
        vendor = probe.STATIC_REFERENCE["vendor"]
        mainline = probe.STATIC_REFERENCE["mainline"]
        self.assertEqual(vendor["supply_properties"]["qca,bt-vdd-io-supply"],
                         "pm8998_s3")
        self.assertEqual(mainline["resolved_regulators"]["vddio-supply"],
                         "vreg_s4a_1p8")
        self.assertEqual(len(mainline["supply_properties"]), 4)
        self.assertTrue(mainline["legacy_path_gets_all_four_supplies"])
        pins = {row["gpio"]: row for row in probe.PIN_PRECONDITIONS}
        self.assertEqual(sorted(pins), [45, 46, 47, 48])
        self.assertIn("AP output", pins[45]["direction"])
        self.assertIn("AP input", pins[46]["direction"])
        self.assertIn("AP input", pins[47]["direction"])
        self.assertIn("AP output", pins[48]["direction"])
        self.assertIn("back-feed", pins[45]["risk"])
        self.assertIn("back-feed", pins[48]["risk"])

    def test_fixed_commands_are_read_only(self) -> None:
        forbidden = re.compile(r"\b(su|sudo|setprop|svc|mount|umount|rm|dd|reboot)\b")
        for label, (mode, command, _binary) in probe.COMMAND_SPECS.items():
            if command is None:
                continue
            self.assertIsNone(forbidden.search(command), (label, command))
            self.assertNotIn("settings put", command, label)
            self.assertNotIn("settings delete", command, label)
            self.assertNotIn(">", command.replace("2>/dev/null", ""), label)
            self.assertNotIn("tee ", command, label)
            self.assertNotIn("chmod", command, label)
        self.assertEqual(probe.COMMAND_SPECS["fdt"][0], "exec-out")

    def test_capture_parses_sanitizes_and_never_persists_serial_or_boot_id(self) -> None:
        outputs = _fake_outputs()
        outputs["get_state"] = probe.RunResult(
            0, b"device\n", b"diagnostic echoed SECRET-SERIAL-42")
        recorded: list[list[str]] = []

        def fake_run(argv, *, timeout, max_bytes):
            recorded.append(list(argv))
            key = "get_state" if "get-state" in argv else argv[-1]
            return outputs[key]

        with mock.patch.object(probe, "_run_process", side_effect=fake_run):
            snap = probe.capture_snapshot(adb=["adb"], serial="SECRET-SERIAL-42",
                                          phase="on", include_logs=True)

        self.assertEqual(snap["phase"], "on")
        self.assertEqual(snap["board"]["match"]["match"], "expected")
        self.assertEqual(snap["device_tree"]["status"], "ok")
        supplies = snap["device_tree"]["summary"]["bluetooth_nodes"][0]["supplies"]
        self.assertEqual(supplies[0]["property"], "qca,bt-vdd-io-supply")
        self.assertEqual(supplies[0]["regulator_name"], "pm8998_s3")
        self.assertEqual(supplies[0]["voltage_level_uv"], [1352000, 1352000])
        self.assertEqual(supplies[0]["shared_consumers"][0]["path"], "/soc/camera@0")
        self.assertEqual(len(snap["regulators"]["entries"]), 2)
        self.assertTrue(any(b["rail"] == "s3" for b in snap["regulators"]["summary"]))
        self.assertEqual(snap["wifi"]["rfkill"][0]["type"], "wlan")
        self.assertEqual(snap["bluetooth"]["rfkill"][0]["type"], "bluetooth")
        self.assertTrue(any("uart3" in line for line in snap["clocks"]["uart3_related_lines"]))
        self.assertEqual(len(snap["pinctrl"]["gpio45_48_lines"]), 4)
        self.assertEqual(snap["wifi"]["net"][0]["operstate"], "up")
        self.assertEqual(snap["android_settings"]["bluetooth_on"], 0)
        self.assertEqual(snap["android_settings"]["wifi_on"], 1)
        self.assertIn("enabled: false", " ".join(snap["bluetooth_service"]["state_lines"]))
        self.assertEqual(snap["logs"]["dmesg"]["status"], "ok")
        dumped = json.dumps(snap)
        self.assertNotIn("SECRET-SERIAL-42", dumped)
        self.assertNotIn("11111111-2222-3333-4444-555555555555", dumped)
        self.assertNotIn("DEVICE-SERIAL-LEAK", dumped)
        self.assertNotIn("AA:BB:CC:DD:EE:FF", dumped)
        self.assertIn("<mac>", dumped)
        self.assertIn("<redacted>", dumped)
        # The transient -s selector is intentionally present on live adb
        # argv; the important guarantee is that it never appears in the file.
        self.assertTrue(any("SECRET-SERIAL-42" in " ".join(argv) for argv in recorded))
        self.assertFalse(any("su -c " in " ".join(argv) for argv in recorded))

    def test_existing_but_unreadable_sysfs_fields_are_denied(self) -> None:
        outputs = _fake_outputs()
        outputs[probe._REGULATOR_SCRIPT] = probe.RunResult(
            0, b"@@REGULATOR /sys/class/regulator/regulator.1\n"
               b"@@UNREADABLE_FIELD /sys/class/regulator/regulator.1/name\n", b"")
        outputs[probe._RFKILL_SCRIPT] = probe.RunResult(
            0, b"@@RFKILL /sys/class/rfkill/rfkill0\n"
               b"@@UNREADABLE_FIELD /sys/class/rfkill/rfkill0/name\n", b"")

        def fake_run(argv, *, timeout, max_bytes):
            key = "get_state" if "get-state" in argv else argv[-1]
            return outputs[key]

        with mock.patch.object(probe, "_run_process", side_effect=fake_run):
            snap = probe.capture_snapshot(adb=["adb"], include_logs=False)
        self.assertEqual(snap["regulators"]["status"], "denied")
        self.assertEqual(snap["rfkill"]["status"], "denied")
        self.assertEqual(snap["sources"]["regulators"]["unreadable_fields"], 1)
        self.assertFalse(snap["regulators"]["entries"][0].get("name"))

    def test_permission_denied_is_explicit_unknown_not_inference(self) -> None:
        outputs = _fake_outputs(regulators_rc=1, debug_rc=1, fdt_ok=False)
        outputs["cat /sys/firmware/fdt"] = probe.RunResult(
            1, b"", b"permission denied")

        def fake_run(argv, *, timeout, max_bytes):
            key = "get_state" if "get-state" in argv else argv[-1]
            return outputs[key]

        with mock.patch.object(probe, "_run_process", side_effect=fake_run):
            snap = probe.capture_snapshot(adb=["adb"], include_logs=False)
        self.assertEqual(snap["regulators"]["status"], "denied")
        self.assertEqual(snap["pinctrl"]["status"], "denied")
        self.assertEqual(snap["clocks"]["status"], "denied")
        self.assertEqual(snap["device_tree"]["status"], "denied")
        self.assertFalse(snap["regulators"]["entries"])

    def test_shared_s3_use_count_delta_does_not_claim_physical_identity(self) -> None:
        boot = "b" * 64
        off0 = _minimal_snapshot(phase="off-before", boot=boot,
                                 s3_state="enabled", s3_use=2)
        on = _minimal_snapshot(phase="on", boot=boot,
                               s3_state="enabled", s3_use=3)
        off1 = _minimal_snapshot(phase="off-after", boot=boot,
                                 s3_state="enabled", s3_use=2)
        report = probe.diff_snapshots(off0, on, off1)
        self.assertTrue(report["validity"]["stable"])
        self.assertEqual(report["rails"]["s3"]["classification"],
                         "shared_rail_use_count_delta")
        self.assertTrue(report["rails"]["s3"]["software_observed_runtime_delta"])
        self.assertEqual(report["rails"]["s3"]["use_delta_on"], 1)
        self.assertEqual(report["rails"]["s3"]["use_delta_after"], 0)
        self.assertFalse(report["rails"]["s4"]["software_observed_runtime_delta"])
        self.assertEqual(report["device_tree_binding"]["binding_resolution"],
                         "vendor_dt_s3_runtime_delta_observed_s4_not_observed")
        self.assertEqual(report["conclusion"]["overall"],
                         "runtime_binding_observed_physical_voltage_unproven")
        self.assertFalse(report["conclusion"]["physical_rail_voltage_resolved"])
        self.assertFalse(report["rails"]["s3"]["physical_voltage_measured"])

    def test_s4_delta_when_mainline_binding_present(self) -> None:
        boot = "c" * 64
        off0 = _minimal_snapshot(phase="off-before", boot=boot,
                                 s3_state="enabled", s3_use=2,
                                 s4_state="disabled", s4_use=0,
                                 include_s4_binding=True)
        on = _minimal_snapshot(phase="on", boot=boot,
                               s3_state="enabled", s3_use=2,
                               s4_state="enabled", s4_use=1,
                               include_s4_binding=True)
        off1 = _minimal_snapshot(phase="off-after", boot=boot,
                                 s3_state="enabled", s3_use=2,
                                 s4_state="disabled", s4_use=0,
                                 include_s4_binding=True)
        report = probe.diff_snapshots(off0, on, off1)
        self.assertEqual(report["rails"]["s4"]["classification"],
                         "state_off_on_off")
        self.assertEqual(report["device_tree_binding"]["binding_resolution"],
                         "mainline_dt_s4_runtime_delta_observed_s3_not_observed")
        self.assertTrue(report["device_tree_binding"]["s3_s4_same_physical_input"] == "not_proven")

    def test_privileged_mode_uses_existing_su_only_for_fixed_readonly_commands(self) -> None:
        outputs = _fake_outputs()
        recorded: list[list[str]] = []

        def fake_run(argv, *, timeout, max_bytes):
            recorded.append(list(argv))
            key = "get_state" if "get-state" in argv else argv[-1]
            # In privileged mode the last argv is "su -c '<fixed command>'".
            parts = shlex.split(key)
            if len(parts) >= 3 and parts[0] == "su" and parts[1] == "-c":
                key = parts[2]
            return outputs[key]

        with mock.patch.object(probe, "_run_process", side_effect=fake_run):
            snap = probe.capture_snapshot(adb=["adb"], serial="S", privileged=True,
                                          include_logs=False)
        self.assertEqual(snap["board"]["match"]["match"], "expected")
        for argv in recorded:
            if "get-state" in argv:
                self.assertNotIn("su -c ", " ".join(argv))
            else:
                self.assertTrue(argv[-1].startswith("su -c "), argv)
                self.assertNotIn("settings put", argv[-1])
                self.assertNotIn("setprop", argv[-1])
                self.assertNotIn(">", argv[-1].replace("2>/dev/null", ""))

    def test_denied_regulator_access_is_insufficient_not_no_delta(self) -> None:
        boot = "2" * 64
        snaps = []
        for phase in ("off-before", "on", "off-after"):
            snap = _minimal_snapshot(phase=phase, boot=boot)
            snap["regulators"] = {"status": "denied", "entries": [], "summary": []}
            snap["sources"]["regulators"] = {"status": "denied"}
            snap["android_settings"] = {"bluetooth_on": {"off-before": 0, "on": 1, "off-after": 0}[phase],
                                        "wifi_on": 1}
            snaps.append(snap)
        report = probe.diff_snapshots(*snaps)
        self.assertTrue(report["validity"]["stable"])
        self.assertFalse(report["validity"]["regulator_readable"])
        self.assertEqual(report["conclusion"]["overall"], "insufficient_runtime_access")
        self.assertEqual(report["device_tree_binding"]["binding_resolution"],
                         "unavailable_runtime_access")
        self.assertEqual(report["android_state"]["bluetooth_on_settings"], [0, 1, 0])
        self.assertTrue(report["android_state"]["observed_bluetooth_toggle_off_on_off"])

    def test_different_boot_and_board_mismatch_invalidate_inference(self) -> None:
        boot = "d" * 64
        off0 = _minimal_snapshot(phase="off-before", boot=boot)
        on = _minimal_snapshot(phase="on", boot="e" * 64)
        off1 = _minimal_snapshot(phase="off-after", boot="f" * 64,
                                 board_match="unexpected")
        report = probe.diff_snapshots(off0, on, off1)
        self.assertFalse(report["validity"]["stable"])
        self.assertEqual(report["validity"]["same_boot"], "different")
        self.assertEqual(report["conclusion"]["overall"], "invalid_or_unproven")
        self.assertFalse(report["conclusion"]["driver_binding_resolved_from_runtime"])

    def test_capture_cli_writes_snapshot(self) -> None:
        outputs = _fake_outputs()

        def fake_run(argv, *, timeout, max_bytes):
            key = "get_state" if "get-state" in argv else argv[-1]
            return outputs[key]

        with tempfile.TemporaryDirectory(prefix="bt-power-cli-") as directory:
            out = Path(directory) / "snap.json"
            with mock.patch.object(probe, "_run_process", side_effect=fake_run):
                rc = probe.main(["capture", "--output", str(out),
                                 "--phase", "off-before", "--no-logs"])
            self.assertEqual(rc, 0)
            saved = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(saved["kind"], probe.KIND_SNAPSHOT)
            self.assertEqual(saved["phase"], "off-before")

    def test_diff_cli_roundtrip_and_exit_code(self) -> None:
        boot = "1" * 64
        off0 = _minimal_snapshot(phase="off-before", boot=boot)
        on = _minimal_snapshot(phase="on", boot=boot)
        off1 = _minimal_snapshot(phase="off-after", boot=boot)
        with tempfile.TemporaryDirectory(prefix="bt-power-") as directory:
            root = Path(directory)
            paths = [root / "off-before.json", root / "on.json", root / "off-after.json"]
            for path, snap in zip(paths, (off0, on, off1)):
                path.write_text(json.dumps(snap), encoding="utf-8")
            out = root / "diff.json"
            proc = subprocess.run([
                sys.executable, str(ROOT / "scripts/cheeseburger_bt_power_probe.py"),
                "diff", "--off-before", str(paths[0]), "--on", str(paths[1]),
                "--off-after", str(paths[2]), "--output", str(out),
            ], capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["kind"],
                             probe.KIND_DIFF)


if __name__ == "__main__":
    unittest.main()
