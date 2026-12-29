from __future__ import annotations

import copy
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys_path = str(ROOT / "scripts")
import sys
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

import cheeseburger_bluetooth_audit as bt_audit  # noqa: E402
import cheeseburger_bt_b3f_init_audit as bt_b3f  # noqa: E402
from unixnu.devicetree import node as adt_node  # noqa: E402


def _compiler_command() -> list[str] | None:
    env_cc = os.environ.get("CC")
    if env_cc:
        command = shlex.split(env_cc, posix=(os.name != "nt"))
        if command and Path(command[0]).name.lower() in {"zig", "zig.exe"} and len(command) == 1:
            command.append("cc")
        return command or None
    for name in ("zig", "clang", "gcc", "cc"):
        found = shutil.which(name)
        if found:
            command = [found]
            if Path(found).name.lower() in {"zig", "zig.exe"}:
                command.append("cc")
            return command
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local_zig = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local_zig.is_file():
        return [str(local_zig), "cc"]
    return None


class BluetoothHostTests(unittest.TestCase):
    def _run_host_c_test(self, name: str) -> None:
        compiler = _compiler_command()
        if not compiler:
            self.skipTest("no C compiler or Zig host compiler available")
        suffix = ".exe" if os.name == "nt" else ""
        with tempfile.TemporaryDirectory(prefix="bt-" + name + "-") as directory:
            executable = Path(directory) / (name + suffix)
            compile_result = subprocess.run(
                compiler + [
                    "-std=c11", "-Wall", "-Wextra", "-Werror",
                    str(ROOT / "drivers/Bluetooth/tests" / (name + ".c")),
                    "-o", str(executable),
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(compile_result.returncode, 0,
                             msg=compile_result.stdout + compile_result.stderr)
            run_result = subprocess.run([str(executable)], capture_output=True,
                                        text=True, timeout=10)
            self.assertEqual(run_result.returncode, 0,
                             msg=f"line {run_result.returncode}: {run_result.stdout}{run_result.stderr}")

    def test_hci_version_host_replay(self) -> None:
        self._run_host_c_test("hci_version")

    def test_qca_vendor_version_host_replay(self) -> None:
        self._run_host_c_test("qca_version")

    def test_uartdm_transport_contract_is_fail_closed(self) -> None:
        backend = (ROOT / "drivers/Bluetooth/uartdm_backend.h").read_text(
            encoding="utf-8")
        for token in ("UARTDM_CTS_ERROR", "UARTDM_CTS_BLOCKED",
                      "UARTDM_CTS_ASSERTED", "UARTDM_CTS_DISCONNECTED",
                      "uartdm_cts_state", "accepted > size",
                      "UARTDM_WOULD_BLOCK", "accepted == 0u"):
            self.assertIn(token, backend)
        cts_helper = backend[backend.index("uartdm_cts_asserted("):
                             backend.index("uartdm_write(")]
        self.assertIn("uartdm_cts_state(transport) == UARTDM_CTS_ASSERTED",
                      cts_helper)
        for rel in ("drivers/Bluetooth/hci_version.h",
                    "drivers/Bluetooth/hci_qca_version.h"):
            source = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("uartdm_cts_state", source)
            self.assertNotIn("uartdm_cts_asserted(", source)
        std = (ROOT / "drivers/Bluetooth/hci_version.h").read_text(
            encoding="utf-8")
        for token in ("hci_version_request_rx_consumed",
                      "consumed != size", "HCI_VERSION_ERR_RESPONSE_TIMEOUT",
                      "discard a suffix"):
            self.assertIn(token, std)

    def test_qca_download_preflight_requires_fresh_evidence(self) -> None:
        header = (ROOT / "drivers/Bluetooth/hci_qca_version.h").read_text(
            encoding="utf-8")
        self.assertNotIn("fresh_version_read", header)
        for token in ("struct qca_version_session",
                      "struct qca_version_evidence",
                      "qca_version_session_init",
                      "qca_version_session_reset",
                      "qca_version_session_rebind",
                      "qca_version_session_release",
                      "qca_version_request_start_session",
                      "qca_version_request_rx_consumed",
                      "qca_version_deadline_reached",
                      "qca_version_evidence_capture",
                      "qca_version_evidence_valid",
                      "QCA_VERSION_ERR_UNATTRIBUTED_RX",
                      "QCA_VERSION_EVIDENCE_CONSUMED",
                      "generation_request_count",
                      "rx_attribution_serial",
                      "request_serial_counter", "active_request_serial",
                      "issued_request_serial", "consumed_request_serial",
                      "download_epoch", "request_serial",
                      "download_epoch_at_start"):
            self.assertIn(token, header)
        ev_start = header.index("struct qca_version_evidence {")
        ev_end = header.index("};", ev_start)
        self.assertNotIn("struct qca_version_request *request",
                         header[ev_start:ev_end])
        start = header.index("static inline int qca_authorize_patch_download(")
        end = header.index("{", start)
        signature = header[start:end]
        self.assertIn("struct qca_version_evidence *evidence", signature)
        self.assertIn("struct qca_version_session *session", signature)
        self.assertNotIn("fresh_version_read", signature)
        start = header.index(
            "static inline enum qca_post_download_state qca_classify_post_download(")
        end = header.index("{", start)
        signature = header[start:end]
        self.assertIn("const struct qca_version_evidence *fresh", signature)
        self.assertIn("const struct qca_version_session *session", signature)

    def test_b2_tlmm_whitelist_host_replay(self) -> None:
        self._run_host_c_test("bt_b2_tlmm")

    def test_b3a_gcc_whitelist_host_replay(self) -> None:
        self._run_host_c_test("bt_b3a_gcc")

    def test_b3b_uart3_clock_host_simulation(self) -> None:
        self._run_host_c_test("bt_b3b_uart3_clock")

    def test_b4_uartdm_status_host_replay(self) -> None:
        self._run_host_c_test("bt_b4_uartdm_status")

    def test_b4_uartdm_status_boundary_contract(self) -> None:
        header = (ROOT / "drivers/Bluetooth/bt_b4_uartdm_status.h").read_text(
            encoding="utf-8")
        for token in ("BT_B4_UARTDM_BASE 0x0c171000ULL",
                      "BT_B4_UARTDM_WINDOW_BYTES 0x200u",
                      "BT_B4_UARTDM_OFF_SR",
                      "BT_B4_UARTDM_OFF_ISR",
                      "BT_B4_UARTDM_OFF_DMEN",
                      "BT_B4_UARTDM_DMEN_TX_SC_EN",
                      "BT_B4_UARTDM_DMEN_RX_SC_EN",
                      "BT_B4_UARTDM_DMEN_KNOWN_MASK",
                      "BT_B4_UARTDM_SR_TX_EMPTY",
                      "BT_B4_UARTDM_SR_TX_RDY",
                      "BT_B4_UARTDM_SR_RX_RDY",
                      "BT_B4_UARTDM_ISR_CURRENT_CTS",
                      "BT_B4_CLAIM_UNKNOWN",
                      "bt_b4_uartdm_offset_whitelisted",
                      "bt_b4_uartdm_address_whitelisted",
                      "bt_b4_uartdm_status_probe"):
            self.assertIn(token, header)
        ops_start = header.index("struct bt_b4_uartdm_ops {")
        ops_end = header.index("};", ops_start)
        self.assertNotIn("write", header[ops_start:ops_end])
        native = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
            encoding="utf-8")
        for token in ("bt_b4_uartdm_status.h", "cb-bt-b4-status",
                      "btB4UartdmStatusProbe", "bt_b4_uartdm_status_probe",
                      "sc=%u/%u packed=%u pio_fields=%u conflict=%u",
                      "btB3bUart3ClockTest(false, true)",
                      "gate.uart3_pinmux_verified = 0u",
                      "gate.wcn_power_verified = 0u"):
            self.assertIn(token, native)

    def test_b3e_transaction_model_and_ack_boundaries(self) -> None:
        self._run_host_c_test("bt_b3e_power")

    def test_shared_rpm_rail_consumer_model(self) -> None:
        self._run_host_c_test("bt_shared_rails")

    def test_b3e_sanitized_capture_order_replay(self) -> None:
        self._run_host_c_test("bt_b3e_capture_replay")

    def test_bt_rpm_submit_gate_staging_and_cancel_boundary(self) -> None:
        self._run_host_c_test("bt_rpm_submit_gate")
        for name in ("bt_rpm_submit_gate.h", "bt_rpm_submit_gate.c"):
            source = (ROOT / "drivers/Bluetooth" / (
                "tests/" if name.endswith(".c") else ""
            ) / name).read_text(encoding="utf-8")
            for forbidden in ("writeMmio", "readMmio", "rpmRamBase", "mmap"):
                self.assertNotIn(forbidden, source)

    def test_b3f_rpm_first_request_init_audit(self) -> None:
        dtb = ROOT.parent / "img" / "vendor-kernel.dtb"
        if not dtb.is_file():
            self.skipTest("vendor DTB is not present")
        report = bt_b3f.analyze(dtb)
        self.assertEqual(report["rpm_transport_node"]["compatible"], ["qcom,rpm-glink"])
        self.assertEqual(report["rpm_transport_node"]["rpm_channel_name"], ["rpm_requests"])
        supplies = {row["regulator_name"]: row for row in report["supplies"]}
        self.assertEqual(set(supplies), {
            "pm8998_s3", "pm8998_s5", "pm8998_l7", "pm8998_l17",
            "pm8998_l25", "pm8998_bob_pin1"})
        self.assertFalse(report["conclusions"]["bt_supply_boot_on_or_always_on"])
        self.assertTrue(supplies["pm8998_s5"]["qcom_send_defaults"])
        self.assertEqual(supplies["pm8998_s5"]["first_request_model"]["kind"],
                         "probe-send-defaults")
        self.assertEqual(supplies["pm8998_s5"]["init_parameters"], [{
            "property": "qcom,init-pin-ctrl-mode", "value": 8,
            "rpm_param_index": 6, "rpm_key": "pcmd"}])
        self.assertEqual(supplies["pm8998_bob_pin1"]["first_request_model"]["kind"],
                         "deferred-dirty-init")
        self.assertEqual(supplies["pm8998_bob_pin1"]["init_parameters"][0]["rpm_key"],
                         "bobm")
        self.assertEqual(supplies["pm8998_bob_pin1"]["init_parameters"][0]["value"], 2)
        self.assertFalse(report["glink_and_deferred_send"]["delayed_send_queue_exists"])
        self.assertFalse(report["order_conclusion"]["determinable_from_dtb_alone"])
        self.assertEqual(report["order_conclusion"]["immediate_candidates"],
                         ["pm8998_s5"])
        self.assertEqual(report["bt_node"]["clocks"][0]["resolved_alias_from_b0"],
                         "clk_rf_clk2_pin")
        self.assertFalse(report["conclusions"]["bt_supply_parent_allow_atomic_any"])
        self.assertFalse(report["conclusions"]["bt_supply_parent_always_wait_for_ack_any"])
        self.assertTrue(report["conclusions"]["active_immediate_ack_available"])
        self.assertFalse(report["conclusions"]["sleep_set_per_transaction_ack_available"])
        semantics = report["rpm_smd_delivery_semantics"]
        self.assertIn("buffered until msm_rpm_flush_requests()", semantics["sleep_set"]["delay"])
        self.assertIn("wait_for_ack(1) returns success", semantics["sleep_set"]["completion"])
    def test_adt_detects_bluetooth_match_and_clean_adt_has_none(self) -> None:
        synthetic = adt_node("bluetooth", [("compatible", b"qca,wcn3990\0")], [])
        self.assertTrue(bt_audit.audit_adt(synthetic)["has_bluetooth_or_uart_resources"])
        clean = adt_node("chosen", [], [])
        self.assertFalse(bt_audit.audit_adt(clean)["has_bluetooth_or_uart_resources"])

    def test_b0_reference_audit(self) -> None:
        parent = ROOT.parent
        img = parent / "img"
        evidence = parent / "CHEESEBURGER-BLUETOOTH-20G81.evidence.json"
        peripheral = parent / "CHEESEBURGER-PERIPHERALS-20G81.evidence.json"
        gpt = img / "ab-runs/a0-modem-evidence-20261227/a0-modem-gpt.json"
        ops = img / "a7-boot-handoff-20261228/cheeseburger_23_O.01_200908.ops"
        settings = img / "ab-runs/a3-inspect-923d3616-20261227-1715/offline-rescue-200908/settings.xml"
        ota = parent / "镜像文件/OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip"
        dtb = img / "vendor-kernel.dtb"
        adt = img / "ab-runs/a6c-mss-rehearsal-b6757c04-20261227-2346/payload-adt.bin"
        required = [evidence, peripheral, gpt, ops, settings, ota, dtb, adt]
        if not all(path.is_file() for path in required):
            self.skipTest("reference Bluetooth B0 inputs are not present")

        class Args:
            pass
        args = Args()
        args.evidence = str(evidence)
        args.peripheral_evidence = str(peripheral)
        args.gpt = str(gpt)
        args.ops = str(ops)
        args.settings = str(settings)
        args.ota_zip = str(ota)
        args.dtb = str(dtb)
        args.adt = str(adt)
        args.repo_root = str(ROOT)
        dsc = parent / "dscache-20G81"
        tools = parent / "tools/pymobiledevice3"
        args.dscache = str(dsc) if dsc.is_dir() else None
        args.python_tools = str(tools) if tools.is_dir() else None
        args.mainline_dts = None

        report = bt_audit.build_report(args)
        self.assertTrue(report["conclusion"]["btfm_verified"])
        self.assertTrue(report["conclusion"]["vendor_dtb_uart3_verified"])
        self.assertTrue(report["conclusion"]["bluetoothd_disabled"])
        self.assertFalse(report["conclusion"]["packaged_adt_has_uart_bluetooth"])
        self.assertFalse(report["conclusion"]["independent_power_proven"])
        self.assertEqual(report["conclusion"]["s3_vs_s4"], "unresolved")
        self.assertEqual([c["file_count"] for c in report["containers"]], [8, 8])
        uart = report["vendor_dtb"]["uart"]
        self.assertEqual(uart["bam_tx_ep"], 4)
        self.assertEqual(uart["bam_rx_ep"], 5)
        self.assertEqual(uart["master_id"], 86)
        self.assertEqual(uart["gic_spis"], [109, 238])
        self.assertEqual(uart["wakeup_gpio"], 46)
        supplies = {row["regulator_name"]: row for row in report["vendor_dtb"]["bluetooth_node"]["supplies"]}
        self.assertEqual(supplies["pm8998_s3"]["min_microvolt"], 1352000)
        self.assertEqual(report["vendor_dtb"]["rpm_dependency"]["supplies_under_rpm_smd"], 6)
        refs = {(Path(row["path"]).as_posix(), row["token"])
                for row in report["current_tree"]["checked_in_resource_references"]}
        # The in-tree UART3 core references are the default-off read-only
        # B3b2/B4status diagnostics in Native plus the B4 status provider and
        # its vector test; none is a UART/BAM owner.
        self.assertEqual(refs, {
            ("drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp", "0x0c171000"),
            ("drivers/Bluetooth/bt_b4_uartdm_status.h", "0x0c171000"),
            ("drivers/Bluetooth/tests/bt_b4_uartdm_status.c", "0x0c171000"),
        })
        self.assertFalse(report["current_tree"]["resource_owner_known"])

        # B2: every supply is RPM-managed (active+sleep) and shared consumers
        # are recorded separately from the Bluetooth binding itself.
        for name in ("pm8998_s3", "pm8998_s5", "pm8998_l7", "pm8998_l17",
                     "pm8998_l25", "pm8998_bob_pin1"):
            self.assertEqual(supplies[name]["qcom_set"], 3)
            self.assertTrue(supplies[name]["voltage_level_property"])
        s3_users = {(row["path"], row["property"])
                    for row in supplies["pm8998_s3"]["shared_consumers"]}
        self.assertIn(("/soc/qcom,cci@ca0c000/qcom,camera@0", "cam_v_custom1-supply"), s3_users)
        self.assertIn(("/soc/qcom,cci@ca0c000/qcom,camera@2", "cam_vdig-supply"), s3_users)
        s5_users = {(row["path"], row["property"])
                    for row in supplies["pm8998_s5"]["shared_consumers"]}
        self.assertIn(("/soc/qcom,wil6210", "vddio-supply"), s5_users)
        # No shared consumer is attributed to the BT-only rails in this DTB.
        for name in ("pm8998_l7", "pm8998_l17", "pm8998_l25", "pm8998_bob_pin1"):
            self.assertEqual(supplies[name]["shared_consumers"], [])
        self.assertTrue(report["vendor_dtb"]["vendor_bluetooth_power"]["has_chip_clock"])
        self.assertFalse(report["vendor_dtb"]["vendor_bluetooth_power"]["has_reset_gpio"])
        self.assertTrue(report["vendor_dtb"]["voltage_binding"]["binding_is_static_only"])
        self.assertIsNone(report["vendor_dtb"]["voltage_binding"]["measured_rail_voltage"])
        rpm_evidence = report["vendor_dtb"]["voltage_binding"]["rpm_transport_evidence"]
        self.assertTrue(rpm_evidence["peer_version_ack_observed"])
        self.assertTrue(rpm_evidence["peer_open_ack_observed"])
        self.assertIn("not merged", rpm_evidence["source"])

        # B2: TLMM GPIO45-48 EAST window and the eight whitelisted words.
        tlmm = report["vendor_dtb"]["tlm_readonly_audit"]
        self.assertEqual(tlmm["window_base"], "0x03d2d000")
        self.assertEqual(tlmm["window_bytes"], "0x3008")
        self.assertEqual(len(tlmm["whitelisted_addresses"]), 8)
        self.assertEqual(tlmm["whitelisted_addresses"],
                         ["0x03d2d000", "0x03d2d004", "0x03d2e000", "0x03d2e004",
                          "0x03d2f000", "0x03d2f004", "0x03d30000", "0x03d30004"])
        self.assertFalse(tlmm["owner_visible"])
        self.assertTrue(report["conclusion"]["tlm_gpio45_48_readonly_safe"])
        self.assertFalse(report["conclusion"]["tlm_gpio45_48_owner_visible"])
        if report["dscache"].get("available"):
            present = {row["path"] for row in report["dscache"]["images"] if row.get("present")}
            self.assertIn("/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth", present)
            self.assertIn("/System/Library/PrivateFrameworks/MobileBluetooth.framework/MobileBluetooth", present)

        bad = json.loads(evidence.read_text(encoding="utf-8"))
        modified = copy.deepcopy(bad)
        modified["partition"]["first_lba"] += 1
        with self.assertRaises(bt_audit.B0Error):
            bt_audit.verify_gpt(modified, json.loads(gpt.read_text(encoding="utf-8")), gpt)


if __name__ == "__main__":
    unittest.main()
