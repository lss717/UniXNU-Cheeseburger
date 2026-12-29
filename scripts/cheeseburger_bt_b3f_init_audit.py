#!/usr/bin/env python3
"""Offline B3f audit of PVT1 RPM first-request prerequisites.

Reads a vendor FDT only.  It never opens a device, maps RPM memory, touches
PMIC/TLMM/UART or sends a request.  The report separates DT facts from the
fixed LineageOS source semantics documented in the Bluetooth plan.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "unixnu"))

from unixnu.devicetree import read_fdt  # noqa: E402


LINEAGE_REV = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"

# rpm-smd-regulator.c params[] enum order and wire key names.
RPM_INIT_PARAMS = {
    "qcom,init-enable": (0, "swen"),
    "qcom,init-voltage": (1, "uv"),
    "qcom,init-current": (2, "ma"),
    "qcom,init-ldo-mode": (3, "lsmd"),
    "qcom,init-smps-mode": (4, "ssmd"),
    "qcom,init-pin-ctrl-enable": (5, "pcen"),
    "qcom,init-pin-ctrl-mode": (6, "pcmd"),
    "qcom,init-frequency": (7, "freq"),
    "qcom,init-head-room": (8, "hr"),
    "qcom,init-quiet-mode": (9, "qm"),
    "qcom,init-freq-reason": (10, "resn"),
    "qcom,init-voltage-corner": (11, "corn"),
    "qcom,init-disallow-bypass": (12, "bypa"),
    "qcom,init-voltage-floor-corner": (13, "vfc"),
    "qcom,init-voltage-level": (14, "vlvl"),
    "qcom,init-voltage-floor-level": (15, "vfl"),
    "qcom,init-bob-mode": (16, "bobm"),
    "qcom,init-pin-ctrl-voltage1": (17, "pcv1"),
    "qcom,init-pin-ctrl-voltage2": (18, "pcv2"),
    "qcom,init-pin-ctrl-voltage3": (19, "pcv3"),
}


class AuditError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise AuditError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def node_path(node) -> str:
    parts = []
    current = node
    while current is not None:
        if current.name:
            parts.append(current.name)
        current = current.parent
    return "/" + "/".join(reversed(parts)) if parts else "/"


def strings(node, key):
    raw = node.properties.get(key)
    if not raw:
        return []
    require(raw.endswith(b"\0"), f"{node_path(node)} {key} is not NUL-terminated")
    return [part.decode("utf-8", "replace")
            for part in raw.rstrip(b"\0").split(b"\0") if part]


def u32(node, key, default=None):
    raw = node.properties.get(key)
    if raw is None:
        return default
    require(len(raw) == 4, f"{node_path(node)} {key} must be one cell")
    return struct.unpack(">I", raw)[0]


def phandle_target(node, key, by_phandle):
    raw = node.properties.get(key)
    if raw is None:
        return None
    require(len(raw) == 4, f"{node_path(node)} {key} must be one phandle")
    phandle = struct.unpack(">I", raw)[0]
    target = by_phandle.get(phandle)
    require(target is not None, f"{node_path(node)} {key} phandle {phandle:#x} missing")
    return target


def prop_scalar_repr(raw):
    if raw is None:
        return None
    if raw == b"":
        return True
    if len(raw) == 4:
        return struct.unpack(">I", raw)[0]
    if raw.endswith(b"\0"):
        return raw.rstrip(b"\0").decode("utf-8", "replace")
    return raw.hex()


def init_parameters(node):
    result = []
    bob_pin_voltage = "qcom,use-pin-ctrl-voltage1" in node.properties
    for prop, (index, key_name) in RPM_INIT_PARAMS.items():
        if prop not in node.properties:
            continue
        effective_index = index
        effective_key = key_name
        if prop == "qcom,init-voltage" and bob_pin_voltage:
            effective_index = 17
            effective_key = "pcv1"
        result.append({
            "property": prop,
            "value": prop_scalar_repr(node.properties[prop]),
            "rpm_param_index": effective_index,
            "rpm_key": effective_key,
        })
    result.sort(key=lambda row: row["rpm_param_index"])
    return result


def analyze_supply(node, by_phandle):
    parent = node.parent
    require(parent is not None, f"{node_path(node)} has no RPM resource parent")
    resource_name = strings(parent, "qcom,resource-name")[0] if strings(parent, "qcom,resource-name") else None
    resource_id = u32(parent, "qcom,resource-id")
    regulator_type = u32(parent, "qcom,regulator-type")
    init = init_parameters(node)
    send_defaults = "qcom,send-defaults" in node.properties
    boot_on = "regulator-boot-on" in node.properties
    always_on = "regulator-always-on" in node.properties
    parent_supply = phandle_target(node, "parent-supply", by_phandle)

    if send_defaults:
        first = {
            "kind": "probe-send-defaults",
            "immediate": True,
            "source": "rpm-smd-regulator.c:1790-1795 -> rpm_vreg_send_defaults() -> rpm_vreg_aggregate_requests()",
            "expected_active_kvps": init,
            "ack_required": True,
            "sleep_note": ("initial aggregate has equal active/sleep and sleep_request_sent=false; "
                           "vendor sends active only unless active/sleep values differ"),
        }
    elif boot_on or always_on:
        first = {
            "kind": "regulator-core-boot-enable",
            "immediate": True,
            "source": "regulator/core.c:1128-1135 _regulator_do_enable() after registration",
            "expected_active_kvps": init + [{
                "property": "regulator_enable", "value": 1,
                "rpm_param_index": 0, "rpm_key": "swen"}],
            "ack_required": True,
            "sleep_note": "same active/sleep de-dup rule applies",
        }
    elif init:
        first = {
            "kind": "deferred-dirty-init",
            "immediate": False,
            "source": "rpm-smd-regulator.c:1755-1763 init-* sets modified; aggregate happens on first consumer/core operation",
            "pending_kvps_until_first_aggregate": init,
            "ack_required": None,
            "sleep_note": "no request at probe; pending fields enter the first aggregate",
        }
    else:
        first = {
            "kind": "none-until-consumer-operation",
            "immediate": False,
            "source": ("bluetooth-power.c lazy regulator_get/configure on first BT on; "
                       "rpm-smd-regulator.c sends only from an aggregate-triggering call"),
            "pending_kvps_until_first_aggregate": [],
            "ack_required": None,
            "sleep_note": "no RPM request from this child before a consumer operation",
        }

    return {
        "regulator_name": (strings(node, "regulator-name") or [node.name])[0],
        "node_path": node_path(node),
        "compatible": strings(node, "compatible"),
        "status": strings(node, "status") or ["okay"],
        "parent_path": node_path(parent),
        "parent_properties": {
            "compatible": strings(parent, "compatible"),
            "resource_name": resource_name,
            "resource_id": resource_id,
            "regulator_type": regulator_type,
            "allow_atomic": u32(parent, "qcom,allow-atomic", 0),
            "apps_only": "qcom,apps-only" in parent.properties,
            "always_wait_for_ack": "qcom,always-wait-for-ack" in parent.properties,
        },
        "min_microvolt": u32(node, "regulator-min-microvolt"),
        "max_microvolt": u32(node, "regulator-max-microvolt"),
        "qcom_set": u32(node, "qcom,set"),
        "parent_supply": node_path(parent_supply) if parent_supply else None,
        "qcom_send_defaults": send_defaults,
        "qcom_always_send_voltage": "qcom,always-send-voltage" in node.properties,
        "qcom_always_send_current": "qcom,always-send-current" in node.properties,
        "regulator_boot_on": boot_on,
        "regulator_always_on": always_on,
        "init_parameters": init,
        "pwm_threshold_current_ua": u32(node, "qcom,pwm-threshold-current"),
        "use_pin_ctrl_voltage1": "qcom,use-pin-ctrl-voltage1" in node.properties,
        "first_request_model": first,
    }


def analyze(dtb_path: Path):
    root = read_fdt(dtb_path.read_bytes())
    nodes = list(root.walk())
    by_phandle = {}
    for node in nodes:
        for key in ("phandle", "linux,phandle"):
            raw = node.properties.get(key)
            if raw and len(raw) == 4:
                phandle = struct.unpack(">I", raw)[0]
                by_phandle.setdefault(phandle, node)

    bt_nodes = [node for node in nodes
                if "qca,wcn3990" in strings(node, "compatible")]
    require(len(bt_nodes) == 1, "expected exactly one qca,wcn3990 node")
    bt = bt_nodes[0]

    supplies = []
    for key in sorted(bt.properties):
        if not key.endswith("-supply"):
            continue
        raw = bt.properties[key]
        require(len(raw) == 4, f"BT {key} must contain one phandle")
        phandle = struct.unpack(">I", raw)[0]
        target = by_phandle.get(phandle)
        require(target is not None, f"BT {key} phandle {phandle:#x} missing")
        item = analyze_supply(target, by_phandle)
        item["bt_property"] = key
        item["bt_phandle"] = phandle
        supplies.append(item)

    rpm_nodes = [node for node in nodes
                 if "qcom,rpm-glink" in strings(node, "compatible")]
    require(len(rpm_nodes) == 1, "expected exactly one qcom,rpm-glink node")
    rpm = rpm_nodes[0]
    rpm_parent = rpm.parent

    clock_entries = []
    clocks = bt.properties.get("clocks")
    if clocks:
        require(len(clocks) % 8 == 0, "BT clocks property is not 2-cell phandle/id pairs")
        for offset in range(0, len(clocks), 8):
            phandle, clock_id = struct.unpack(">II", clocks[offset:offset + 8])
            provider = by_phandle.get(phandle)
            clock_entries.append({
                "phandle": phandle,
                "provider": node_path(provider) if provider else None,
                "provider_compatible": strings(provider, "compatible") if provider else [],
                "specifier_id": clock_id,
                "resolved_alias_from_b0": ("clk_rf_clk2_pin" if clock_id == 0xA7C5602A else None),
            })

    all_boot_on = []
    all_send_defaults = []
    for node in nodes:
        if ("regulator-boot-on" in node.properties or
                "regulator-always-on" in node.properties):
            all_boot_on.append({
                "path": node_path(node),
                "regulator_name": (strings(node, "regulator-name") or [None])[0],
                "boot_on": "regulator-boot-on" in node.properties,
                "always_on": "regulator-always-on" in node.properties,
            })
        if ("qcom,send-defaults" in node.properties and
                "qcom,rpm-smd-regulator" in strings(node, "compatible")):
            all_send_defaults.append(node_path(node))

    immediate_supplies = [row["regulator_name"] for row in supplies
                          if row["first_request_model"]["immediate"]]
    s5 = next((row for row in supplies if row["regulator_name"] == "pm8998_s5"), None)
    bob = next((row for row in supplies if row["regulator_name"] == "pm8998_bob_pin1"), None)

    return {
        "schema": 1,
        "kind": "cheeseburger-bt-b3f-rpm-init-audit",
        "scope": "offline FDT/source audit only; no device or RPM access",
        "lineage_revision": LINEAGE_REV,
        "vendor_dtb": {
            "path": str(dtb_path),
            "sha256": sha256_file(dtb_path),
            "size_bytes": dtb_path.stat().st_size,
        },
        "rpm_transport_node": {
            "path": node_path(rpm),
            "compatible": strings(rpm, "compatible"),
            "glink_edge": strings(rpm, "qcom,glink-edge"),
            "rpm_channel_name": strings(rpm, "rpm-channel-name"),
            "parent_path": node_path(rpm_parent) if rpm_parent else None,
            "parent_compatible": strings(rpm_parent, "compatible") if rpm_parent else [],
        },
        "bt_node": {
            "path": node_path(bt),
            "compatible": strings(bt, "compatible"),
            "clocks": clock_entries,
            "reset_gpio_present": "qca,bt-reset-gpio" in bt.properties,
        },
        "supplies": supplies,
        "all_dtb_boot_on_or_always_on": all_boot_on,
        "all_send_defaults_rpm_regulators": all_send_defaults,
        "clock_handoff_model": {
            "source": [
                "clock-rpm.c:72-78 clk_rpmrs_handoff_smd",
                "clock-rpm.c:263-290 rpm_clk_handoff assumes enabled and calls rpm_clk_prepare()",
                "clock.c:873-940 __handoff_clk invokes ops->handoff during registration",
                "clock.c:1008-1031 retries orphan clocks on later msm_clock_register passes",
                "clock-rpm.c:31-60 each active/sleep message waits for ACK and updates last vote only on success",
            ],
            "rf_clk2_pin": {
                "provider": clock_entries[0] if clock_entries else None,
                "compile_time_kind": "rpm-branch clock, branch=true, initial rate 1000 Hz, peer=rf_clk2_pin_ao",
                "rpm_resource": {"resource_name": "clka", "resource_id": 5, "key": "pccb"},
                "if_handoff_runs_after_glink_ready": [
                    {"set": "active", "kvp": {"pccb": 1}, "ack_required": True},
                    {"set": "sleep", "kvp": {"pccb": 1}, "ack_required": True},
                ],
                "source_comment": ("this is an active software assumption/synchronization, not a readback; "
                                   "it also means RF_CLK2_PIN may be the first AP request candidate"),
            },
        },
        "rpm_smd_delivery_semantics": {
            "actual_bt_parents_allow_atomic": [
                row["parent_properties"]["allow_atomic"] for row in supplies
            ],
            "actual_bt_parents_always_wait_for_ack": [
                row["parent_properties"]["always_wait_for_ack"] for row in supplies
            ],
            "active_set": {
                "path": "rpm-smd.c:1410-1535,1557-1585,1065-1146",
                "dedup": "no request coalescing; each send allocates a new nonzero msg_id not 0/1 and not already on wait-list",
                "delay": "none; msm_rpm_glink_send_buffer retries glink_tx 50 times only; on timeout returns local error",
                "noack": "msm_rpm_add_wait_list(msg_id, true); ACK handler completes/frees entry but caller has no completion handle",
                "waitable": "msm_rpm_add_wait_list(msg_id, false); wait_for_ack waits for exact msg_id ACK errno; no timeout; standalone/msg_id=1 return success without ACK",
                "noirq": "if qcom,allow-atomic, rpm-smd-regulator always calls send_request_noirq + wait_for_ack_noirq even when wait_for_ack was false; polling loop has no bounded timeout",
                "ack_association": "ACK contains msg_id + errno; only matching wait-list msg_id is completed; stale/unknown ACK is ignored/traced",
            },
            "sleep_set": {
                "path": "rpm-smd.c:679-720,762-803,1476-1478",
                "buffer_key": "(resource_type, resource_id) red-black tree; KVP values merged by key",
                "delay": "buffered until msm_rpm_flush_requests() in msm_rpm_enter_sleep(); not sent at setter call",
                "completion": "buffer success returns msg_id=1; wait_for_ack(1) returns success immediately. flush sends without adding per-request wait-list entries and ignores errors except WARN; sleep ACKs are drained/ignored",
                "implication": "there is no per-sleep-transaction ACK/completion; noaq/force-ack policy must not claim one",
            },
            "force_ack_policy_scope": ("host policy may promote every immediate active transaction, including valid decreases/withdrawals, "
                                       "to an exact matching ACK; it cannot promote buffered sleep-set messages"),
        },
        "glink_and_deferred_send": {
            "source": [
                "rpm-smd.c:115 probe_status initial -EPROBE_DEFER",
                "rpm-smd.c:1422-1424 msm_rpm_send_data returns probe_status before building/sending",
                "rpm-smd.c:1874-1880 GLINK_CONNECTED sets probe_status=0 and only then permits clients",
                "rpm-smd.c:1377-1407 msm_rpm_glink_send_buffer uses glink_tx with 50 tight retries; no delayed workqueue or retained buffer",
                "rpm-smd.c:1499-1515 no-ACK still adds a wait-list entry with delete_on_ack=true; ACK handler frees it but caller has no completion/query handle",
            ],
            "delayed_send_queue_exists": False,
            "behavior_before_glink_connected": "callers get -EPROBE_DEFER; regulator probe defers or clock orphan retry is required",
            "behavior_on_glink_tx_busy_timeout": "send returns local error (0 bytes from glink send helper); no retained request",
        },
        "order_conclusion": {
            "determinable_from_dtb_alone": False,
            "reason": ("regulator resource driver and GCC clock driver are both arch_initcall; "
                       "platform probe order, GLINK_CONNECTED timing and later clock registrations "
                       "determine which immediate candidate sends first"),
            "immediate_candidates": immediate_supplies,
            "clock_candidate": "rf_clk2_pin active/sleep pccb=1 if handoff runs with GLINK ready",
        },
        "conclusions": {
            "bt_supplies_with_dt_probe_request": immediate_supplies,
            "bt_supplies_with_deferred_init_dirty": [row["regulator_name"] for row in supplies
                                                      if row["first_request_model"]["kind"] == "deferred-dirty-init"],
            "bt_supplies_without_dt_init_until_consumer": [row["regulator_name"] for row in supplies
                                                            if row["first_request_model"]["kind"] == "none-until-consumer-operation"],
            "bt_supply_boot_on_or_always_on": any(row["regulator_boot_on"] or row["regulator_always_on"]
                                                  for row in supplies),
            "s5_probe_send_defaults_pcmd8": bool(s5 and s5["qcom_send_defaults"] and
                any(row["rpm_key"] == "pcmd" and row["value"] == 8
                    for row in s5["init_parameters"])),
            "bob_init_bobm2_pending_until_first_aggregate": bool(bob and
                any(row["rpm_key"] == "bobm" and row["value"] == 2
                    for row in bob["init_parameters"]) and
                not bob["qcom_send_defaults"]),
            "order_resolved": False,
            "bt_supply_parent_allow_atomic_any": any(row["parent_properties"]["allow_atomic"]
                                                      for row in supplies),
            "bt_supply_parent_always_wait_for_ack_any": any(row["parent_properties"]["always_wait_for_ack"]
                                                            for row in supplies),
            "active_immediate_ack_available": True,
            "sleep_set_per_transaction_ack_available": False,
            "physical_rail_state_proven": False,
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dtb", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = analyze(args.dtb)
    except Exception as exc:
        print(f"B3F audit failed: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
