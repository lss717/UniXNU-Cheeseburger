#!/usr/bin/env python3
"""Read-only Android Bluetooth power/pin capture and offline three-phase diff.

The capture side only runs a fixed allow-list of read-only adb commands.  By
default it never invokes su.  With the explicit --privileged flag it uses an
already-authorized on-device su only to run the same fixed read-only commands;
it never roots the device, mounts debugfs, changes rfkill/settings, toggles
Wi-Fi or Bluetooth, or writes any device file.  Raw FDT, boot_id and device serial are
not persisted; only a sanitized hardware summary and a per-boot hash are kept.

Typical authorized workflow (performed manually by the user/operator):
  1. Bluetooth off, Wi-Fi left unchanged: capture --phase off-before
  2. User enables Bluetooth:              capture --phase on
  3. User disables Bluetooth:             capture --phase off-after
  4. diff --off-before ... --on ... --off-after ...
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import struct
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

SCHEMA = 1
KIND_SNAPSHOT = "cheeseburger-bt-power-snapshot"
KIND_DIFF = "cheeseburger-bt-power-diff"
EXPECTED_BOARD_ID_FAMILY = 16859
TARGET_RAILS = ("s3", "s4", "s5", "l7", "l17", "l25", "bob_pin1")


# Audited source references.  These are descriptive only; runtime inference in
# diff_snapshots() uses the captured DT/sysfs/debugfs state.
STATIC_REFERENCE = {
    "vendor": {
        "commit": "9932c9e387c8e9a82f3ce57b2104216c3ae958bb",
        "driver": "drivers/bluetooth/bluetooth-power.c",
        "compatible": "qca,wcn3990",
        "supply_properties": {
            "qca,bt-vdd-io-supply": "pm8998_s3",
            "qca,bt-vdd-xtal-supply": "pm8998_s5",
            "qca,bt-vdd-core-supply": "pm8998_l7",
            "qca,bt-vdd-pa-supply": "pm8998_l17",
            "qca,bt-vdd-ldo-supply": "pm8998_l25",
            "qca,bt-chip-pwd-supply": "pmi8998_bob_pin1",
        },
        "clock": "clk_rf_clk2_pin",
        "enable_order": ["vdd_io", "vdd_xtal", "vdd_core", "vdd_pa",
                         "vdd_ldo", "chip_pwd", "chip_clk", "reset_gpio"],
        "disable_order": ["reset_gpio", "chip_clk", "chip_pwd", "vdd_ldo",
                          "vdd_pa", "vdd_core", "vdd_xtal", "vdd_io"],
        "reset_gpio_present_in_pvt1": False,
        "note": "regulator_get happens lazily on first bluetooth_power(on); "
                "voltage-level is a request, not a measurement; current-level is "
                "parsed as load_uA and is not a voltage/mode measurement.",
    },
    "mainline": {
        "commit": "a79543c10b2022bbe6bc557a4c2f945f3b959e9e",
        "driver": "drivers/bluetooth/hci_qca.c",
        "dt_compatible": "qcom,wcn3990-bt",
        "supply_properties": ["vddio-supply", "vddxo-supply",
                              "vddrf-supply", "vddch0-supply"],
        "resolved_regulators": {
            "vddio-supply": "vreg_s4a_1p8",
            "vddxo-supply": "vreg_l7a_1p8",
            "vddrf-supply": "vreg_l17a_1p3",
            "vddch0-supply": "vreg_l25a_3p3",
        },
        "legacy_path_gets_all_four_supplies": True,
        "enable_order": ["regulator_bulk_enable", "optional susclk"],
        "reset_gpio": "enable-gpios optional; absent in msm8998-oneplus-common.dtsi",
        "note": "the common DTS has no S5 vddxtal property, no BOB chip-pwd "
                "property and no explicit rf_clk2 clock; names and rail voltage "
                "targets differ from the vendor binding.",
    },
}

PIN_PRECONDITIONS = [
    {
        "gpio": 45,
        "signal": "TX",
        "direction": "AP output -> WCN input",
        "vendor_active": "blsp_uart3_a, drive 2mA, bias-disable",
        "vendor_sleep": "gpio input, drive 2mA, pull-up",
        "mainline_override": None,
        "risk": "Driving TX high while WCN I/O rails are absent can back-feed an "
                "unpowered WCN input.  Do not mux to UART until WCN VDDIO is "
                "present and measured/owned, or keep OE=0 and TX low.",
    },
    {
        "gpio": 46,
        "signal": "RX",
        "direction": "WCN output -> AP input",
        "vendor_active": "blsp_uart3_a, drive 2mA, bias-disable",
        "vendor_sleep": "gpio input, drive 2mA, bias-no-pull",
        "mainline_override": "bias-pull-up",
        "risk": "AP side is input; unpowered WCN can leave it floating and "
                "produce garbage.  Mainline adds pull-up; do not assume vendor "
                "active bias is already safe or that WCN is driving.",
    },
    {
        "gpio": 47,
        "signal": "CTS",
        "direction": "WCN output -> AP input",
        "vendor_active": "blsp_uart3_a, drive 2mA, bias-disable",
        "vendor_sleep": "gpio input, drive 2mA, bias-no-pull",
        "mainline_override": "bias-pull-down",
        "risk": "AP side is input; an unpowered WCN does not establish a valid "
                "CTS level.  Mainline pulls down; verify actual idle level and "
                "WCN power before relying on CTS.",
    },
    {
        "gpio": 48,
        "signal": "RFR/RTS",
        "direction": "AP output -> WCN input",
        "vendor_active": "blsp_uart3_a, drive 2mA, bias-disable",
        "vendor_sleep": "gpio input, drive 2mA, bias-no-pull",
        "mainline_override": None,
        "risk": "Driving RFR/RTS while WCN I/O rails are absent can back-feed "
                "an unpowered WCN input.  Keep output disabled/low until power "
                "and ownership are proven.",
    },
]


class ProbeError(RuntimeError):
    """Capture or input validation failure."""


@dataclass
class RunResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    truncated: bool = False


# Fixed, auditable command allow-list.  No command is built from user-supplied
# text; --adb selects only the host executable, never the device command.
_REGULATOR_SCRIPT = r'''for d in /sys/class/regulator/regulator.*; do
  [ -d "$d" ] || continue
  printf '@@REGULATOR %s\n' "$d"
  for f in name type state status microvolts min_microvolts max_microvolts requested_microamps opmode num_users use_count; do
    if read -r v 2>/dev/null < "$d/$f"; then
      printf '@@FIELD %s=%s\n' "$f" "$v"
    else
      printf '@@UNREADABLE_FIELD %s/%s\n' "$d" "$f"
    fi
  done
done'''

_RFKILL_SCRIPT = r'''for d in /sys/class/rfkill/rfkill*; do
  [ -d "$d" ] || continue
  printf '@@RFKILL %s\n' "$d"
  for f in name type soft hard; do
    if read -r v 2>/dev/null < "$d/$f"; then
      printf '@@FIELD %s=%s\n' "$f" "$v"
    else
      printf '@@UNREADABLE_FIELD %s/%s\n' "$d" "$f"
    fi
  done
done'''

_REGULATOR_DEBUG_SCRIPT = r'''for base in /sys/kernel/debug /d; do
  f="$base/regulator/regulator_summary"
  if [ -r "$f" ]; then
    printf '@@BEGIN %s\n' "$f"
    cat "$f"
    printf '\n@@END %s\n' "$f"
  elif [ -e "$f" ]; then
    printf '@@UNREADABLE %s\n' "$f"
  fi
done'''

_CLOCK_DEBUG_SCRIPT = r'''for base in /sys/kernel/debug /d; do
  f="$base/clk/clk_summary"
  if [ -r "$f" ]; then
    printf '@@BEGIN %s\n' "$f"
    cat "$f"
    printf '\n@@END %s\n' "$f"
  elif [ -e "$f" ]; then
    printf '@@UNREADABLE %s\n' "$f"
  fi
done'''

_PINCTRL_DEBUG_SCRIPT = r'''for base in /sys/kernel/debug /d; do
  for d in "$base"/pinctrl/*; do
    [ -d "$d" ] || continue
    for f in pinmux-pins pins; do
      if [ -r "$d/$f" ]; then
        printf '@@BEGIN %s\n' "$d/$f"
        cat "$d/$f"
        printf '\n@@END %s\n' "$d/$f"
      elif [ -e "$d/$f" ]; then
        printf '@@UNREADABLE %s\n' "$d/$f"
      fi
    done
  done
done'''

_NET_WIFI_SCRIPT = r'''for d in /sys/class/net/wlan*; do
  [ -d "$d" ] || continue
  printf '@@NET %s\n' "$d"
  for f in operstate flags; do
    if [ -r "$d/$f" ]; then
      printf '@@FIELD %s=' "$f"
      cat "$d/$f"
      printf '\n'
    fi
  done
done'''

COMMAND_SPECS: dict[str, tuple[str | None, str | None, bool]] = {
    "get_state": ("get-state", None, False),
    "prop_product_device": ("shell", "getprop ro.product.device", False),
    "prop_product_model": ("shell", "getprop ro.product.model", False),
    "prop_product_name": ("shell", "getprop ro.product.name", False),
    "prop_boot_hardware": ("shell", "getprop ro.boot.hardware", False),
    "boot_id": ("shell", "cat /proc/sys/kernel/random/boot_id", False),
    "fdt": ("exec-out", "cat /sys/firmware/fdt", True),
    "dt_model": ("shell", "cat /proc/device-tree/model", False),
    "dt_compatible": ("shell", "cat /proc/device-tree/compatible", False),
    "dt_board_id": ("shell", "cat /proc/device-tree/qcom,board-id", False),
    "regulators": ("shell", _REGULATOR_SCRIPT, False),
    "rfkill": ("shell", _RFKILL_SCRIPT, False),
    "settings_bluetooth": ("shell", "settings get global bluetooth_on", False),
    "settings_wifi": ("shell", "settings get global wifi_on", False),
    "bluetooth_dumpsys": ("shell", "dumpsys bluetooth_manager", False),
    "regulator_debug": ("shell", _REGULATOR_DEBUG_SCRIPT, False),
    "clock_debug": ("shell", _CLOCK_DEBUG_SCRIPT, False),
    "pinctrl_debug": ("shell", _PINCTRL_DEBUG_SCRIPT, False),
    "wifi_net": ("shell", _NET_WIFI_SCRIPT, False),
    "dmesg": ("shell", "dmesg", False),
    "logcat": ("shell", "logcat -d -b main -b system -b kernel -t 400", False),
}

MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")
SERIAL_ASSIGN_RE = re.compile(
    r"(?i)\b(serial(?:no|number)?|ro\.serialno|androidboot\.serialno)\b(\s*[=:]\s*)([^\s,;]+)")


def _now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _redact(value: str, serial: str | None = None) -> str:
    text = value or ""
    if serial:
        text = re.sub(rf"(?<![A-Za-z0-9]){re.escape(serial)}(?![A-Za-z0-9])",
                      "<device>", text)
    text = MAC_RE.sub("<mac>", text)
    text = SERIAL_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>", text)
    return text


def _run_process(argv: Sequence[str], *, timeout: float, max_bytes: int) -> RunResult:
    """Execute one local process without a shell.  Tests patch this function."""
    try:
        proc = subprocess.run(
            list(argv), capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or b""
        err = exc.stderr or b""
        return RunResult(None, out[:max_bytes], err[:max_bytes], timed_out=True,
                         truncated=len(out) > max_bytes)
    except OSError as exc:
        return RunResult(None, b"", str(exc).encode("utf-8", "replace"),
                         truncated=False)
    out = proc.stdout or b""
    err = proc.stderr or b""
    return RunResult(proc.returncode, out[:max_bytes], err[:max_bytes],
                     truncated=len(out) > max_bytes)


def _adb_argv(adb: Sequence[str], serial: str | None, label: str, *,
              privileged: bool = False) -> list[str]:
    if label not in COMMAND_SPECS:
        raise ProbeError(f"command label is not allow-listed: {label}")
    mode, command, _ = COMMAND_SPECS[label]
    argv = list(adb)
    if serial:
        argv.extend(["-s", serial])
    if mode is not None:
        argv.append(mode)
        if command is not None:
            if privileged:
                command = "su -c " + shlex.quote(command)
            argv.append(command)
    return argv


def _run_adb(adb: Sequence[str], serial: str | None, label: str, *,
             timeout: float, max_bytes: int, privileged: bool = False) -> RunResult:
    return _run_process(_adb_argv(adb, serial, label, privileged=privileged),
                        timeout=timeout, max_bytes=max_bytes)


def _permission_text(stderr: bytes) -> bool:
    text = stderr.decode("utf-8", "replace").lower()
    return any(token in text for token in (
        "permission denied", "not permitted", "operation not permitted",
        "access denied", "permission_denied"))


def _source_status(result: RunResult, *, has_content: bool,
                   content_ok: bool | None = None) -> str:
    if result.timed_out:
        return "timeout"
    if result.returncode is None:
        return "adb_unavailable"
    if result.returncode != 0:
        return "denied" if _permission_text(result.stderr) else "error"
    if has_content:
        if result.truncated:
            return "partial"
        return "ok" if (content_ok is not False) else "partial"
    return "missing"


def _decode(result: RunResult, serial: str | None) -> str:
    return _redact(result.stdout.decode("utf-8", "replace"), serial)


def _source_meta(result: RunResult, serial: str | None) -> dict[str, Any]:
    err = _redact(result.stderr.decode("utf-8", "replace"), serial).strip()
    if len(err) > 400:
        err = err[:397] + "..."
    return {
        "returncode": result.returncode,
        "timed_out": result.timed_out,
        "truncated": result.truncated,
        "stderr": err or None,
    }


def _coerce_value(text: str) -> Any:
    value = text.strip()
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return value or None


def _parse_tagged_fields(text: str, item_tag: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    item_re = re.compile(rf"^{re.escape(item_tag)}\s+(\S+)\s*$")
    field_re = re.compile(r"^@@FIELD\s+([a-zA-Z0-9_]+)=(.*)$")
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        m = item_re.match(line)
        if m:
            current = {"sysfs_path": m.group(1)}
            items.append(current)
            continue
        m = field_re.match(line)
        if m and current is not None:
            current[m.group(1)] = _coerce_value(m.group(2))
    return items


def _tagged_status(result: RunResult, items: list[dict[str, Any]],
                   text: str) -> str:
    derived = {"sysfs_path", "rail", "class"}
    field_count = sum(1 for item in items for key in item if key not in derived)
    unreadable = text.count("@@UNREADABLE_FIELD ")
    if result.returncode == 0 and items and field_count == 0:
        return "denied" if unreadable else "missing"
    if result.returncode == 0 and items and unreadable:
        return "partial"
    return _source_status(result, has_content=field_count > 0)


def _parse_debug_sections(text: str) -> tuple[dict[str, str], list[str]]:
    sections: dict[str, str] = {}
    unreadable: list[str] = []
    path: str | None = None
    body: list[str] = []
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if line.startswith("@@BEGIN "):
            path = line[len("@@BEGIN "):]
            body = []
        elif line.startswith("@@END "):
            if path is not None:
                sections[path] = "\n".join(body)
            path = None
            body = []
        elif line.startswith("@@UNREADABLE "):
            unreadable.append(line[len("@@UNREADABLE "):])
        elif path is not None:
            body.append(line)
    return sections, unreadable


def _int_from_token(token: str, unit: str = "") -> int | None:
    value = token.strip()
    if unit and value.endswith(unit):
        value = value[:-len(unit)]
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return None


def _parse_regulator_summary(text: str) -> list[dict[str, Any]]:
    """Parse downstream regulator_summary root rows and child consumers."""
    blocks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("regulator"):
            continue
        if set(line.strip()) == {"-"}:
            continue
        indent = len(line) - len(line.lstrip(" "))
        tokens = line.split()
        is_root = (indent <= 1 and len(tokens) >= 8 and
                   tokens[1].isdigit() and tokens[2].isdigit() and
                   tokens[3].isdigit() and tokens[4].endswith("mV") and
                   tokens[5].endswith("mA") and tokens[6].endswith("mV") and
                   tokens[7].endswith("mV"))
        if is_root:
            current = {
                "name": tokens[0],
                "use_count": _int_from_token(tokens[1]),
                "open_count": _int_from_token(tokens[2]),
                "bypass_count": _int_from_token(tokens[3]),
                "voltage_mv": _int_from_token(tokens[4], "mV"),
                "current_limit_ma": _int_from_token(tokens[5], "mA"),
                "min_mv": _int_from_token(tokens[6], "mV"),
                "max_mv": _int_from_token(tokens[7], "mV"),
                "children": [],
            }
            blocks.append(current)
        elif current is not None:
            current["children"].append({
                "indent": indent,
                "text": line.strip()[:240],
            })
    return blocks


def _rail_key(name: str | None) -> str | None:
    if not name:
        return None
    n = re.sub(r"[^a-z0-9]+", "_", name.lower())
    for rail in ("l17", "l25", "l7", "s3", "s4", "s5"):
        if re.search(rf"(^|_){rail}($|_)", n):
            return rail
    if "bob" in n and "pin1" in n:
        return "bob_pin1"
    return None


def _classify_rfkill(entry: dict[str, Any]) -> str:
    name = str(entry.get("name") or "").lower()
    kind = str(entry.get("type") or "").lower()
    if "bluetooth" in kind or "bluetooth" in name or name.startswith("hci"):
        return "bluetooth"
    if "wlan" in kind or "wifi" in kind or "wlan" in name or "wifi" in name or name.startswith("phy"):
        return "wifi"
    return "other"


def _parse_net_wifi(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        m = re.match(r"^@@NET\s+(\S+)", line)
        if m:
            current = {"interface": Path(m.group(1)).name}
            rows.append(current)
            continue
        m = re.match(r"^@@FIELD\s+(\w+)=(.*)$", line)
        if m and current is not None:
            current[m.group(1)] = _coerce_value(m.group(2))
    return rows


def _fdt_summary(blob: bytes) -> tuple[dict[str, Any], list[str]]:
    from cheeseburger_bluetooth_audit import (
        _fdt_by_phandle, _fdt_clock_entries, _fdt_nodes, _fdt_path,
        _fdt_pinctrl, _fdt_reg_pairs, _fdt_scalar, _fdt_strings,
        _fdt_supply_consumers,
    )
    from unixnu.devicetree import read_fdt

    warnings: list[str] = []
    try:
        root = read_fdt(blob)
    except Exception as exc:  # noqa: BLE001
        raise ProbeError(f"cannot parse live FDT: {exc}") from exc

    def strings(node: Any, key: str) -> list[str]:
        try:
            return _fdt_strings(node, key)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"{key}: {exc}")
            return []

    def cells(node: Any, key: str) -> list[int]:
        try:
            return node.cells(key)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"{key}: {exc}")
            return []

    def scalar(node: Any, key: str, default: int = 0) -> int:
        try:
            return _fdt_scalar(node, key, default)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"{key}: {exc}")
            return default

    by_phandle = _fdt_by_phandle(root)
    model = strings(root, "model")
    compatible = strings(root, "compatible")
    board_id = cells(root, "qcom,board-id")

    bt_nodes = []
    for node in _fdt_nodes(root):
        comp = strings(node, "compatible")
        if any(item in ("qca,wcn3990", "qcom,wcn3990-bt", "qcom,wcn3990")
               for item in comp):
            bt_nodes.append(node)

    bt_summaries = []
    for bt in bt_nodes:
        supplies = []
        for key, raw in sorted(bt.properties.items()):
            if not key.endswith("-supply") or len(raw) % 4:
                continue
            phandles = list(struct.unpack(f">{len(raw) // 4}I", raw))
            if not phandles:
                continue
            phandle = phandles[0]
            regulator = by_phandle.get(phandle)
            prefix = key[:-len("-supply")]
            voltage_key = prefix + "-voltage-level"
            current_key = prefix + "-current-level"
            request: dict[str, Any] = {}
            if voltage_key in bt.properties:
                request["voltage_level_uv"] = cells(bt, voltage_key)
            if current_key in bt.properties:
                request["current_level_value"] = cells(bt, current_key)
            row: dict[str, Any] = {
                "property": key,
                "phandle": phandle,
                "regulator_name": None,
                "regulator_path": None,
                "min_microvolt": None,
                "max_microvolt": None,
                "qcom_set": None,
                "shared_consumers": [],
                **request,
            }
            if regulator is not None:
                names = strings(regulator, "regulator-name")
                reg_name = names[0] if names else None
                row.update({
                    "regulator_name": reg_name,
                    "regulator_path": _fdt_path(regulator),
                    "min_microvolt": scalar(regulator, "regulator-min-microvolt", 0) or None,
                    "max_microvolt": scalar(regulator, "regulator-max-microvolt", 0) or None,
                    "qcom_set": scalar(regulator, "qcom,set", 0) or None,
                    "shared_consumers": _fdt_supply_consumers(root, phandle, bt),
                    "rail": _rail_key(reg_name),
                })
            supplies.append(row)
        clocks = []
        try:
            clocks = _fdt_clock_entries(bt, by_phandle)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"bt clocks: {exc}")
        bt_summaries.append({
            "path": _fdt_path(bt),
            "compatible": strings(bt, "compatible"),
            "supplies": supplies,
            "clocks": clocks,
        })

    uart_summaries = []
    for uart in _fdt_nodes(root):
        comp = strings(uart, "compatible")
        if "qcom,msm-hsuart-v14" not in comp:
            continue
        try:
            regs = _fdt_reg_pairs(uart)
        except Exception:
            regs = []
        if not any(row.get("address") == 0x0C171000 for row in regs):
            continue
        uart_supplies = []
        for key, raw in sorted(uart.properties.items()):
            if key.endswith("-supply") and len(raw) % 4:
                ph = struct.unpack(">I", raw[:4])[0]
                reg_node = by_phandle.get(ph)
                names = strings(reg_node, "regulator-name") if reg_node else []
                uart_supplies.append({
                    "property": key,
                    "phandle": ph,
                    "regulator_name": names[0] if names else None,
                    "regulator_path": _fdt_path(reg_node) if reg_node else None,
                })
        pinctrl = []
        state_names = strings(uart, "pinctrl-names")
        for index, state_name in enumerate(state_names):
            key = f"pinctrl-{index}"
            if key not in uart.properties:
                continue
            phandles = cells(uart, key)
            try:
                groups = _fdt_pinctrl(uart, phandles, by_phandle)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{key}: {exc}")
                groups = []
            pinctrl.append({"name": state_name, "groups": groups})
        clocks = []
        try:
            clocks = _fdt_clock_entries(uart, by_phandle)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"uart clocks: {exc}")
        uart_summaries.append({
            "path": _fdt_path(uart),
            "compatible": comp,
            "status": strings(uart, "status"),
            "registers": regs,
            "clocks": clocks,
            "supplies": uart_supplies,
            "pinctrl": pinctrl,
        })

    return {
        "model": model,
        "compatible": compatible,
        "board_id": board_id,
        "uart3_nodes": uart_summaries,
        "bluetooth_nodes": bt_summaries,
    }, warnings


def _board_match(board: dict[str, Any]) -> dict[str, Any]:
    product = str(board.get("product_device") or "").lower()
    model = str(board.get("product_model") or "").lower()
    dt_model = " ".join(str(x) for x in (board.get("dt_model") or [])).lower()
    compats = " ".join(str(x) for x in (board.get("dt_compatible") or [])).lower()
    board_id = board.get("board_id") or []
    reasons = []
    if product in {"cheeseburger", "oneplus5"} or "cheeseburger" in product:
        reasons.append("product_device")
    if "oneplus 5" in model or "oneplus a5000" in model:
        reasons.append("product_model")
    if "oneplus 5" in dt_model or "oneplus,cheeseburger" in compats:
        reasons.append("device_tree_model")
    if EXPECTED_BOARD_ID_FAMILY in board_id:
        reasons.append("board_id_family")
    if reasons:
        return {"match": "expected", "reasons": reasons}
    if product or model or dt_model or compats or board_id:
        return {"match": "unexpected", "reasons": []}
    return {"match": "unknown", "reasons": []}


def capture_snapshot(*, adb: Sequence[str] = ("adb",), serial: str | None = None,
                     phase: str = "unspecified", timeout: float = 30.0,
                     max_bytes: int = 2_000_000,
                     include_logs: bool = True,
                     privileged: bool = False) -> dict[str, Any]:
    """Capture one read-only Android snapshot.  No device-side command writes."""
    sources: dict[str, Any] = {}

    def run(label: str, *, max_out: int = max_bytes) -> RunResult:
        return _run_adb(adb, serial, label, timeout=timeout, max_bytes=max_out,
                        privileged=privileged and label != "get_state")

    state_result = run("get_state", max_out=4096)
    sources["get_state"] = _source_meta(state_result, serial)
    state_text = state_result.stdout.decode("utf-8", "replace").strip()
    if state_result.returncode != 0 or state_text != "device":
        raise ProbeError("adb device is not available in state 'device' (no retry attempted)")

    props: dict[str, str | None] = {}
    prop_labels = {
        "product_device": "prop_product_device",
        "product_model": "prop_product_model",
        "product_name": "prop_product_name",
        "boot_hardware": "prop_boot_hardware",
    }
    for key, label in prop_labels.items():
        result = run(label, max_out=4096)
        text = _decode(result, serial).strip() if result.returncode == 0 else ""
        props[key] = text or None
        sources[label] = {"status": _source_status(result, has_content=bool(text)),
                          **_source_meta(result, serial)}

    boot_result = run("boot_id", max_out=4096)
    boot_raw = _decode(boot_result, serial).strip() if boot_result.returncode == 0 else ""
    boot_hash = None
    if re.fullmatch(r"[0-9a-fA-F-]{8,}", boot_raw):
        boot_hash = hashlib.sha256(("bt-power-boot:" + boot_raw.lower()).encode()).hexdigest()
        boot_status = "ok"
    else:
        boot_status = _source_status(boot_result, has_content=bool(boot_raw))
    sources["boot_id"] = {"status": boot_status, **_source_meta(boot_result, serial)}

    fdt_result = run("fdt", max_out=max_bytes)
    fdt_summary: dict[str, Any] = {}
    fdt_warnings: list[str] = []
    if fdt_result.returncode == 0 and fdt_result.stdout[:4] == b"\xd0\x0d\xfe\xed":
        try:
            fdt_summary, fdt_warnings = _fdt_summary(fdt_result.stdout)
            fdt_status = "ok" if not fdt_warnings else "partial"
        except Exception as exc:  # noqa: BLE001
            fdt_status = "parse_error"
            fdt_warnings = [str(exc)]
    else:
        fdt_status = ("denied" if _permission_text(fdt_result.stderr)
                      else _source_status(fdt_result, has_content=False))
    sources["fdt"] = {"status": fdt_status, **_source_meta(fdt_result, serial)}

    dt_fallback: dict[str, Any] = {}
    for key, label in (("dt_model", "dt_model"),
                       ("dt_compatible", "dt_compatible"),
                       ("dt_board_id", "dt_board_id")):
        result = run(label, max_out=4096)
        raw = result.stdout if result.returncode == 0 else b""
        if key == "dt_model":
            text = raw.rstrip(b"\0").decode("utf-8", "replace").strip()
            dt_fallback[key] = [text] if text else []
            has, ok = bool(text), True
        elif key == "dt_compatible":
            parts = [p.decode("utf-8", "replace") for p in raw.rstrip(b"\0").split(b"\0") if p]
            dt_fallback[key] = parts
            has, ok = bool(parts), True
        else:
            if len(raw) >= 4 and len(raw) % 4 == 0:
                dt_fallback[key] = list(struct.unpack(f">{len(raw)//4}I", raw))
                has, ok = True, True
            else:
                dt_fallback[key] = []
                has, ok = False, False
        sources[label] = {"status": _source_status(result, has_content=has, content_ok=ok),
                          **_source_meta(result, serial)}

    reg_result = run("regulators")
    reg_text = _decode(reg_result, serial) if reg_result.returncode == 0 else ""
    reg_entries = _parse_tagged_fields(reg_text, "@@REGULATOR")
    for row in reg_entries:
        row["rail"] = _rail_key(str(row.get("name")) if row.get("name") is not None else None)
    reg_unreadable_fields = reg_text.count("@@UNREADABLE_FIELD ")
    sources["regulators"] = {
        "status": _tagged_status(reg_result, reg_entries, reg_text),
        "unreadable_fields": reg_unreadable_fields,
        **_source_meta(reg_result, serial),
    }

    rfkill_result = run("rfkill")
    rfkill_text = _decode(rfkill_result, serial) if rfkill_result.returncode == 0 else ""
    rfkill_entries = _parse_tagged_fields(rfkill_text, "@@RFKILL")
    for row in rfkill_entries:
        row["class"] = _classify_rfkill(row)
    rfkill_unreadable_fields = rfkill_text.count("@@UNREADABLE_FIELD ")
    sources["rfkill"] = {
        "status": _tagged_status(rfkill_result, rfkill_entries, rfkill_text),
        "unreadable_fields": rfkill_unreadable_fields,
        **_source_meta(rfkill_result, serial),
    }

    settings: dict[str, Any] = {}
    for key, label in (("bluetooth_on", "settings_bluetooth"),
                       ("wifi_on", "settings_wifi")):
        result = run(label, max_out=4096)
        raw = _decode(result, serial).strip() if result.returncode == 0 else ""
        value = int(raw) if re.fullmatch(r"[01]", raw) else None
        settings[key] = value
        sources[label] = {"status": _source_status(result, has_content=value is not None),
                          "value": value, **_source_meta(result, serial)}

    dumpsys_result = run("bluetooth_dumpsys")
    dumpsys_text = _decode(dumpsys_result, serial) if dumpsys_result.returncode == 0 else ""
    bluetooth_state_lines: list[str] = []
    for line in dumpsys_text.splitlines():
        if re.match(r"(?i)^\s*(Bluetooth Status|enabled:|state:|Bluetooth crashed|"
                    r"Bluetooth Service|Adapter state)", line):
            bluetooth_state_lines.append(_redact(line.strip(), serial)[:240])
            if len(bluetooth_state_lines) >= 24:
                break
    sources["bluetooth_dumpsys"] = {
        "status": _source_status(dumpsys_result, has_content=bool(bluetooth_state_lines)),
        **_source_meta(dumpsys_result, serial),
    }

    reg_debug_result = run("regulator_debug")
    reg_debug_text = _decode(reg_debug_result, serial) if reg_debug_result.returncode == 0 else ""
    reg_sections, reg_unreadable = _parse_debug_sections(reg_debug_text)
    summary_blocks: list[dict[str, Any]] = []
    summary_parse_ok = False
    for path, content in reg_sections.items():
        if path.endswith("regulator_summary"):
            parsed = _parse_regulator_summary(content)
            if parsed:
                summary_parse_ok = True
            for block in parsed:
                block["rail"] = _rail_key(block.get("name"))
                if block["rail"] in TARGET_RAILS or any(
                        token in str(block.get("name", "")).lower()
                        for token in ("bt", "bluetooth", "wcn", "qca")):
                    summary_blocks.append(block)
    sources["regulator_debug"] = {
        "status": _source_status(
            reg_debug_result,
            has_content=bool(summary_blocks),
            content_ok=summary_parse_ok if reg_sections else None),
        "sections": sorted(reg_sections),
        "unreadable": reg_unreadable,
        **_source_meta(reg_debug_result, serial),
    }

    clock_result = run("clock_debug")
    clock_text = _decode(clock_result, serial) if clock_result.returncode == 0 else ""
    clock_sections, clock_unreadable = _parse_debug_sections(clock_text)
    clock_lines: list[str] = []
    for path, content in clock_sections.items():
        if not path.endswith("clk_summary"):
            continue
        for line in content.splitlines():
            low = line.lower()
            if any(token in low for token in (
                    "uart3", "blsp1_ahb", "rf_clk2", "blsp1_uart")):
                clock_lines.append(_redact(line.strip(), serial)[:300])
    clock_lines = list(dict.fromkeys(clock_lines))[:120]
    sources["clock_debug"] = {
        "status": _source_status(clock_result, has_content=bool(clock_lines)),
        "sections": sorted(clock_sections),
        "unreadable": clock_unreadable,
        **_source_meta(clock_result, serial),
    }

    pinctrl_result = run("pinctrl_debug")
    pinctrl_text = _decode(pinctrl_result, serial) if pinctrl_result.returncode == 0 else ""
    pinctrl_sections, pinctrl_unreadable = _parse_debug_sections(pinctrl_text)
    pinctrl_lines: list[str] = []
    pin_re = re.compile(r"\b(?:pin\s*)?(?:gpio)?(45|46|47|48)\b", re.IGNORECASE)
    for path, content in pinctrl_sections.items():
        if not (path.endswith("pinmux-pins") or path.endswith("pins")):
            continue
        for line in content.splitlines():
            if pin_re.search(line):
                pinctrl_lines.append(_redact(line.strip(), serial)[:300])
    pinctrl_lines = list(dict.fromkeys(pinctrl_lines))[:240]
    sources["pinctrl_debug"] = {
        "status": _source_status(pinctrl_result, has_content=bool(pinctrl_lines)),
        "sections": sorted(pinctrl_sections),
        "unreadable": pinctrl_unreadable,
        **_source_meta(pinctrl_result, serial),
    }

    net_result = run("wifi_net")
    net_text = _decode(net_result, serial) if net_result.returncode == 0 else ""
    net_entries = _parse_net_wifi(net_text)
    sources["wifi_net"] = {
        "status": _source_status(net_result, has_content=bool(net_entries)),
        **_source_meta(net_result, serial),
    }

    logs: dict[str, Any] = {"enabled": include_logs}
    if include_logs:
        for label in ("dmesg", "logcat"):
            result = run(label, max_out=max_bytes)
            text = _decode(result, serial) if result.returncode == 0 else ""
            selected: list[str] = []
            total = 0
            for line in text.splitlines():
                if re.search(r"(?i)(bluetooth|btfm|wcn3990|qca|hci_|uart3|"
                             r"blsp1[^\n]*uart|pm8998[_-](?:s3|s4|s5|l7|l17|l25)|"
                             r"regulator|rfkill)", line):
                    total += 1
                    if len(selected) < 80:
                        selected.append(_redact(line, serial).strip()[:300])
            status = _source_status(result, has_content=bool(selected))
            logs[label] = {
                "status": status,
                "matching_lines": selected,
                "matching_total_before_limit": total,
                "truncated": result.truncated or total > len(selected),
                **_source_meta(result, serial),
            }

    board = {
        "product_device": props.get("product_device"),
        "product_model": props.get("product_model"),
        "product_name": props.get("product_name"),
        "boot_hardware": props.get("boot_hardware"),
        "dt_model": fdt_summary.get("model") or dt_fallback.get("dt_model", []),
        "dt_compatible": fdt_summary.get("compatible") or dt_fallback.get("dt_compatible", []),
        "board_id": fdt_summary.get("board_id") or dt_fallback.get("dt_board_id", []),
    }
    board["match"] = _board_match(board)

    return {
        "schema": SCHEMA,
        "kind": KIND_SNAPSHOT,
        "captured_utc": _now_utc(),
        "phase": phase,
        "device_identity": {
            "serial_persisted": False,
            "boot_id_persisted": False,
            "boot_id_sha256": boot_hash,
        },
        "board": board,
        "device_tree": {
            "source": "/sys/firmware/fdt",
            "status": fdt_status,
            "summary": fdt_summary,
            "warnings": fdt_warnings[:20],
        },
        "regulators": {
            "status": sources["regulators"]["status"],
            "entries": reg_entries,
            "summary": summary_blocks,
            "summary_parse_ok": summary_parse_ok,
        },
        "rfkill": {
            "status": sources["rfkill"]["status"],
            "entries": rfkill_entries,
        },
        "android_settings": settings,
        "bluetooth_service": {
            "status": sources["bluetooth_dumpsys"]["status"],
            "state_lines": bluetooth_state_lines,
        },
        "bluetooth": {
            "rfkill": [row for row in rfkill_entries if row.get("class") == "bluetooth"],
        },
        "wifi": {
            "rfkill": [row for row in rfkill_entries if row.get("class") == "wifi"],
            "other_rfkill": [row for row in rfkill_entries if row.get("class") == "other"],
            "net": net_entries,
        },
        "clocks": {
            "status": sources["clock_debug"]["status"],
            "uart3_related_lines": clock_lines,
        },
        "pinctrl": {
            "status": sources["pinctrl_debug"]["status"],
            "gpio45_48_lines": pinctrl_lines,
        },
        "logs": logs,
        "sources": sources,
    }


def _normalize_state(value: Any) -> bool | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in {"enabled", "on", "1"}:
        return True
    if text in {"disabled", "off", "0"}:
        return False
    return None


def _snapshot_rail_evidence(snapshot: dict[str, Any], rail: str) -> dict[str, Any]:
    regs = (snapshot.get("regulators") or {}).get("entries") or []
    entries = [row for row in regs if row.get("rail") == rail]
    blocks = [row for row in ((snapshot.get("regulators") or {}).get("summary") or [])
              if row.get("rail") == rail]
    entry = entries[0] if entries else {}
    block = blocks[0] if blocks else {}
    use_count = entry.get("use_count")
    if use_count is None:
        use_count = entry.get("num_users")
    if use_count is None:
        use_count = block.get("use_count")
    voltage = entry.get("microvolts")
    if voltage is None and block.get("voltage_mv") is not None:
        voltage = int(block["voltage_mv"]) * 1000
    consumers = []
    if block:
        for child in block.get("children") or []:
            text = child.get("text") if isinstance(child, dict) else str(child)
            if text:
                consumers.append(text)
    return {
        "present": bool(entries or blocks),
        "matched_names": sorted({str(row.get("name")) for row in entries + blocks if row.get("name")}),
        "state": entry.get("state"),
        "state_enabled": _normalize_state(entry.get("state")),
        "use_count": use_count,
        "num_users": entry.get("num_users"),
        "microvolts": voltage,
        "summary_consumers": consumers,
    }


def _book(snapshot: dict[str, Any], rail: str) -> dict[str, Any]:
    ev = _snapshot_rail_evidence(snapshot, rail)
    ev["sysfs_rows"] = [row for row in ((snapshot.get("regulators") or {}).get("entries") or [])
                        if row.get("rail") == rail]
    ev["summary_blocks"] = [row for row in ((snapshot.get("regulators") or {}).get("summary") or [])
                            if row.get("rail") == rail]
    return ev


def _same_boot(hashes: list[str | None]) -> str:
    if any(not h for h in hashes):
        return "unknown"
    return "same" if len(set(hashes)) == 1 else "different"


def _rfkill_signature(snapshot: dict[str, Any], wifi: bool = False) -> tuple[tuple[Any, ...], ...]:
    rows = ((snapshot.get("wifi") or {}).get("rfkill") if wifi
            else (snapshot.get("bluetooth") or {}).get("rfkill")) or []
    return tuple(sorted(
        (str(row.get("name")), str(row.get("type")), row.get("soft"), row.get("hard"))
        for row in rows))


def _wifi_signature(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "android_wifi_on": (snapshot.get("android_settings") or {}).get("wifi_on"),
        "rfkill": [list(row) for row in _rfkill_signature(snapshot, wifi=True)],
        "net": (snapshot.get("wifi") or {}).get("net") or [],
    }


def _compare_rail(books: list[dict[str, Any]]) -> dict[str, Any]:
    off0, on, off1 = books
    present_all = all(book["present"] for book in books)
    states = [book["state_enabled"] for book in books]
    uses = [book["use_count"] for book in books]
    voltages = [book["microvolts"] for book in books]
    use_delta_on = None
    use_delta_after = None
    if all(isinstance(v, int) for v in uses):
        use_delta_on = uses[1] - uses[0]
        use_delta_after = uses[2] - uses[0]
    state_changed = (states[0] is False and states[1] is True and states[2] is False)
    state_on_only = (states[0] is False and states[1] is True and states[2] is True)
    state_all_on = all(state is True for state in states)
    state_all_off = all(state is False for state in states)
    use_changed = (use_delta_on is not None and use_delta_after is not None and
                   use_delta_on > 0 and use_delta_after <= 0)
    consumers0 = set(off0.get("summary_consumers") or [])
    consumers1 = set(on.get("summary_consumers") or [])
    added_consumers = sorted(consumers1 - consumers0)[:20]
    if not present_all:
        classification = "unknown_missing_rail"
    elif state_changed:
        classification = "state_off_on_off"
    elif use_changed and state_all_on:
        classification = "shared_rail_use_count_delta"
    elif use_changed:
        classification = "use_count_delta"
    elif state_on_only:
        classification = "on_without_return_to_off"
    elif state_all_on:
        classification = "always_on_no_observed_delta"
    elif state_all_off:
        classification = "off_no_observed_delta"
    else:
        classification = "inconclusive"
    return {
        "present_all": present_all,
        "states": states,
        "use_counts": uses,
        "use_delta_on": use_delta_on,
        "use_delta_after": use_delta_after,
        "microvolts": voltages,
        "matched_names": ([book.get("matched_names") for book in books if book.get("matched_names")] or [None])[0],
        "state_changed_off_on_off": state_changed,
        "use_count_delta_off_on_off": use_changed,
        "baseline_already_enabled": states[0] is True,
        "consumers_off_before": off0.get("summary_consumers") or [],
        "consumers_on": on.get("summary_consumers") or [],
        "consumers_off_after": off1.get("summary_consumers") or [],
        "added_consumers_on": added_consumers,
        "classification": classification,
        "software_observed_runtime_delta": bool(state_changed or use_changed),
        "physical_voltage_measured": False,
    }


def _dt_supply_binding(snapshot: dict[str, Any]) -> dict[str, Any]:
    summary = ((snapshot.get("device_tree") or {}).get("summary") or {})
    nodes = summary.get("bluetooth_nodes") or []
    out: dict[str, Any] = {}
    if nodes:
        for row in nodes[0].get("supplies") or []:
            prop = row.get("property")
            if prop:
                out[prop] = {
                    "regulator_name": row.get("regulator_name"),
                    "regulator_path": row.get("regulator_path"),
                    "rail": row.get("rail"),
                    "requested_voltage_level_uv": row.get("voltage_level_uv"),
                    "min_microvolt": row.get("min_microvolt"),
                    "max_microvolt": row.get("max_microvolt"),
                    "qcom_set": row.get("qcom_set"),
                    "shared_consumers": row.get("shared_consumers") or [],
                }
    return out


def _ibs_evidence(snapshot: dict[str, Any]) -> list[str]:
    lines = (((snapshot.get("logs") or {}).get("logcat") or {}).get("matching_lines") or [])
    out = []
    for line in lines:
        if re.search(r"(?i)(serialclockvote|ibs_wake|ibs_sleep|"
                     r"vendor\.qti\.bluetooth.*ibs_handler)", line):
            out.append(line)
            if len(out) >= 40:
                break
    return out


def _status_series(snapshots: list[dict[str, Any]], *names: str) -> dict[str, Any]:
    return {name: [((s.get("sources") or {}).get(name) or {}).get("status")
                   for s in snapshots] for name in names}


def diff_snapshots(off_before: dict[str, Any], on: dict[str, Any],
                   off_after: dict[str, Any]) -> dict[str, Any]:
    snapshots = [off_before, on, off_after]
    warnings: list[str] = []
    board_matches = [((s.get("board") or {}).get("match") or {}).get("match") for s in snapshots]
    valid_board = all(match == "expected" for match in board_matches)
    if not valid_board:
        warnings.append(f"board match is not expected in all snapshots: {board_matches}")

    hashes = [((s.get("device_identity") or {}).get("boot_id_sha256")) for s in snapshots]
    boot_relation = _same_boot(hashes)
    if boot_relation != "same":
        warnings.append(f"same-boot check is {boot_relation}, expected same")

    bindings = [_dt_supply_binding(s) for s in snapshots]
    dt_stable = all(binding == bindings[0] for binding in bindings[1:])
    dt_known = all(((s.get("device_tree") or {}).get("status") in {"ok", "partial"})
                   and bool(bound) for s, bound in zip(snapshots, bindings))
    dt_consistent = dt_stable if dt_known else None
    if dt_known and not dt_stable:
        warnings.append("actual device-tree Bluetooth supply bindings differ between snapshots")
    elif not dt_known:
        warnings.append("actual device-tree Bluetooth supply binding is unavailable in at least one snapshot")

    reg_status = [((s.get("sources") or {}).get("regulators") or {}).get("status")
                  for s in snapshots]
    regulator_readable = any(status in {"ok", "partial"} for status in reg_status)

    rail_books = {rail: [_book(s, rail) for s in snapshots] for rail in TARGET_RAILS}
    rails = {rail: _compare_rail(rail_books[rail]) for rail in TARGET_RAILS}
    for rail in TARGET_RAILS:
        props = [prop for prop, info in bindings[1].items() if info.get("rail") == rail]
        rails[rail]["dt_binding_properties"] = sorted(props)
        rails[rail]["dt_bound_to_bluetooth"] = bool(props)

    s3_io = bindings[1].get("qca,bt-vdd-io-supply")
    s4_binding = bindings[1].get("vddio-supply")
    s3_s4_distinct = None
    if rails["s3"].get("matched_names") and rails["s4"].get("matched_names"):
        s3_s4_distinct = set(rails["s3"]["matched_names"]).isdisjoint(
            set(rails["s4"]["matched_names"]))
    s3_observed = rails["s3"]["software_observed_runtime_delta"]
    s4_observed = rails["s4"]["software_observed_runtime_delta"]
    binding_resolution = "unknown"
    if not (valid_board and boot_relation == "same"):
        binding_resolution = "invalid_session"
    elif not regulator_readable:
        binding_resolution = "unavailable_runtime_access"
    elif not dt_known:
        if s3_observed and not s4_observed:
            binding_resolution = "runtime_s3_delta_dt_binding_unavailable"
        elif s4_observed and not s3_observed:
            binding_resolution = "runtime_s4_delta_dt_binding_unavailable"
        elif not s3_observed and not s4_observed:
            binding_resolution = "no_runtime_delta_dt_binding_unavailable"
        else:
            binding_resolution = "conflicting_or_insufficient_deltas"
    elif s3_observed and not s4_observed and s3_io:
        binding_resolution = "vendor_dt_s3_runtime_delta_observed_s4_not_observed"
    elif s4_observed and not s3_observed and s4_binding:
        binding_resolution = "mainline_dt_s4_runtime_delta_observed_s3_not_observed"
    elif not s3_observed and not s4_observed:
        binding_resolution = "no_runtime_delta_observed"
    else:
        binding_resolution = "conflicting_or_insufficient_deltas"

    wifi_sigs = [_wifi_signature(s) for s in snapshots]
    wifi_known = all(
        (s.get("android_settings") or {}).get("wifi_on") is not None or
        (s.get("rfkill") or {}).get("status") in {"ok", "partial"}
        for s in snapshots)
    wifi_unchanged = all(sig == wifi_sigs[0] for sig in wifi_sigs)
    if wifi_known and not wifi_unchanged:
        warnings.append("Wi-Fi rfkill/net state changed during Bluetooth snapshots")

    pinctrl_lines = [((s.get("pinctrl") or {}).get("gpio45_48_lines") or []) for s in snapshots]
    pinctrl_known = [((s.get("pinctrl") or {}).get("status") in {"ok", "partial"}) for s in snapshots]
    pinctrl_unchanged = all(lines == pinctrl_lines[0] for lines in pinctrl_lines)
    clock_lines = [((s.get("clocks") or {}).get("uart3_related_lines") or []) for s in snapshots]
    clocks_known = [((s.get("clocks") or {}).get("status") in {"ok", "partial"}) for s in snapshots]
    clocks_unchanged = all(lines == clock_lines[0] for lines in clock_lines)

    stable = valid_board and boot_relation == "same" and dt_stable
    if not stable:
        overall = "invalid_or_unproven"
    elif not regulator_readable:
        overall = "insufficient_runtime_access"
    elif binding_resolution.startswith("vendor_dt_s3_") or binding_resolution.startswith("mainline_dt_s4_"):
        overall = "runtime_binding_observed_physical_voltage_unproven"
    elif binding_resolution == "no_runtime_delta_observed":
        overall = "no_runtime_delta"
    else:
        overall = "inconclusive"

    bt_settings = [(s.get("android_settings") or {}).get("bluetooth_on") for s in snapshots]
    bt_service = [((s.get("bluetooth_service") or {}).get("state_lines") or []) for s in snapshots]

    return {
        "schema": SCHEMA,
        "kind": KIND_DIFF,
        "inputs": {
            "off_before_phase": off_before.get("phase"),
            "on_phase": on.get("phase"),
            "off_after_phase": off_after.get("phase"),
        },
        "validity": {
            "board_matches": board_matches,
            "same_boot": boot_relation,
            "device_tree_known": dt_known,
            "device_tree_consistent": dt_consistent,
            "regulator_access": reg_status,
            "regulator_readable": regulator_readable,
            "wifi_state_known": wifi_known,
            "wifi_unchanged": wifi_unchanged if wifi_known else None,
            "pinctrl_known": pinctrl_known,
            "clocks_known": clocks_known,
            "stable": stable,
        },
        "device_tree_binding": {
            "vendor_bt_io_property": "qca,bt-vdd-io-supply",
            "vendor_bt_io": s3_io,
            "mainline_bt_io_property": "vddio-supply",
            "mainline_bt_io": s4_binding,
            "bt_supplies": bindings[1],
            "s3_s4_distinct_regulator_objects": s3_s4_distinct,
            "s3_s4_same_physical_input": "not_proven",
            "binding_resolution": binding_resolution,
        },
        "rails": rails,
        "wifi": {
            "known": wifi_known,
            "unchanged": wifi_unchanged if wifi_known else None,
            "signatures": wifi_sigs,
            "note": "Wi-Fi rfkill and net state are recorded separately; unchanged does not by itself identify a Bluetooth power rail.",
        },
        "bluetooth_rfkill": {
            "phases": [list(_rfkill_signature(s)) for s in snapshots],
        },
        "android_state": {
            "bluetooth_on_settings": bt_settings,
            "observed_bluetooth_toggle_off_on_off": bt_settings == [0, 1, 0],
            "wifi_on_settings": [(s.get("android_settings") or {}).get("wifi_on")
                                 for s in snapshots],
            "bluetooth_service_state_lines": bt_service,
            "ibs_uart_activity_lines": [_ibs_evidence(s) for s in snapshots],
            "note": "Global settings are software switch state, not regulator or RF validation. "
                    "IBS lines show the stock Android Bluetooth stack/UART handshake; they do not identify a PMIC rail.",
        },
        "pinctrl": {
            "status_by_phase": [(s.get("pinctrl") or {}).get("status") for s in snapshots],
            "known_all": all(pinctrl_known),
            "unchanged": pinctrl_unchanged,
            "lines_by_phase": pinctrl_lines,
            "note": "Current debugfs pinmux evidence is not proof of exclusive ownership or pad voltage.",
        },
        "clocks": {
            "status_by_phase": [(s.get("clocks") or {}).get("status") for s in snapshots],
            "known_all": all(clocks_known),
            "unchanged": clocks_unchanged,
            "uart3_related_lines_by_phase": clock_lines,
        },
        "source_status": _status_series(snapshots, "regulators", "regulator_debug",
                                        "rfkill", "clock_debug", "pinctrl_debug", "fdt",
                                        "settings_bluetooth", "settings_wifi",
                                        "bluetooth_dumpsys"),
        "static_reference": STATIC_REFERENCE,
        "pin_preconditions": PIN_PRECONDITIONS,
        "warnings": warnings,
        "conclusion": {
            "overall": overall,
            "runtime_rail_delta_observed": [rail for rail in TARGET_RAILS
                                            if rails[rail]["software_observed_runtime_delta"]],
            "shared_rail_use_count_delta_observed": [
                rail for rail in TARGET_RAILS
                if rails[rail]["classification"] == "shared_rail_use_count_delta"],
            "driver_binding_resolved_from_runtime": binding_resolution in {
                "vendor_dt_s3_runtime_delta_observed_s4_not_observed",
                "mainline_dt_s4_runtime_delta_observed_s3_not_observed",
            },
            "physical_rail_voltage_resolved": False,
            "notes": [
                "sysfs state/use_count and debugfs summary are software-reported evidence, not a voltmeter.",
                "A shared rail can remain enabled with other consumers; only a use_count delta proves an additional consumer during the Bluetooth-on phase.",
                "A regulator name/path difference does not prove two board inputs are electrically distinct; schematic or pad measurement is still required for physical identity.",
            ],
        },
    }


def _load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProbeError(f"cannot read JSON {path}: {exc}") from exc
    if not isinstance(value, dict) or value.get("kind") != KIND_SNAPSHOT:
        raise ProbeError(f"{path} is not a {KIND_SNAPSHOT}")
    return value


def _write_json(path: Path | None, value: dict[str, Any]) -> None:
    text = json.dumps(value, indent=2, sort_keys=False) + "\n"
    if path is None:
        print(text, end="")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _adb_from_arg(value: str) -> list[str]:
    if os.name == "nt":
        return [value]
    return shlex.split(value) or ["adb"]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    cap = sub.add_parser("capture", help="read-only Android snapshot")
    cap.add_argument("--output", type=Path, required=True)
    cap.add_argument("--phase", default="unspecified")
    cap.add_argument("--serial", help="adb -s serial (never written to the snapshot)")
    cap.add_argument("--adb", default="adb", help="host adb executable (optionally with args)")
    cap.add_argument("--timeout", type=float, default=30.0)
    cap.add_argument("--max-bytes", type=int, default=2_000_000)
    cap.add_argument("--no-logs", action="store_true",
                     help="skip dmesg/logcat read-only excerpts")
    cap.add_argument("--privileged", action="store_true",
                     help="use an already-authorized su for the fixed read-only commands")

    dif = sub.add_parser("diff", help="diff off-before/on/off-after snapshots")
    dif.add_argument("--off-before", type=Path, required=True)
    dif.add_argument("--on", type=Path, required=True)
    dif.add_argument("--off-after", type=Path, required=True)
    dif.add_argument("--output", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.mode == "capture":
            snapshot = capture_snapshot(
                adb=_adb_from_arg(args.adb), serial=args.serial, phase=args.phase,
                timeout=args.timeout, max_bytes=args.max_bytes,
                include_logs=not args.no_logs, privileged=args.privileged)
            _write_json(args.output, snapshot)
            return 0
        report = diff_snapshots(
            _load_json(args.off_before), _load_json(args.on), _load_json(args.off_after))
        _write_json(args.output, report)
        return 0 if report["validity"]["stable"] else 3
    except ProbeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
