#!/usr/bin/env python3
"""Offline B0 audit for Cheeseburger WCN3990 Bluetooth.

Verifies the existing GPT/BTFM evidence, firmware hashes and FAT16 file set,
then extracts only the hardware/interface facts needed for B1/B2. It never
opens a device, reads a live partition, uploads firmware, or powers a rail.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cheeseburger_modem_ufs_audit import FatVolume, AuditError  # noqa: E402

OPS_SECTOR_BYTES = 512
CLOCK_NAMES = {
    0xC3298BD7: "clk_gcc_blsp1_uart3_apps_clk",
    0x8CAA5B4F: "clk_gcc_blsp1_ahb_clk",
    0xA7C5602A: "clk_rf_clk2_pin",
}
ADT_TOKENS = (
    "bluetooth",
    "bt_wcn",
    "wcn3990",
    "uart",
    "hsuart",
    "pm8998",
    "qcom,smem",
    "glink",
)
DSC_PATHS = (
    "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth",
    "/System/Library/PrivateFrameworks/MobileBluetooth.framework/MobileBluetooth",
    "/System/Library/PrivateFrameworks/BluetoothManager.framework/BluetoothManager",
    "/System/Library/PrivateFrameworks/BluetoothServices.framework/BluetoothServices",
    "/System/Library/PrivateFrameworks/BluetoothAudio.framework/BluetoothAudio",
    "/System/Library/PrivateFrameworks/BluetoothServicesUI.framework/BluetoothServicesUI",
    "/System/Library/PreferenceBundles/BluetoothSettings.bundle/BluetoothSettings",
    "/System/Library/CoreAccessories/PlugIns/Platform/Platform-Bluetooth.platform/Platform-Bluetooth",
)


class B0Error(Exception):
    pass


def require(condition, message):
    if not condition:
        raise B0Error(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_btfm_from_ops(ops_path: Path, settings_path: Path, source: dict):
    root = ElementTree.parse(settings_path).getroot()
    matches = [
        node.attrib
        for node in root.iter("program")
        if node.attrib.get("filename") == source.get("filename")
        and node.attrib.get("label") == source.get("label")
    ]
    require(len(matches) == 1, "BTFM program is missing or ambiguous in settings.xml")
    attrs = matches[0]
    for key in (
        "filename", "label", "physical_partition_number", "start_sector",
        "num_partition_sectors", "FileOffsetInSrc", "SizeInSectorInSrc",
        "SizeInByteInSrc", "Sha256", "SECTOR_SIZE_IN_BYTES",
    ):
        if key in source:
            require(str(attrs.get(key)) == str(source[key]),
                    f"settings.xml {key} differs from evidence")
    offset = int(attrs["FileOffsetInSrc"]) * OPS_SECTOR_BYTES
    size = int(attrs["SizeInByteInSrc"])
    require(int(attrs["SizeInSectorInSrc"]) * OPS_SECTOR_BYTES == size,
            "BTFM sector and byte sizes disagree")
    require(offset >= 0 and size > 0 and offset + size <= ops_path.stat().st_size,
            "BTFM range is outside OPS")
    with ops_path.open("rb") as stream:
        stream.seek(offset)
        image = stream.read(size)
    require(len(image) == size, "short BTFM read from OPS")
    digest = sha256_bytes(image)
    require(digest.casefold() == str(attrs["Sha256"]).casefold(),
            "BTFM digest differs from settings.xml")
    return image, {
        "source_kind": "ops-range",
        "ops_offset_bytes": offset,
        "ops_size_bytes": size,
        "settings_program": attrs,
    }


def read_btfm_from_ota(ota_path: Path, source: str):
    with zipfile.ZipFile(ota_path) as archive:
        names = [name for name in archive.namelist() if name == source]
        require(len(names) == 1, f"OTA BTFM member is missing or ambiguous: {source}")
        image = archive.read(names[0])
    return image, {"source_kind": "zip-member", "member": names[0]}


def expected_file_metadata(data: bytes) -> dict:
    require(len(data) >= 4, "TLV firmware file is shorter than 4 bytes")
    tlv_type = data[0]
    tlv_payload = int.from_bytes(data[1:4], "little")
    result = {
        "tlv_type": tlv_type,
        "tlv_payload_bytes": tlv_payload,
    }
    if tlv_type == 1:
        require(len(data) >= 20, "type-1 TLV is too short for ROM build")
        result["rom_build_le16"] = int.from_bytes(data[18:20], "little")
    return result


def verify_fat_container(container: dict, image: bytes, expected_files: list[dict]):
    volume = FatVolume(image)
    metadata = volume.metadata()
    require(metadata == container["metadata"], "FAT metadata differs from evidence")
    require(volume.fat_count == 2, "expected two FAT copies")
    fat0 = bytes(volume.data[volume.fat_offset:volume.fat_offset + volume.fat_bytes])
    fat1 = bytes(volume.data[volume.fat_offset + volume.fat_bytes:
                          volume.fat_offset + 2 * volume.fat_bytes])
    require(fat0 == fat1, "FAT mirror copies differ")
    tree = volume.verify_tree(compute_hashes=True, strict_duplicates=True)
    require(tree["last_used_cluster_end"] == container["last_used_cluster_end"],
            "last used cluster boundary differs from evidence")
    actual = {row["path"]: row for row in tree["files"]}
    wanted = {row["path"]: row for row in expected_files}
    require(set(actual) == set(wanted), "BTFM file set differs from evidence")
    details = []
    for path in sorted(actual):
        got = actual[path]
        want = wanted[path]
        for key in ("size", "sha256", "first_cluster", "cluster_count",
                    "allocated_bytes", "short_name"):
            require(got[key] == want[key],
                    f"{path}: {key} differs from evidence")
        data = volume.read_file(path)
        derived = expected_file_metadata(data)
        for key, value in derived.items():
            expected = want.get(key)
            if isinstance(expected, str):
                expected = int(expected, 0)
            require(expected == value,
                    f"{path}: derived {key}={value} differs from evidence {want.get(key)}")
        details.append({**got, **derived})
    return {
        "sha256": sha256_bytes(image),
        "metadata": metadata,
        "both_fats_identical": True,
        "last_used_cluster_end": tree["last_used_cluster_end"],
        "files": details,
        "file_count": len(details),
    }


def verify_gpt(evidence: dict, gpt_report: dict, gpt_path: Path):
    require(sha256_file(gpt_path).casefold() == evidence["gpt_snapshot_sha256"].casefold(),
            "GPT snapshot digest differs from Bluetooth evidence")
    partitions = gpt_report["gpt"]["primary"]["partitions"]
    matches = [item for item in partitions if item["name"] == "bluetooth"]
    require(len(matches) == 1, "Bluetooth partition is missing or duplicated in GPT")
    row = matches[0]
    expected = evidence["partition"]
    derived = {
        "lun": int(gpt_report["sysfs"]["scsi_lun"]),
        "name": row["name"],
        "first_lba": row["first_lba"],
        "last_lba": row["last_lba"],
        "block_size": int(gpt_report["gpt"]["block_size"]),
    }
    require(derived == expected, "Bluetooth GPT geometry differs from evidence")
    return {
        "snapshot_sha256": sha256_file(gpt_path),
        "derived": derived,
        "partition_guid": row["unique_guid"],
        "partition_type_guid": row["type_guid"],
        "blocks": row["blocks"],
    }


def _read_adt_node(blob: bytes, at: int, depth=0):
    if depth > 64 or len(blob) - at < 8:
        raise B0Error("ADT node is truncated")
    count, children = struct.unpack_from("<II", blob, at)
    at += 8
    properties = []
    for _ in range(count):
        if len(blob) - at < 36:
            raise B0Error("ADT property is truncated")
        raw_name, length = struct.unpack_from("<32sI", blob, at)
        length &= 0x7FFFFFFF
        at += 36
        if length > len(blob) - at:
            raise B0Error("ADT property value is truncated")
        properties.append((raw_name.split(b"\0", 1)[0].decode("ascii", "replace"),
                           blob[at:at + length]))
        at += length + (-length % 4)
    nodes = []
    for _ in range(children):
        child, at = _read_adt_node(blob, at, depth + 1)
        nodes.append(child)
    return (properties, nodes), at


def audit_adt(blob: bytes):
    root, end = _read_adt_node(blob, 0)
    require(end == len(blob), "ADT has trailing bytes")
    stats = {"nodes": 0, "properties": 0}
    matches = []

    def walk(node, path):
        properties, children = node
        stats["nodes"] += 1
        mapping = {name: value for name, value in properties}
        name = mapping.get("name", b"?").split(b"\0", 1)[0].decode("ascii", "replace")
        here = path + "/" + name
        for key, value in properties:
            stats["properties"] += 1
            text_name = key.lower()
            text_value = value.decode("latin1", "ignore").lower()
            hit = [token for token in ADT_TOKENS if token in text_name or token in text_value]
            if hit:
                matches.append({"path": here, "property": key, "tokens": hit})
        for child in children:
            walk(child, here)

    walk(root, "")
    return {
        "sha256": sha256_bytes(blob),
        "size": len(blob),
        "node_count": stats["nodes"],
        "property_count": stats["properties"],
        "bluetooth_resource_matches": matches,
        "has_bluetooth_or_uart_resources": bool(matches),
    }


def _fdt_path(node):
    names = []
    while node is not None:
        if node.name:
            names.append(node.name)
        node = node.parent
    return "/" + "/".join(reversed(names))


def _fdt_nodes(root):
    return list(root.walk())


def _fdt_by_phandle(root):
    found = {}
    for node in _fdt_nodes(root):
        for key in ("phandle", "linux,phandle"):
            if key in node.properties:
                found[struct.unpack(">I", node.properties[key])[0]] = node
    return found


def _fdt_strings(node, key):
    raw = node.properties.get(key, b"")
    if not raw:
        return []
    return [part.decode("utf-8", "replace") for part in raw.rstrip(b"\0").split(b"\0")]


def _fdt_scalar(node, key, default=0):
    raw = node.properties.get(key)
    if raw is None:
        return default
    return struct.unpack(">I", raw)[0]


def _fdt_reg_pairs(node):
    parent = node.parent
    addr_cells = _fdt_scalar(parent, "#address-cells", 2) if parent else 2
    size_cells = _fdt_scalar(parent, "#size-cells", 1) if parent else 1
    cells = node.cells("reg")
    stride = addr_cells + size_cells
    if stride == 0 or len(cells) % stride:
        return []
    rows = []
    for i in range(0, len(cells), stride):
        address = 0
        for cell in cells[i:i + addr_cells]:
            address = (address << 32) | cell
        size = 0
        for cell in cells[i + addr_cells:i + stride]:
            size = (size << 32) | cell
        rows.append({"address": address, "size": size})
    return rows


def _fdt_find_compatible(root, needle):
    return [node for node in _fdt_nodes(root)
            if needle in _fdt_strings(node, "compatible")]


def _fdt_clock_entries(node, by_phandle):
    cells = node.cells("clocks")
    names = _fdt_strings(node, "clock-names")
    entries = []
    pos = 0
    index = 0
    while pos < len(cells):
        phandle = cells[pos]
        pos += 1
        provider = by_phandle.get(phandle)
        require(provider is not None, f"clock provider phandle {phandle:#x} is missing")
        count = _fdt_scalar(provider, "#clock-cells", 0)
        ids = cells[pos:pos + count]
        require(len(ids) == count, "truncated clock specifier")
        pos += count
        ident = ids[0] if ids else None
        entries.append({
            "name": names[index] if index < len(names) else None,
            "provider": _fdt_path(provider),
            "phandle": phandle,
            "id": f"0x{ident:08x}" if ident is not None else None,
            "resolved_name": CLOCK_NAMES.get(ident) if ident is not None else None,
        })
        index += 1
    return entries


def _fdt_interrupt_map(node, by_phandle):
    cells = node.cells("interrupt-map")
    child_addr_cells = _fdt_scalar(node, "#address-cells", 0)
    child_irq_cells = _fdt_scalar(node, "#interrupt-cells", 1)
    pos = 0
    out = []
    while pos < len(cells):
        start = pos
        child_addr = cells[pos:pos + child_addr_cells]
        pos += child_addr_cells
        child_irq = cells[pos:pos + child_irq_cells]
        pos += child_irq_cells
        require(pos < len(cells), "truncated interrupt-map parent phandle")
        parent_phandle = cells[pos]
        pos += 1
        parent = by_phandle.get(parent_phandle)
        require(parent is not None, f"interrupt-map parent {parent_phandle:#x} missing")
        parent_addr_cells = _fdt_scalar(parent, "#address-cells", 0)
        parent_irq_cells = _fdt_scalar(parent, "#interrupt-cells", 0)
        parent_addr = cells[pos:pos + parent_addr_cells]
        pos += parent_addr_cells
        parent_irq = cells[pos:pos + parent_irq_cells]
        pos += parent_irq_cells
        entry = {
            "child_interrupt": child_irq[0] if child_irq else None,
            "parent": _fdt_path(parent),
            "parent_compatible": _fdt_strings(parent, "compatible"),
            "parent_address": parent_addr,
            "parent_interrupt": parent_irq,
            "raw_cells": cells[start:pos],
        }
        compatible = _fdt_strings(parent, "compatible")
        if "arm,gic-v3" in compatible and len(parent_irq) >= 2:
            entry["gic_type"] = "SPI" if parent_irq[0] == 0 else "PPI"
            entry["gic_number"] = parent_irq[1]
            entry["gic_flags"] = parent_irq[2] if len(parent_irq) > 2 else None
        out.append(entry)
    return out


def _fdt_pinctrl(node, phandles, by_phandle):
    out = []
    for phandle in phandles:
        target = by_phandle.get(phandle)
        require(target is not None, f"pinctrl phandle {phandle:#x} missing")
        children = {child.name: child for child in target.children}
        pins = []
        function = None
        if "mux" in children:
            raw = children["mux"].properties.get("pins", b"")
            pins = [part.decode("ascii", "replace")
                    for part in raw.rstrip(b"\0").split(b"\0") if part]
            functions = _fdt_strings(children["mux"], "function")
            function = functions[0] if functions else None
        config = {}
        if "config" in children:
            for key, value in children["config"].properties.items():
                if key in ("bias-disable", "bias-pull-up", "bias-pull-down",
                           "bias-no-pull", "bias-high-impedance"):
                    config[key] = True
                elif key == "drive-strength":
                    config[key] = struct.unpack(">I", value)[0]
        out.append({
            "node": _fdt_path(target),
            "phandle": phandle,
            "pins": pins,
            "function": function,
            "config": config,
        })
    return out



def _fdt_supply_consumers(root, phandle, exclude_node):
    """Every node property ending in -supply that references this phandle."""
    consumers = []
    for node in _fdt_nodes(root):
        if node is exclude_node:
            continue
        for key, raw in node.properties.items():
            if not key.endswith("-supply") or len(raw) % 4:
                continue
            for offset in range(0, len(raw), 4):
                if struct.unpack(">I", raw[offset:offset + 4])[0] == phandle:
                    consumers.append({"path": _fdt_path(node), "property": key})
                    break
    consumers.sort(key=lambda row: (row["path"], row["property"]))
    return consumers


def analyze_vendor_dtb(dtb_path: Path):
    sys.path.insert(0, str(ROOT / "scripts"))
    from unixnu.devicetree import read_fdt

    root = read_fdt(dtb_path.read_bytes())
    by_phandle = _fdt_by_phandle(root)
    uarts = [node for node in _fdt_find_compatible(root, "qcom,msm-hsuart-v14")
             if _fdt_reg_pairs(node)[:1] == [{"address": 0x0C171000, "size": 0x200}]]
    require(len(uarts) == 1, "BLSP1 UART3 node is missing or ambiguous")
    uart = uarts[0]
    regs = _fdt_reg_pairs(uart)
    require(regs == [
        {"address": 0x0C171000, "size": 0x200},
        {"address": 0x0C144000, "size": 0x25000},
    ], "UART3/BAM register ranges differ")
    irq_map = _fdt_interrupt_map(uart, by_phandle)
    gic = [entry for entry in irq_map if entry.get("gic_type") == "SPI"]
    require([entry["gic_number"] for entry in gic] == [109, 238],
            "UART3/BAM GIC SPI numbers differ")
    require(len(irq_map) == 3 and irq_map[2]["parent_interrupt"] and
            irq_map[2]["parent_interrupt"][0] == 46,
            "UART3 wakeup GPIO mapping differs")
    sleep_phandles = uart.cells("pinctrl-0")
    default_phandles = uart.cells("pinctrl-1")
    sleep = _fdt_pinctrl(uart, sleep_phandles, by_phandle)
    default = _fdt_pinctrl(uart, default_phandles, by_phandle)
    require([pin for row in default for pin in row["pins"]] ==
            ["gpio45", "gpio46", "gpio47", "gpio48"],
            "UART3 default pin set differs")
    require(all(row["function"] == "blsp_uart3_a" for row in default),
            "UART3 default mux function differs")

    bt_nodes = [node for node in _fdt_find_compatible(root, "qca,wcn3990")
                if _fdt_path(node).endswith("/bt_wcn3990")]
    require(len(bt_nodes) == 1, "vendor bt_wcn3990 node is missing or ambiguous")
    bt = bt_nodes[0]
    supplies = []
    regulator_by_name = {}
    for phandle, node in by_phandle.items():
        names = _fdt_strings(node, "regulator-name")
        if names:
            regulator_by_name[names[0]] = node
    for key, raw in sorted(bt.properties.items()):
        if not key.startswith("qca,bt-") or not key.endswith("-supply"):
            continue
        phandle = struct.unpack(">I", raw)[0]
        regulator = by_phandle.get(phandle)
        require(regulator is not None, f"missing regulator for {key}")
        reg_names = _fdt_strings(regulator, "regulator-name")
        prefix = key[:-len("-supply")]
        level_key = prefix + "-voltage-level"
        level = bt.cells(level_key) if level_key in bt.properties else []
        supplies.append({
            "property": key,
            "phandle": phandle,
            "regulator_path": _fdt_path(regulator),
            "regulator_name": reg_names[0] if reg_names else None,
            "min_microvolt": _fdt_scalar(regulator, "regulator-min-microvolt", 0),
            "max_microvolt": _fdt_scalar(regulator, "regulator-max-microvolt", 0),
            "requested_voltage_level": level,
            "voltage_level_property": level_key if level else None,
            "qcom_set": _fdt_scalar(regulator, "qcom,set", 0),
            "shared_consumers": _fdt_supply_consumers(root, phandle, bt),
        })

    s4 = regulator_by_name.get("pm8998_s4")
    s4_info = None
    if s4 is not None:
        s4_info = {
            "path": _fdt_path(s4),
            "min_microvolt": _fdt_scalar(s4, "regulator-min-microvolt", 0),
            "max_microvolt": _fdt_scalar(s4, "regulator-max-microvolt", 0),
        }
    io_supply = next((row for row in supplies if row["property"] == "qca,bt-vdd-io-supply"), None)
    rpm_nodes = [node for node in _fdt_nodes(root)
                 if "qcom,rpm-glink" in _fdt_strings(node, "compatible")]
    require(len(rpm_nodes) == 1, "RPM GLINK control node is missing or ambiguous")
    rpm = rpm_nodes[0]
    rpm_info = {
        "path": _fdt_path(rpm),
        "compatible": _fdt_strings(rpm, "compatible"),
        "channel": _fdt_strings(rpm, "rpm-channel-name"),
        "glink_edge": _fdt_strings(rpm, "qcom,glink-edge"),
        "supplies_under_rpm_smd": sum(
            1 for row in supplies if row["regulator_path"].startswith("/soc/qcom,rpm-smd/")),
        "independent_power_assumed": False,
    }

    return {
        "sha256": sha256_file(dtb_path),
        "uart": {
            "path": _fdt_path(uart),
            "compatible": _fdt_strings(uart, "compatible"),
            "status": _fdt_strings(uart, "status"),
            "registers": regs,
            "reg_names": _fdt_strings(uart, "reg-names"),
            "bam_tx_ep": _fdt_scalar(uart, "qcom,bam-tx-ep-pipe-index", 0),
            "bam_rx_ep": _fdt_scalar(uart, "qcom,bam-rx-ep-pipe-index", 0),
            "master_id": _fdt_scalar(uart, "qcom,master-id", 0),
            "rx_inject": _fdt_scalar(uart, "qcom,rx-char-to-inject", 0),
            "inject_on_wakeup": "qcom,inject-rx-on-wakeup" in uart.properties,
            "interrupts": irq_map,
            "gic_spis": [entry["gic_number"] for entry in gic],
            "wakeup_gpio": irq_map[2]["parent_interrupt"][0],
            "clocks": _fdt_clock_entries(uart, by_phandle),
            "pinctrl_sleep": sleep,
            "pinctrl_default": default,
        },
        "bluetooth_node": {
            "path": _fdt_path(bt),
            "compatible": _fdt_strings(bt, "compatible"),
            "clocks": _fdt_clock_entries(bt, by_phandle),
            "supplies": supplies,
        },
        "voltage_binding": {
            "vendor_io_supply": io_supply,
            "pm8998_s4": s4_info,
            "s3_s4_status": "unresolved",
            "s3_s4_note": (
                "PVT1 vendor DTB binds qca,bt-vdd-io-supply to pm8998_s3 "
                "(1.352 V); mainline OnePlus common DTS uses vreg_s4a_1p8. "
                "Do not substitute S4 for PVT1 without B2/rail evidence."
                if io_supply and io_supply.get("regulator_name") == "pm8998_s3"
                else "PVT1 supply binding differs from expected S3/S4 reference"
            ),
            "binding_is_static_only": True,
            "measured_rail_voltage": None,
            "rpm_transport_evidence": {
                "source": ("gpu/cheeseburger-a540-metal-20g81 A2b.23 "
                           "(83d9705b, separate branch, not merged)"),
                "peer_version_ack_observed": True,
                "peer_open_ack_observed": True,
                "proves": "XNU can complete an RPM GLINK VERSION/OPEN handshake",
                "does_not_prove": [
                    "a Bluetooth regulator vote",
                    "PM8998 S3/S4 set or measured voltage",
                    "which consumers hold a rail on the current boot",
                ],
            },
        },
        "rpm_dependency": rpm_info,
        "vendor_bluetooth_power": {
            "reference": ("LineageOS 9932c9e3 drivers/bluetooth/bluetooth-power.c "
                          "bluetooth_power()/bt_dt_parse_vreg_info()"),
            "supply_property_prefix": "qca,bt-",
            "enable_order": ["vdd_io", "vdd_xtal", "vdd_core", "vdd_pa",
                             "vdd_ldo", "chip_pwd", "chip_clk", "reset_gpio"],
            "disable_order": ["reset_gpio", "chip_clk", "chip_pwd",
                              "vdd_ldo", "vdd_pa", "vdd_core", "vdd_xtal",
                              "vdd_io"],
            "has_reset_gpio": "qca,bt-reset-gpio" in bt.properties,
            "has_chip_clock": "clocks" in bt.properties,
            "note": ("Vendor driver calls regulator_set_voltage(level), "
                     "regulator_set_load(level) and regulator_enable per rail; "
                     "enable/disable are runtime actions, not DT state."),
        },
        "tlm_readonly_audit": {
            "tile_base": "0x03400000",
            "tile_reg_bytes": "0x00c00000",
            "tile": "EAST",
            "tile_offset": "0x900000",
            "pin_stride": "0x1000",
            "pins": [45, 46, 47, 48],
            "window_base": "0x03d2d000",
            "window_bytes": "0x3008",
            "register_offsets": {"ctl": 0, "io": 4,
                                 "intr_cfg": 8, "intr_status": 12},
            "ctl_fields": {"mux_bits": [2, 4], "bias_bits": [0, 1],
                           "drive_bits": [6, 8], "oe_bit": 9},
            "io_fields": {"in_bit": 0, "out_bit": 1},
            "mux_values": {"0": "gpio", "1": "blsp_spi3",
                           "2": "blsp_uart3_a",
                           "3": {"45": "blsp_uim3_a", "46": "blsp_uim3_a",
                                 "47": "blsp_i2c3", "48": "blsp_i2c3"}},
            "bias_values": {"0": "no-pull", "1": "pull-down",
                            "2": "keeper", "3": "pull-up"},
            "drive_formula": "mA = (raw + 1) * 2",
            "source": ("LineageOS 9932c9e3 drivers/pinctrl/qcom/pinctrl-msm8998.c "
                       "PINGROUP/EAST/REG_SIZE and pinctrl-msm.c "
                       "msm_pinmux_set_mux/msm_config_group_set/msm_gpio_get"),
            "clock_gate": "none in pinctrl-msm.c (devm_ioremap_resource only)",
            "read_side_effects": ("ctl/io are plain readl with no side effect; "
                                  "intr_status is acknowledged by write "
                                  "(write-to-clear), never by read"),
            "whitelisted_addresses": [
                "0x%08x" % (0x03d2d000 + pin * 0x1000 + word * 4)
                for pin in range(4) for word in range(2)
            ],
            "owner_visible": False,
            "owner_note": ("TLMM has no software-owner tag; the snapshot shows "
                           "the last mux/bias/OE configuration and sampled pin "
                           "levels, not which driver set it"),
            "avoided": ["intr_cfg", "intr_status", "UART3/BAM", "GCC clocks",
                        "PM8998", "RPM/GLINK"],
        },
    }


def audit_current_tree(repo_root: Path):
    board = (repo_root / "devices/cheeseburger/board.toml").read_text(encoding="utf-8")
    disabled = "com.apple.bluetoothd" in board and "sheng-disable-jobs" in board
    component_text = (repo_root / "components.toml").read_text(encoding="utf-8")
    declared = bool(re.search(r'id\s*=\s*"QcaBluetooth"', component_text))
    source_present = (repo_root / "drivers/QcaBluetooth").is_dir()
    tokens = (
        "0x0c171000", "0x0c144000", "c3298bd7", "8caa5b4f",
        "a7c5602a", "qca,wcn3990",
    )
    matches = []
    for base in (repo_root / "drivers", repo_root / "devices"):
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in {
                ".c", ".cc", ".cpp", ".h", ".hpp", ".m", ".mm", ".toml",
            }:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for token in tokens:
                if token in text:
                    matches.append({"path": str(path.relative_to(repo_root)), "token": token})
    return {
        "bluetoothd_disabled_by_board": disabled,
        "qca_bluetooth_component_declared": declared,
        "qca_bluetooth_source_present": source_present,
        "checked_in_resource_references": matches,
        "resource_owner_known": False,
    }


def audit_dscache(cache_dir: Path, python_tools: Path | None):
    if python_tools is not None:
        sys.path.insert(0, str(python_tools))
    try:
        from apple_symbols.shared_cache import SharedCacheSymbols
    except ImportError as error:
        return {"available": False, "reason": f"apple_symbols unavailable: {error}"}
    try:
        cache = SharedCacheSymbols.load(cache_dir)
    except Exception as error:  # noqa: BLE001 - audit records unavailable external cache
        return {"available": False, "reason": f"cache load failed: {error}"}
    try:
        by_path = {image.path: image for image in cache.images}
        rows = []
        for path in DSC_PATHS:
            image = by_path.get(path)
            if image is None:
                rows.append({"path": path, "present": False})
                continue
            symtab = cache._symtab(image)  # audit-only use of symbol helper
            key_symbols = []
            for offset in symtab.name_offsets:
                try:
                    name = cache._symbol_name(image, offset)
                except Exception:
                    continue
                if any(token in name.lower() for token in (
                    "firmware", "reset", "session", "hci", "attach",
                    "transport", "btreset")):
                    if name not in key_symbols:
                        key_symbols.append(name)
                    if len(key_symbols) >= 12:
                        break
            rows.append({
                "path": path,
                "present": True,
                "uuid": image.uuid,
                "vmaddr": f"0x{image.vmaddr:x}",
                "vmsize": image.vmsize,
                "symbol_count": len(symtab.addresses),
                "key_symbols": key_symbols,
            })
        return {
            "available": True,
            "image_count": len(cache.images),
            "bluetoothd_is_shared_cache_image": any(
                image.path == "/usr/sbin/bluetoothd" for image in cache.images),
            "images": rows,
        }
    finally:
        cache.close()


def build_interface_table(peripheral_evidence: dict, current: dict, dscache: dict):
    ios = peripheral_evidence["ios"]
    launchd = ios["launchd"]["bluetoothd"]
    prelink = ios["original_prelink"]["com.apple.driver.AppleBluetooth"]
    personality = prelink["selected_matches"]["AppleBluetooth"]
    rows = [
        {
            "kind": "launchd-job", "label": launchd["Label"],
            "user": launchd.get("UserName"), "program": launchd["program"],
            "run_at_load": launchd.get("RunAtLoad"),
            "current_board_disabled": current["bluetoothd_disabled_by_board"],
            "matched_strings": launchd.get("matched_strings", []),
        },
        {
            "kind": "prelinked-driver", "bundle": "com.apple.driver.AppleBluetooth",
            "personality": "AppleBluetooth", "io_class": personality.get("IOClass"),
            "io_name_match": personality.get("IONameMatch"),
            "io_provider_class": personality.get("IOProviderClass"),
            "provider_must_be_published_later": True,
        },
        {
            "kind": "device-string", "path": "/dev/cu.bluetooth",
            "status": "not present in current packaged ADT; publication is B7 work",
        },
        {
            "kind": "audio-plugin", "name": "BTAudioHALPlugin",
            "status": "not loaded; audio acceptance is B9",
        },
    ]
    if dscache.get("available"):
        rows.append({
            "kind": "dyld-shared-cache",
            "bluetoothd_is_image": dscache.get("bluetoothd_is_shared_cache_image"),
            "frameworks": dscache.get("images", []),
        })
    return rows


def build_report(args):
    evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    peripheral = json.loads(Path(args.peripheral_evidence).read_text(encoding="utf-8"))
    gpt = json.loads(Path(args.gpt).read_text(encoding="utf-8"))
    gpt_result = verify_gpt(evidence, gpt, Path(args.gpt))

    containers = []
    for container in evidence["containers"]:
        source = container["source"]
        if isinstance(source, dict):
            require(args.ops and args.settings,
                    "OPS and settings paths are required for OPS BTFM source")
            image, extra = read_btfm_from_ops(
                Path(args.ops), Path(args.settings), source)
        else:
            require(args.ota_zip, "OTA zip path is required for zip BTFM source")
            image, extra = read_btfm_from_ota(Path(args.ota_zip), source)
        require(sha256_bytes(image).casefold() == container["sha256"].casefold(),
                "BTFM container digest differs from evidence")
        verified = verify_fat_container(
            container, image, evidence["identical_files"])
        containers.append({
            "version": container["version"],
            "package": container.get("package"),
            **extra,
            **verified,
        })

    dtb_result = analyze_vendor_dtb(Path(args.dtb))
    adt_result = audit_adt(Path(args.adt).read_bytes())
    current = audit_current_tree(Path(args.repo_root))
    dscache = audit_dscache(Path(args.dscache), Path(args.python_tools)
                            if args.python_tools else None) if args.dscache else {
                                "available": False, "reason": "not requested"}
    interface_table = build_interface_table(peripheral, current, dscache)

    mainline = None
    if args.mainline_dts:
        mainline_path = Path(args.mainline_dts)
        text = mainline_path.read_text(encoding="utf-8")
        mainline = {
            "path": str(mainline_path),
            "sha256": sha256_file(mainline_path),
            "vddio_supply_lines": [line.strip() for line in text.splitlines()
                                   if "vddio-supply" in line][:4],
        }

    return {
        "schema": 1,
        "kind": "cheeseburger-bluetooth-b0-b1-offline",
        "scope": "offline only; no device, partition read, UART, power rail or firmware transfer",
        "gpt": gpt_result,
        "containers": containers,
        "identical_file_count": len(evidence["identical_files"]),
        "identical_file_paths": sorted(row["path"] for row in evidence["identical_files"]),
        "adt": adt_result,
        "vendor_dtb": dtb_result,
        "current_tree": current,
        "bluetoothd_interface_table": interface_table,
        "dscache": dscache,
        "mainline_reference": mainline,
        "conclusion": {
            "btfm_verified": True,
            "vendor_dtb_uart3_verified": True,
            "packaged_adt_has_uart_bluetooth": adt_result["has_bluetooth_or_uart_resources"],
            "bluetoothd_disabled": current["bluetoothd_disabled_by_board"],
            "independent_power_proven": False,
            "s3_vs_s4": "unresolved",
            "hardware_execution_observed": False,
            "tlm_gpio45_48_readonly_safe": True,
            "tlm_gpio45_48_owner_visible": False,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--peripheral-evidence", required=True, type=Path)
    parser.add_argument("--gpt", required=True, type=Path)
    parser.add_argument("--ops", type=Path)
    parser.add_argument("--settings", type=Path)
    parser.add_argument("--ota-zip", type=Path)
    parser.add_argument("--dtb", required=True, type=Path)
    parser.add_argument("--adt", required=True, type=Path)
    parser.add_argument("--repo-root", default=ROOT, type=Path)
    parser.add_argument("--dscache", type=Path)
    parser.add_argument("--python-tools", type=Path)
    parser.add_argument("--mainline-dts", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = build_report(args)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(json.dumps(report["conclusion"], ensure_ascii=False))
    if not report["conclusion"]["btfm_verified"]:
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except (B0Error, AuditError, OSError, ValueError) as error:
        print(f"bluetooth-audit: {error}", file=sys.stderr)
        raise SystemExit(2)