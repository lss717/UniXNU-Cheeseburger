#!/usr/bin/env python3
"""Check the OnePlus 5 companion topology patch against a built XNU ADT."""
import argparse
import json
import re
import struct
from pathlib import Path


def parse_node(blob, offset):
    property_count, child_count = struct.unpack_from("<II", blob, offset)
    cursor = offset + 8
    properties = {}
    for _ in range(property_count):
        name_raw, size = struct.unpack_from("<32sI", blob, cursor)
        cursor += 36
        name = name_raw.split(b"\0", 1)[0].decode("ascii")
        properties[name] = blob[cursor:cursor + size]
        cursor += size + (-size) % 4
    children = []
    for _ in range(child_count):
        child, cursor = parse_node(blob, cursor)
        children.append(child)
    return {"properties": properties, "children": children}, cursor


def walk(node, path=()):
    name = node["properties"].get("name", b"?").rstrip(b"\0").decode("ascii")
    here = (*path, name)
    yield here, node
    for child in node["children"]:
        yield from walk(child, here)


def cpu_nodes(adt_path):
    blob = adt_path.read_bytes()
    root, end = parse_node(blob, 0)
    if end != len(blob):
        raise SystemExit(f"ADT trailing bytes: parsed {end:#x}, total {len(blob):#x}")
    rows = []
    for path, node in walk(root):
        if len(path) != 3 or path[0] != "device-tree" or path[1] != "cpus":
            continue
        state = node["properties"].get("state")
        reg_raw = node["properties"].get("reg")
        cluster_raw = node["properties"].get("cluster-type")
        if state is None or reg_raw is None or cluster_raw is None:
            raise SystemExit(f"{path}: missing state, reg, or cluster-type")
        if len(reg_raw) != 4 or len(cluster_raw) != 4:
            raise SystemExit(f"{path}: reg/cluster-type must be u32")
        char = chr(struct.unpack("<I", cluster_raw)[0])
        rows.append({
            "cpu_id": len(rows),
            "node": "/" + "/".join(path),
            "state": state.rstrip(b"\0").decode("ascii"),
            "reg": struct.unpack("<I", reg_raw)[0],
            "cluster_type": char,
        })
    return rows


def macros(board_config):
    text = board_config.read_text(encoding="utf-8")
    start = text.index("#ifdef ARM64_BOARD_CONFIG_BCM2837")
    end = text.index("#endif", start)
    block = text[start:end]
    values = {}
    for name in ("MAX_CPUS", "MAX_CPU_CLUSTERS", "MAX_CPU_CLUSTER_PHY_ID", "HAS_CLUSTER",
                 "HAS_MPIDR_CLUSTER", "__ARM_AMP__"):
        match = re.search(rf"^#define\s+{re.escape(name)}\s+([0-9]+)", block, re.MULTILINE)
        values[name] = int(match.group(1)) if match else None
    return values, block


def simulate(rows, cpu_limit, has_cluster, max_cpus, max_clusters, max_phy):
    selected = []
    boot_seen = False
    for row in rows:
        is_boot = row["state"] == "running"
        if not is_boot and not boot_seen:
            # cpumask defaults to all ones, so only the cpus=N reservation rule applies.
            if len(selected) >= cpu_limit - 1:
                continue
        if len(selected) >= cpu_limit:
            break
        selected.append(row)
        boot_seen |= is_boot
    if len(selected) != cpu_limit:
        raise SystemExit(f"cpus={cpu_limit}: selected {len(selected)} CPUs")
    if len(selected) > max_cpus:
        raise SystemExit(f"cpus={cpu_limit}: {len(selected)} exceeds MAX_CPUS={max_cpus}")
    cluster_map = {}
    counts = {}
    max_core = {}
    result = []
    for cpu_id, row in enumerate(selected):
        phys_cluster = (row["reg"] >> 8) if has_cluster else int(row["cluster_type"] == "P")
        if phys_cluster > max_phy:
            raise SystemExit(f"{row['node']}: phys_cluster_id {phys_cluster} exceeds {max_phy}")
        logical_cluster = cluster_map.setdefault(phys_cluster, len(cluster_map))
        if logical_cluster >= max_clusters:
            raise SystemExit(f"{row['node']}: logical cluster {logical_cluster} exceeds MAX_CPU_CLUSTERS={max_clusters}")
        counts[logical_cluster] = counts.get(logical_cluster, 0) + 1
        core = row["reg"] & 0xFF
        max_core[phys_cluster] = max(max_core.get(phys_cluster, 0), core)
        result.append({
            "cpu_id": cpu_id,
            "node": row["node"],
            "reg": row["reg"],
            "cluster_type": row["cluster_type"],
            "phys_cluster_id": phys_cluster,
            "logical_cluster_id": logical_cluster,
            "cluster_core_id": core,
        })
    offsets = {}
    offset = 0
    for phys_cluster in sorted(cluster_map):
        offsets[phys_cluster] = offset
        offset += max_core[phys_cluster] + 1
    if offset > max_cpus:
        raise SystemExit(f"cluster offsets require {offset} slots, MAX_CPUS={max_cpus}")
    return {
        "cpu_count": len(result),
        "cluster_count": len(cluster_map),
        "per_cluster_cpu_counts": {str(k): v for k, v in counts.items()},
        "cluster_offsets": {str(k): v for k, v in offsets.items()},
        "cluster_offset_slots": offset,
        "cpus": result,
    }


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--adt", required=True, type=Path)
parser.add_argument("--board-config", required=True, type=Path)
parser.add_argument("--start-asm", required=True, type=Path)
parser.add_argument("--machine-routines", required=True, type=Path)
parser.add_argument("--report", type=Path)
args = parser.parse_args()
values, block = macros(args.board_config)
required = ("MAX_CPUS", "MAX_CPU_CLUSTERS", "MAX_CPU_CLUSTER_PHY_ID", "HAS_MPIDR_CLUSTER")
missing = [name for name in required if values[name] is None]
if missing:
    raise SystemExit(f"missing BCM2837 macro(s): {', '.join(missing)}")
if values["HAS_MPIDR_CLUSTER"] != 1:
    raise SystemExit("HAS_MPIDR_CLUSTER must be 1 for MPIDR Affinity1 cluster lookup")
if values["HAS_CLUSTER"] not in (None, 0):
    raise SystemExit("HAS_CLUSTER must stay unset to avoid Apple-only CPU_OVRD paths")
if values["MAX_CPU_CLUSTER_PHY_ID"] != values["MAX_CPU_CLUSTERS"] - 1:
    raise SystemExit("MAX_CPU_CLUSTER_PHY_ID must cover every physical cluster")
if values["__ARM_AMP__"] is not None:
    raise SystemExit("__ARM_AMP__ must remain unset to preserve existing SMP pset behavior")
start_text = args.start_asm.read_text(encoding="utf-8")
mpidr_section = start_text[start_text.index("mrs\t\tx15, MPIDR_EL1"):]
mpidr_section = mpidr_section[:mpidr_section.index("ldr\t\tx1,")]
if "#if HAS_CLUSTER || HAS_MPIDR_CLUSTER" not in mpidr_section or "#0xFFFF" not in mpidr_section:
    raise SystemExit("start.s does not use HAS_CLUSTER/Affinity1+AFF0 CPU matching")
machine_text = args.machine_routines.read_text(encoding="utf-8")
if "#if HAS_CLUSTER || HAS_MPIDR_CLUSTER" not in machine_text or "phys_cluster_id = MPIDR_CLUSTER_ID(cpu->phys_id)" not in machine_text:
    raise SystemExit("machine_routines.c does not select MPIDR Affinity1 under HAS_CLUSTER")
if "assert(phys_cluster_id <= MAX_CPU_CLUSTER_PHY_ID)" not in machine_text:
    raise SystemExit("physical-cluster assertion was removed")
rows = cpu_nodes(args.adt)
expected_regs = [0, 1, 2, 3, 0x100, 0x101, 0x102, 0x103]
if [row["reg"] for row in rows] != expected_regs:
    raise SystemExit(f"unexpected CPU regs: {[row['reg'] for row in rows]}")
if [row["cluster_type"] for row in rows] != ["E", "E", "E", "E", "P", "P", "P", "P"]:
    raise SystemExit("P/E raw values changed")
uses_mpidr_cluster = values["HAS_CLUSTER"] == 1 or values["HAS_MPIDR_CLUSTER"] == 1
one = simulate(rows, 1, uses_mpidr_cluster, values["MAX_CPUS"], values["MAX_CPU_CLUSTERS"], values["MAX_CPU_CLUSTER_PHY_ID"])
eight = simulate(rows, 8, uses_mpidr_cluster, values["MAX_CPUS"], values["MAX_CPU_CLUSTERS"], values["MAX_CPU_CLUSTER_PHY_ID"])
if one["cluster_count"] != 1 or one["cpus"][0]["phys_cluster_id"] != 0:
    raise SystemExit(f"unexpected cpus=1 topology: {one}")
if one["cpus"][0]["cpu_id"] != 0 or one["cpus"][0]["reg"] != 0 or one["cpus"][0]["cluster_type"] != "E":
    raise SystemExit(f"cpus=1 must keep the boot CPU as efficiency cpu0: {one['cpus'][0]}")
if eight["cluster_count"] != 2 or eight["per_cluster_cpu_counts"] != {"0": 4, "1": 4}:
    raise SystemExit(f"unexpected cpus=8 topology: {eight}")
expected_cpus = [
    {"cpu_id": 0, "reg": 0x0, "cluster_type": "E", "phys_cluster_id": 0, "logical_cluster_id": 0, "cluster_core_id": 0},
    {"cpu_id": 1, "reg": 0x1, "cluster_type": "E", "phys_cluster_id": 0, "logical_cluster_id": 0, "cluster_core_id": 1},
    {"cpu_id": 2, "reg": 0x2, "cluster_type": "E", "phys_cluster_id": 0, "logical_cluster_id": 0, "cluster_core_id": 2},
    {"cpu_id": 3, "reg": 0x3, "cluster_type": "E", "phys_cluster_id": 0, "logical_cluster_id": 0, "cluster_core_id": 3},
    {"cpu_id": 4, "reg": 0x100, "cluster_type": "P", "phys_cluster_id": 1, "logical_cluster_id": 1, "cluster_core_id": 0},
    {"cpu_id": 5, "reg": 0x101, "cluster_type": "P", "phys_cluster_id": 1, "logical_cluster_id": 1, "cluster_core_id": 1},
    {"cpu_id": 6, "reg": 0x102, "cluster_type": "P", "phys_cluster_id": 1, "logical_cluster_id": 1, "cluster_core_id": 2},
    {"cpu_id": 7, "reg": 0x103, "cluster_type": "P", "phys_cluster_id": 1, "logical_cluster_id": 1, "cluster_core_id": 3},
]
actual_cpus = [
    {key: row[key] for key in ("cpu_id", "reg", "cluster_type", "phys_cluster_id", "logical_cluster_id", "cluster_core_id")}
    for row in eight["cpus"]
]
if actual_cpus != expected_cpus:
    raise SystemExit(f"unexpected per-CPU EEEEPPPP map:\nactual={actual_cpus}\nexpected={expected_cpus}")
report = {
    "adt": str(args.adt),
    "board_config": str(args.board_config),
    "start_asm": str(args.start_asm),
    "macros": values,
    "cpu_nodes": rows,
    "cpus_1": one,
    "cpus_8": eight,
    "machine_routines": str(args.machine_routines),
    "asserts_preserved": True,
    "status": "pass",
}
text = json.dumps(report, indent=2) + "\n"
if args.report:
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(text, encoding="utf-8")
print(text, end="")
