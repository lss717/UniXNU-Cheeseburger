#!/usr/bin/env python3
"""Verify the pinned 20G81 Metal libraries and inspect every AIR module.

The proprietary libraries stay outside Git.  This tool validates the MTLB
container from end to end, decodes every embedded bitcode module with the
selected LLVM, and writes a deterministic metadata report.  It never emits
bitcode, LLVM IR, or library bytes.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "tools/a540/target_20g81.json"
TYPE_STAGES = {0: "vertex", 1: "fragment", 2: "kernel", 4: "visible"}
STAGE_TYPES = {value: key for key, value in TYPE_STAGES.items()}
KNOWN_ENTRY_KINDS = (
    "vertex_output", "fragment_input", "vertex_input", "buffer", "texture",
    "sampler", "render_target", "position",
)


class InventoryError(ValueError):
    """A target input failed a strict inventory assertion."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise InventoryError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extent(data: bytes, start: int, length: int, what: str) -> bytes:
    require(start >= 0 and length >= 0 and start <= len(data) and length <= len(data) - start,
            f"{what}: extent 0x{start:x}+0x{length:x} is outside 0x{len(data):x} bytes")
    return data[start:start + length]


@dataclass(frozen=True)
class ParsedModule:
    library: str
    index: int
    name: str
    container_type: int
    module_offset: int
    module_bytes: int
    wrapper_sha256: str
    bitcode_sha256: str
    bitcode: bytes


def parse_metallib(data: bytes, library: str, target: dict[str, Any], spec: dict[str, Any]) -> tuple[list[ParsedModule], dict[str, Any]]:
    """Parse one exact 20G81 MTLB container and reject every malformed extent."""
    header = bytes.fromhex(target["mtlb_header_hex"])
    require(len(data) >= 88, f"{library}: truncated MTLB header")
    require(data[:16] == header, f"{library}: MTLB header differs from the pinned 20G81 profile")
    total, = struct.unpack_from("<Q", data, 16)
    require(total == len(data), f"{library}: MTLB total 0x{total:x} != file size 0x{len(data):x}")
    sections = [tuple(pair) for pair in struct.iter_unpack("<2Q", extent(data, 24, 64, library + " section table"))]
    require(len(sections) == 4, f"{library}: expected four MTLB sections")
    for index, (at, size) in enumerate(sections):
        extent(data, at, size, f"{library} section {index}")
    require(sections[0][0] == 88, f"{library}: first section does not begin at byte 88")
    for index, ((at, size), (next_at, _)) in enumerate(zip(sections, sections[1:])):
        require(at + size <= next_at, f"{library}: sections {index}/{index + 1} overlap or are unordered")

    function_at, function_length = sections[0]
    count, = struct.unpack("<I", extent(data, function_at, 4, library + " function count"))
    require(0 < count <= 4096, f"{library}: invalid function count {count}")
    cursor = function_at + 4
    modules: list[ParsedModule] = []
    expected_version = tuple(target["mtlb_version"])
    required_tags = {b"NAME", b"TYPE", b"HASH", b"OFFT", b"VERS", b"MDSZ", b"RFLT"}
    for index in range(count):
        record_size, = struct.unpack("<I", extent(data, cursor, 4, f"{library} record {index}"))
        require(8 <= record_size <= function_at + 4 + function_length - cursor,
                f"{library} record {index}: invalid record size {record_size}")
        end = cursor + record_size
        tag_at = cursor + 4
        tags: dict[bytes, bytes] = {}
        terminated = False
        while tag_at < end:
            tag = extent(data, tag_at, 4, f"{library} record {index} tag")
            tag_at += 4
            if tag == b"ENDT":
                require(tag_at == end, f"{library} record {index}: bytes follow ENDT")
                terminated = True
                break
            length, = struct.unpack("<H", extent(data, tag_at, 2, f"{library} record {index} tag length"))
            tag_at += 2
            require(tag not in tags, f"{library} record {index}: duplicate {tag!r} tag")
            require(tag_at + length <= end, f"{library} record {index}: {tag!r} crosses record end")
            tags[tag] = data[tag_at:tag_at + length]
            tag_at += length
        require(terminated, f"{library} record {index}: missing ENDT")
        require(all(tag in tags for tag in required_tags),
                f"{library} record {index}: missing one of NAME/TYPE/HASH/OFFT/VERS/MDSZ/RFLT")
        name_bytes = tags[b"NAME"]
        require(name_bytes.endswith(b"\0") and b"\0" not in name_bytes[:-1],
                f"{library} record {index}: malformed NUL-terminated function name")
        try:
            name = name_bytes[:-1].decode("ascii")
        except UnicodeDecodeError as error:
            raise InventoryError(f"{library} record {index}: non-ASCII function name") from error
        require(name, f"{library} record {index}: empty function name")
        require(len(tags[b"TYPE"]) == 1 and tags[b"TYPE"][0] in TYPE_STAGES,
                f"{library} record {index}: unknown TYPE {tags[b'TYPE'].hex()}")
        container_type = tags[b"TYPE"][0]
        require(len(tags[b"HASH"]) == 32, f"{library} record {index}: HASH is not SHA-256 sized")
        require(len(tags[b"VERS"]) == 8, f"{library} record {index}: VERS is not eight bytes")
        version = struct.unpack("<4H", tags[b"VERS"])
        require(version == expected_version,
                f"{library} record {index}: MTLB VERS {version} != {expected_version}")
        require(len(tags[b"OFFT"]) == 24 and len(tags[b"MDSZ"]) == 8 and len(tags[b"RFLT"]) == 8,
                f"{library} record {index}: malformed OFFT/MDSZ/RFLT size")
        public, private, bitcode_at = struct.unpack("<3Q", tags[b"OFFT"])
        module_size, = struct.unpack("<Q", tags[b"MDSZ"])
        require(public < sections[1][1] and private < sections[2][1],
                f"{library} record {index}: metadata OFFT is outside its section")
        require(bitcode_at < sections[3][1] and 20 <= module_size <= sections[3][1] - bitcode_at,
                f"{library} record {index}: module extent is outside the bitcode section")
        wrapper = extent(data, sections[3][0] + bitcode_at, module_size,
                         f"{library} record {index} module wrapper")
        wrapper_hash = sha256_bytes(wrapper)
        require(wrapper_hash == tags[b"HASH"].hex(),
                f"{library} record {index} ({name}): HASH differs from the exact wrapper bytes")
        magic, wrapper_version, payload_at, bitcode_size, cpu = struct.unpack_from("<5I", wrapper)
        require(magic == 0x0B17C0DE, f"{library} record {index} ({name}): bad LLVM bitcode wrapper magic")
        require(wrapper_version == 0, f"{library} record {index} ({name}): unsupported wrapper version")
        require(payload_at >= 20 and bitcode_size > 4 and payload_at + bitcode_size <= len(wrapper),
                f"{library} record {index} ({name}): bitcode range is outside its wrapper")
        require(cpu == 0xFFFFFFFF, f"{library} record {index} ({name}): wrapper CPU is not universal")
        bitcode = wrapper[payload_at:payload_at + bitcode_size]
        require(bitcode[:4] == b"BC\xc0\xde", f"{library} record {index} ({name}): not LLVM bitcode")
        modules.append(ParsedModule(library, index, name, container_type, bitcode_at, module_size,
                                    wrapper_hash, sha256_bytes(bitcode), bitcode))
        cursor = end

    require(cursor == function_at + 4 + function_length,
            f"{library}: function table size does not end at the declared section boundary")
    require(cursor + 48 == sections[1][0],
            f"{library}: reflection trailing bytes do not end immediately before section 1")
    require(data[cursor:cursor + 6] == b"RLST\x10\x00",
            f"{library}: expected RLST reflection trailer")
    require(data[cursor + 22:cursor + 28] == b"UUID\x10\x00" and data[cursor + 44:cursor + 48] == b"ENDT",
            f"{library}: expected UUID/ENDT reflection trailer")
    reflection, reflection_size = struct.unpack_from("<2Q", data, cursor + 6)
    require(reflection == sections[3][0] + sections[3][1] and reflection + reflection_size == len(data),
            f"{library}: reflection extent is not the exact trailing file extent")
    intervals = sorted((module.module_offset, module.module_offset + module.module_bytes) for module in modules)
    require(all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:])),
            f"{library}: module extents partially overlap")

    stage_counts = Counter(TYPE_STAGES[module.container_type] for module in modules)
    require(len(modules) == spec["functions"],
            f"{library}: found {len(modules)} functions, expected {spec['functions']}")
    require(dict(stage_counts) == spec["stages"],
            f"{library}: stage counts {dict(stage_counts)} != {spec['stages']}")
    for index_text, expected in spec.get("required_modules", {}).items():
        index = int(index_text)
        module = modules[index]
        require(module.name == expected["name"] and module.container_type == expected["type"],
                f"{library} #{index}: name/type differs from the pinned target")
        require(module.wrapper_sha256 == expected["wrapper_sha256"],
                f"{library} #{index} ({module.name}): wrapper SHA-256 differs")
        require(module.bitcode_sha256 == expected["bitcode_sha256"],
                f"{library} #{index} ({module.name}): bitcode SHA-256 differs")

    summary = {"name": library, "bytes": len(data), "sha256": sha256_bytes(data),
               "header_hex": data[:16].hex(), "functions": len(modules),
               "stages_from_type": dict(sorted(stage_counts.items())), "sections": [list(item) for item in sections]}
    return modules, summary


def _parse_interface_entries(text: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.startswith("!") or "!" not in line or "air.arg_type_name" not in line:
            continue
        kind = None
        for candidate in KNOWN_ENTRY_KINDS:
            if f'!"air.{candidate}"' in line:
                kind = candidate
                break
        if kind is None:
            continue
        type_match = re.search(r'!"air\.arg_type_name",\s*!"([^"]+)"', line)
        name_match = re.search(r'!"air\.arg_name",\s*!"([^"]+)"', line)
        if not type_match or not name_match:
            continue
        entry: dict[str, Any] = {"kind": kind, "name": name_match.group(1), "type": type_match.group(1)}
        location = re.search(r'!"air\.location_index",\s*i32\s+(\d+)', line)
        if location:
            entry["location_index"] = int(location.group(1))
        buffer_size = re.search(r'!"air\.buffer_size",\s*i32\s+(\d+)', line)
        if buffer_size:
            entry["buffer_size"] = int(buffer_size.group(1))
        interpolation = [token for token in ("perspective", "no_perspective", "center", "centroid", "sample", "flat")
                         if f'!"air.{token}"' in line]
        if interpolation:
            entry["interpolation"] = interpolation
        if '"air.arg_unused"' in line:
            entry["unused"] = True
        entries.append(entry)
    return entries


def decode_module(module: ParsedModule, llvm_dis: Path, temp_root: Path, expected_triple: str,
                  expected_air_version: list[int]) -> dict[str, Any]:
    bitcode_path = temp_root / f"{module.library}-{module.index}.bc"
    bitcode_path.write_bytes(module.bitcode)
    try:
        result = subprocess.run([str(llvm_dis), "-o", "-", str(bitcode_path)], text=True,
                                capture_output=True, timeout=20)
    finally:
        bitcode_path.unlink(missing_ok=True)
    if result.returncode:
        raise InventoryError(
            f"{module.library} #{module.index} ({module.name}): llvm-dis failed: {result.stderr.strip()[:300]}")
    text = result.stdout
    triple_match = re.search(r'^target triple = "([^"]+)"$', text, re.M)
    require(triple_match is not None, f"{module.library} #{module.index}: decoded module has no target triple")
    require(triple_match.group(1) == expected_triple,
            f"{module.library} #{module.index}: triple {triple_match.group(1)!r} != {expected_triple!r}")
    stages = [stage for stage in ("vertex", "fragment", "kernel", "visible")
              if re.search(rf'^!air\.{stage} = ', text, re.M)]
    require(len(stages) == 1,
            f"{module.library} #{module.index} ({module.name}): expected one air stage marker, got {stages}")
    stage = stages[0]
    require(module.container_type == STAGE_TYPES[stage],
            f"{module.library} #{module.index} ({module.name}): MTLB TYPE disagrees with air.{stage}")
    definitions = [left or right for left, right in re.findall(
        r'^define .*?@(?:"([^"]+)"|([^\s(]+))\(', text, re.M)]
    require(module.name in definitions,
            f"{module.library} #{module.index} ({module.name}): exported name is not defined by the module")
    version_ref = re.search(r'^!air\.version = !\{!(\d+)\}', text, re.M)
    require(version_ref is not None, f"{module.library} #{module.index} ({module.name}): missing !air.version")
    version_node = re.search(rf'^!{version_ref.group(1)} = !\{{i32 (\d+), i32 (\d+), i32 (\d+)\}}$', text, re.M)
    require(version_node is not None, f"{module.library} #{module.index} ({module.name}): malformed air.version")
    air_version = [int(value) for value in version_node.groups()]
    require(air_version == expected_air_version,
            f"{module.library} #{module.index} ({module.name}): AIR version {air_version} != {expected_air_version}")
    intrinsics = sorted({left or right for left, right in re.findall(
        r'@(?:"(air\.[^"]+)"|(air\.[^\s(]+))\(', text)})
    strings = sorted(set(re.findall(r'!"((?:air\.|generated\()[^"]*)"', text)))
    arg_names = sorted(set(re.findall(r'!"air\.arg_name",\s*!"([^"]+)"', text)))
    arg_types = sorted(set(re.findall(r'!"air\.arg_type_name",\s*!"([^"]+)"', text)))
    return {
        "library": module.library,
        "index": module.index,
        "name": module.name,
        "container_type": module.container_type,
        "stage": stage,
        "triple": triple_match.group(1),
        "air_version": air_version,
        "module_offset": module.module_offset,
        "module_bytes": module.module_bytes,
        "wrapper_sha256": module.wrapper_sha256,
        "bitcode_sha256": module.bitcode_sha256,
        "definitions": len(definitions),
        "air_intrinsics": intrinsics,
        "air_strings": strings,
        "arg_names": arg_names,
        "arg_types": arg_types,
        "interface": _parse_interface_entries(text),
    }


def _selected_details(report_modules: list[dict[str, Any]], spec: dict[str, Any]) -> dict[str, Any]:
    selected: dict[str, Any] = {}
    by_key = {(item["library"], item["index"]): item for item in report_modules}
    for library, library_spec in spec["libraries"].items():
        for index_text, module_spec in library_spec.get("required_modules", {}).items():
            index = int(index_text)
            key = f"{library}#{index}:{module_spec['name']}"
            selected[key] = by_key[(library, index)]
    return selected


def _linkage_contract(by_key: dict[tuple[str, int], dict[str, Any]]) -> dict[str, Any]:
    vs = by_key[("QuartzCore", 2)]
    fs = by_key[("QuartzCore", 17)]

    def collect(module: dict[str, Any], kind: str) -> list[dict[str, Any]]:
        return [entry for entry in module["interface"] if entry["kind"] == kind and not entry.get("unused")]

    vs_outputs = collect(vs, "vertex_output")
    fs_inputs = collect(fs, "fragment_input")
    vs_map = {entry["name"]: entry for entry in vs_outputs}
    fs_map = {entry["name"]: entry for entry in fs_inputs}
    require(set(vs_map) == {"texmat0", "axis", "texcoord0"},
            f"QuartzCore #2 vertex outputs differ from the pinned names: {sorted(vs_map)}")
    require(set(fs_map) == {"texmat0", "axis", "texcoord0"},
            f"QuartzCore #17 fragment inputs differ from the pinned names: {sorted(fs_map)}")
    require(all(vs_map[name]["type"] == fs_map[name]["type"] for name in vs_map),
            "QuartzCore #2/#17 varying types do not match")
    require(all("perspective" in entry.get("interpolation", []) for entry in fs_inputs),
            "QuartzCore #17 user varyings are not all perspective interpolated")
    resources = [entry for entry in fs["interface"]
                 if entry["kind"] in ("texture", "sampler", "buffer")]
    require(any(entry["kind"] == "texture" and entry.get("location_index") == 3 for entry in resources),
            "QuartzCore #17 does not bind texture index 3")
    require(any(entry["kind"] == "sampler" and entry.get("location_index") == 0 for entry in resources),
            "QuartzCore #17 does not bind sampler index 0")
    require(any(entry["kind"] == "buffer" and entry.get("location_index") == 6 for entry in resources),
            "QuartzCore #17 does not bind buffer index 6")
    require("air.sample_texture_2d.v4f32" in fs["air_intrinsics"],
            "QuartzCore #17 does not contain air.sample_texture_2d.v4f32")
    return {
        "status": "metadata-contract-qualified",
        "vertex": {"library": vs["library"], "index": vs["index"], "name": vs["name"], "outputs": vs_outputs},
        "fragment": {"library": fs["library"], "index": fs["index"], "name": fs["name"], "inputs": fs_inputs,
                     "resources": resources},
        "matched_varyings": [{"name": name, "type": vs_map[name]["type"]} for name in sorted(vs_map)],
        "note": "This is the AIR metadata contract. NIR, IR3, hardware registers and pixels remain separate qualifications.",
    }


def build_inventory(spec: dict[str, Any], paths: dict[str, Path], llvm_dis: Path, jobs: int = 4) -> dict[str, Any]:
    version_output = subprocess.run([str(llvm_dis), "--version"], text=True, capture_output=True, timeout=20)
    require(version_output.returncode == 0, f"cannot run llvm-dis: {version_output.stderr.strip()}")
    version_line = next((line.strip() for line in (version_output.stdout + version_output.stderr).splitlines()
                         if "LLVM version" in line), None)
    require(version_line is not None, "llvm-dis did not report an LLVM version")
    all_modules: list[ParsedModule] = []
    summaries: list[dict[str, Any]] = []
    for library, library_spec in spec["libraries"].items():
        path = paths[library]
        data = path.read_bytes()
        require(len(data) == library_spec["bytes"],
                f"{library}: file size {len(data)} != {library_spec['bytes']}")
        require(sha256_bytes(data) == library_spec["sha256"],
                f"{library}: SHA-256 differs from the pinned 20G81 library")
        modules, summary = parse_metallib(data, library, spec["target"], library_spec)
        summary["relative_path"] = library_spec["relative_path"]
        all_modules.extend(modules)
        summaries.append(summary)

    decoded: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="a540-air-") as temp_name:
        temp_root = Path(temp_name)
        with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
            futures = [pool.submit(decode_module, module, llvm_dis, temp_root,
                                   spec["target"]["air_triple"], spec["target"]["air_version"])
                       for module in all_modules]
            for future in futures:
                decoded.append(future.result())
    decoded.sort(key=lambda item: (item["library"], item["index"]))
    by_key = {(item["library"], item["index"]): item for item in decoded}
    selected = _selected_details(decoded, spec)
    linkage = _linkage_contract(by_key)
    all_stages = Counter(item["stage"] for item in decoded)
    report = {
        "schema": 1,
        "target": spec["target"],
        "tool": {"llvm_dis_version": version_line, "llvm_dis_sha256": sha256_file(llvm_dis)},
        "inputs": summaries,
        "modules": decoded,
        "stage_counts": dict(sorted(all_stages.items())),
        "selected": selected,
        "stage_link_contract": linkage,
        "qualification": {
            "air_container": True,
            "air_bitcode_and_metadata": True,
            "air_metadata_stage_link": True,
            "nir": False,
            "ir3": False,
            "linkage_registers": False,
            "hardware": False,
            "pixels": False,
        },
        "policies": {
            "original_files_modified": False,
            "proprietary_content_in_report": False,
            "bitcode_in_report": False,
            "hardware_access": False,
        },
    }
    require(report["stage_counts"] == {"fragment": 124, "kernel": 7, "vertex": 57},
            f"unexpected total stage counts: {report['stage_counts']}")
    return report



def compact_inventory(report: dict[str, Any]) -> dict[str, Any]:
    """Return the commit-safe inventory: names, counts and hashes only."""
    return {
        "schema": report["schema"],
        "target": report["target"],
        "tool": report["tool"],
        "inputs": [{"name": item["name"], "bytes": item["bytes"], "sha256": item["sha256"],
                    "functions": item["functions"], "stages_from_type": item["stages_from_type"]}
                   for item in report["inputs"]],
        "modules": [{"library": item["library"], "index": item["index"], "name": item["name"],
                     "container_type": item["container_type"], "stage": item["stage"],
                     "wrapper_sha256": item["wrapper_sha256"], "bitcode_sha256": item["bitcode_sha256"],
                     "module_offset": item["module_offset"], "module_bytes": item["module_bytes"]}
                    for item in report["modules"]],
        "stage_counts": report["stage_counts"],
        "selected": report["selected"],
        "stage_link_contract": report["stage_link_contract"],
        "qualification": report["qualification"],
        "policies": report["policies"],
    }

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--quartzcore", type=Path, required=True)
    parser.add_argument("--renderbox", type=Path, required=True)
    parser.add_argument("--llvm-dis", type=Path,
                        default=Path(os.environ["A540_LLVM_DIS"]) if os.environ.get("A540_LLVM_DIS") else None)
    parser.add_argument("--output", type=Path, default=ROOT / "build/a540/air-inventory")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 4))
    args = parser.parse_args(argv)
    llvm_dis = args.llvm_dis or (Path(value) if (value := shutil.which("llvm-dis")) else None)
    if llvm_dis is None:
        parser.error("--llvm-dis is required when llvm-dis is not on PATH")
    spec = json.loads(args.manifest.read_text())
    try:
        report = build_inventory(spec,
                                 {"QuartzCore": args.quartzcore, "RenderBox": args.renderbox},
                                 llvm_dis, args.jobs)
    except (InventoryError, OSError, KeyError, ValueError) as error:
        parser.exit(2, f"FAIL: {error}\n")
    args.output.mkdir(parents=True, exist_ok=True)
    target = args.output / "inventory.json"
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    index_target = args.output / "inventory-index.json"
    index_target.write_text(json.dumps(compact_inventory(report), indent=2, sort_keys=True) + "\n")
    print(f"PASS: QuartzCore {report['inputs'][0]['functions']} + RenderBox {report['inputs'][1]['functions']} "
          f"= {len(report['modules'])} modules decoded and verified")
    print("PASS: stages", report["stage_counts"], "; selected", len(report["selected"]), "modules")
    print("PASS: metadata stage-link contract", report["stage_link_contract"]["matched_varyings"])
    print("No NIR, IR3, GPU execution or hardware qualification is claimed by this inventory")
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
