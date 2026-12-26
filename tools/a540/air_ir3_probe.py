#!/usr/bin/env python3
"""Offline AIR -> NIR -> IR3 and Mesa stage-link qualification for A540.

The script builds an isolated, pinned Mesa 25.0.7 host compiler with the pinned
Hakios main AIR frontend.  It operates on copied local 20G81 libraries only,
writes no bitcode into the output report, and never touches a phone, RPM or a
GPU device.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "tools/a540/target_20g81.json"
PROBE_C = ROOT / "tools/a540/a540_stage_link_probe.c"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import air_inventory as air  # noqa: E402

PIP_PINS = ["meson==1.7.0", "mako==1.3.10", "PyYAML==6.0.2", "packaging==25.0"]
MESA_TARGET_BLOCK = r'''

# UniXNU A540 offline probe: compile two AIR programs to IR3 and call the
# real Mesa ir3_link_shaders().  This creates no render driver or device.
a540_stage_link_probe = executable(
  'a540_stage_link_probe',
  ['a540_stage_link_probe.c', freedreno_xml_header_files],
  include_directories : freedreno_includes,
  dependencies : [
    idep_nir,
    idep_air,
    idep_mesautil,
  ],
  link_with : [
    libfreedreno,
    libfreedreno_drm,
    libfreedreno_ir3,
    libfreedreno_layout,
    libgallium,
  ],
  build_by_default : true,
  install : false,
)
'''


class ProbeError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ProbeError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(command: list[str] | list[Path], *, cwd: Path | None = None, env: dict[str, str] | None = None,
        timeout: int = 900, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    rendered = [str(item) for item in command]
    result = subprocess.run(rendered, cwd=cwd, env=env, input=input_text, text=True,
                            capture_output=True, timeout=timeout)
    if check and result.returncode:
        tail_out = result.stdout[-3000:] if result.stdout else ""
        tail_err = result.stderr[-5000:] if result.stderr else ""
        raise ProbeError(f"command failed ({result.returncode}): {' '.join(rendered)}\n{tail_out}\n{tail_err}")
    return result


def _ensure_managed(path: Path, workdir: Path) -> Path:
    resolved = path.resolve()
    root = workdir.resolve()
    require(resolved == root or root in resolved.parents, f"refusing unmanaged path outside workdir: {path}")
    return resolved


def _verify_file(path: Path, expected: str, label: str) -> None:
    require(path.is_file(), f"missing pinned {label}: {path}")
    actual = sha256_file(path)
    require(actual == expected, f"{label} SHA-256 {actual} != {expected}")


def ensure_hakios(workdir: Path, spec: dict[str, Any]) -> Path:
    pin = spec["upstream"]["hakios"]
    target = _ensure_managed(workdir / "sources/hakios", workdir)
    target.parent.mkdir(parents=True, exist_ok=True)
    if not (target / ".git").exists():
        if target.exists():
            shutil.rmtree(target)
        run(["git", "clone", "--filter=blob:none", "--no-checkout", pin["repository"], target], timeout=600)
    current = run(["git", "-C", target, "rev-parse", "HEAD"], timeout=30).stdout.strip()
    if current != pin["commit"]:
        run(["git", "-C", target, "fetch", "--depth=1", pin["repository"], pin["commit"]], timeout=600)
        run(["git", "-C", target, "checkout", "--detach", pin["commit"]], timeout=300)
    current = run(["git", "-C", target, "rev-parse", "HEAD"], timeout=30).stdout.strip()
    tree = run(["git", "-C", target, "rev-parse", "HEAD^{tree}"], timeout=30).stdout.strip()
    require(current == pin["commit"], f"Hakios HEAD {current} != pinned {pin['commit']}")
    require(tree == pin["tree"], f"Hakios tree {tree} != pinned {pin['tree']}")
    for relative, expected in pin["patches"].items():
        _verify_file(target / relative, expected, f"Hakios {relative}")
    for name, expected in pin["air_files"].items():
        _verify_file(target / "tools/mesa/air" / name, expected, f"Hakios AIR {name}")
    return target


def ensure_mesa_source(workdir: Path, spec: dict[str, Any], tarball: Path | None) -> Path:
    mesa = spec["upstream"]["mesa"]
    cache = _ensure_managed(workdir / "cache", workdir)
    cache.mkdir(parents=True, exist_ok=True)
    archive = tarball.resolve() if tarball else (cache / "mesa-25.0.7.tar.xz")
    if not archive.exists():
        print(f"download {mesa['tarball']}")
        urllib.request.urlretrieve(mesa["tarball"], archive)
    _verify_file(archive, mesa["tarball_sha256"], "Mesa 25.0.7 tarball")
    sources = _ensure_managed(workdir / "sources", workdir)
    target = _ensure_managed(sources / "mesa-25.0.7", workdir)
    marker = target / ".unixnu-a540-patched"
    if marker.is_file():
        try:
            expected = json.loads(marker.read_text())
        except json.JSONDecodeError:
            expected = {}
        if (expected.get("mesa") == mesa["tarball_sha256"] and
                expected.get("hakios") == spec["upstream"]["hakios"]["commit"] and
                expected.get("probe") == sha256_file(PROBE_C)):
            return target
    if target.exists():
        shutil.rmtree(target)
    staging = _ensure_managed(sources / f"mesa-extract-{os.getpid()}", workdir)
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    with tarfile.open(archive, "r:xz") as archive_file:
        try:
            archive_file.extractall(staging, filter="data")
        except TypeError:
            archive_file.extractall(staging)
    extracted = staging / "mesa-25.0.7"
    require(extracted.is_dir(), "Mesa tarball did not contain mesa-25.0.7/")
    extracted.rename(target)
    shutil.rmtree(staging)
    return target


def patch_mesa(mesa_dir: Path, hakios: Path, spec: dict[str, Any]) -> None:
    air_source = hakios / "tools/mesa/air"
    air_target = mesa_dir / "src/compiler/air"
    if air_target.exists():
        shutil.rmtree(air_target)
    shutil.copytree(air_source, air_target)
    patch_names = [
        "tools/mesa/air-frontend.patch",
        "tools/mesa/air-ir3.patch",
        "tools/mesa/ir3-round-default.patch",
        "tools/mesa/ir3-shift-split.patch",
        "tools/mesa/ir3-ssbo-subdword.patch",
    ]
    for relative in patch_names:
        _verify_file(hakios / relative, spec["upstream"]["hakios"]["patches"][relative], f"Hakios {relative}")
        run(["patch", "-p1", "--batch", "--forward", "-i", hakios / relative], cwd=mesa_dir, timeout=120)
    probe_target = mesa_dir / "src/gallium/drivers/freedreno/a540_stage_link_probe.c"
    shutil.copyfile(PROBE_C, probe_target)
    meson_file = mesa_dir / "src/gallium/drivers/freedreno/meson.build"
    meson_text = meson_file.read_text()
    require("a540_stage_link_probe" not in meson_text, "Mesa tree already contains the A540 probe target")
    meson_file.write_text(meson_text + MESA_TARGET_BLOCK)
    marker = mesa_dir / ".unixnu-a540-patched"
    marker.write_text(json.dumps({"mesa": spec["upstream"]["mesa"]["tarball_sha256"],
                                  "hakios": spec["upstream"]["hakios"]["commit"],
                                  "probe": sha256_file(PROBE_C)}, sort_keys=True) + "\n")


def ensure_python_tools(workdir: Path) -> tuple[Path, dict[str, str]]:
    venv = _ensure_managed(workdir / "venv", workdir)
    python = venv / "bin/python"
    if not python.exists():
        run([sys.executable, "-m", "venv", venv], timeout=120)
    marker = venv / ".a540-tools"
    want = "\n".join(PIP_PINS) + "\n"
    if not marker.is_file() or marker.read_text() != want:
        run([python, "-m", "pip", "install", "--disable-pip-version-check", "--quiet", *PIP_PINS], timeout=600)
        marker.write_text(want)
    env = dict(os.environ)
    env["PATH"] = str(venv / "bin") + os.pathsep + env.get("PATH", "")
    return venv, env


def ensure_libdrm(workdir: Path, spec: dict[str, Any], venv: Path, env: dict[str, str]) -> Path:
    pin = spec["upstream"]["libdrm"]
    source = _ensure_managed(workdir / "sources/libdrm", workdir)
    source.parent.mkdir(parents=True, exist_ok=True)
    if not (source / ".git").exists():
        if source.exists():
            shutil.rmtree(source)
        run(["git", "clone", "--filter=blob:none", "--no-checkout", pin["repository"], source], timeout=300)
    current = run(["git", "-C", source, "rev-parse", "HEAD"], timeout=30).stdout.strip()
    if current != pin["commit"]:
        run(["git", "-C", source, "fetch", "--depth=1", pin["repository"], pin["commit"]], timeout=300)
        run(["git", "-C", source, "checkout", "--detach", pin["commit"]], timeout=120)
    current = run(["git", "-C", source, "rev-parse", "HEAD"], timeout=30).stdout.strip()
    require(current == pin["commit"], f"libdrm HEAD {current} != pinned {pin['commit']}")
    prefix = _ensure_managed(workdir / "deps/libdrm", workdir)
    build = _ensure_managed(workdir / "build/libdrm", workdir)
    meson = venv / "bin/meson"
    pkg_configs = list(prefix.rglob("libdrm.pc"))
    if not pkg_configs:
        if build.exists():
            shutil.rmtree(build)
        options = ["-Dtests=false", "-Dintel=disabled", "-Dradeon=disabled", "-Damdgpu=disabled",
                   "-Dnouveau=disabled", "-Dvmwgfx=disabled", "-Dvc4=disabled", "-Dfreedreno=enabled",
                   "-Detnaviv=disabled", "-Dman-pages=disabled", "-Dvalgrind=disabled"]
        run([meson, "setup", build, source, f"--prefix={prefix}", "--buildtype=release", *options],
            env=env, timeout=300)
        run(["ninja", "-C", build, "install"], env=env, timeout=600)
        pkg_configs = list(prefix.rglob("libdrm.pc"))
    require(bool(pkg_configs), "libdrm install did not produce a pkg-config file")
    pc_dirs = sorted({item.parent for item in pkg_configs})
    lib_dirs = sorted({item.parent.parent for item in pkg_configs} | {prefix / "lib"})
    env["PKG_CONFIG_PATH"] = os.pathsep.join([*(str(item) for item in pc_dirs), env.get("PKG_CONFIG_PATH", "")])
    env["CPATH"] = str(prefix / "include") + os.pathsep + env.get("CPATH", "")
    env["LIBRARY_PATH"] = os.pathsep.join([*(str(item) for item in lib_dirs), env.get("LIBRARY_PATH", "")])
    env["LD_LIBRARY_PATH"] = os.pathsep.join([*(str(item) for item in lib_dirs), env.get("LD_LIBRARY_PATH", "")])
    return prefix


def bison_version(env: dict[str, str]) -> tuple[int, int]:
    result = run(["bison", "--version"], env=env, timeout=30, check=False)
    require(result.returncode == 0, "bison is required to build Mesa 25.0.7")
    match = re.search(r"(\d+)\.(\d+)", result.stdout.splitlines()[0])
    require(match is not None, "cannot parse bison version")
    return int(match.group(1)), int(match.group(2))



def ensure_zlib(workdir: Path, spec: dict[str, Any], env: dict[str, str], jobs: int) -> Path:
    pin = spec["upstream"]["zlib"]
    cache = _ensure_managed(workdir / "cache", workdir)
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / f"zlib-{pin['version']}.tar.gz"
    if not archive.exists():
        print(f"download {pin['url']}")
        urllib.request.urlretrieve(pin["url"], archive)
    require(archive.stat().st_size == pin["bytes"], "zlib archive size differs from the pin")
    _verify_file(archive, pin["sha256"], f"zlib {pin['version']} archive")
    prefix = _ensure_managed(workdir / "deps/zlib", workdir)
    source = _ensure_managed(workdir / "sources" / f"zlib-{pin['version']}", workdir)
    if not (prefix / "include/zlib.h").is_file():
        source.parent.mkdir(parents=True, exist_ok=True)
        if not source.is_dir():
            with tarfile.open(archive, "r:gz") as archive_file:
                archive_file.extractall(source.parent, filter="data")
        run(["sh", "./configure", f"--prefix={prefix}"], cwd=source, env=env, timeout=120)
        run(["make", f"-j{jobs}"], cwd=source, env=env, timeout=300)
        run(["make", "install"], cwd=source, env=env, timeout=120)
    require((prefix / "include/zlib.h").is_file(), "zlib install did not produce zlib.h")
    pkg_dirs = [prefix / "lib/pkgconfig", prefix / "lib64/pkgconfig", *[item.parent for item in prefix.rglob("zlib.pc")]]
    env["PKG_CONFIG_PATH"] = os.pathsep.join([*(str(item) for item in sorted(set(pkg_dirs))), env.get("PKG_CONFIG_PATH", "")])
    env["CPATH"] = str(prefix / "include") + os.pathsep + env.get("CPATH", "")
    env["LIBRARY_PATH"] = str(prefix / "lib") + os.pathsep + env.get("LIBRARY_PATH", "")
    env["LD_LIBRARY_PATH"] = str(prefix / "lib") + os.pathsep + env.get("LD_LIBRARY_PATH", "")
    return prefix

def build_tools(workdir: Path, spec: dict[str, Any], jobs: int) -> dict[str, Any]:
    hakios = ensure_hakios(workdir, spec)
    mesa = ensure_mesa_source(workdir, spec, None)
    if not (mesa / ".unixnu-a540-patched").is_file():
        patch_mesa(mesa, hakios, spec)
    venv, env = ensure_python_tools(workdir)
    version = bison_version(env)
    require(version >= (3, 0), f"bison >= 3.0 is required; found {version[0]}.{version[1]}")
    ensure_libdrm(workdir, spec, venv, env)
    ensure_zlib(workdir, spec, env, jobs)
    build = _ensure_managed(workdir / "build/mesa", workdir)
    meson = venv / "bin/meson"
    options = [
        "-Dplatforms=", "-Dgallium-drivers=freedreno", "-Dfreedreno-kmds=msm",
        "-Dvulkan-drivers=", "-Dglx=disabled", "-Degl=disabled", "-Dgbm=disabled",
        "-Dllvm=disabled", "-Dopengl=true", "-Dgles2=enabled", "-Dshader-cache=disabled",
        "-Dvalgrind=disabled", "-Dlibunwind=disabled", "-Dglvnd=disabled", "-Dvideo-codecs=",
        "-Dtools=", "-Dgallium-vdpau=disabled", "-Dgallium-va=disabled", "-Dgallium-xa=disabled",
        "-Dlmsensors=disabled", "-Dbuild-tests=false", "-Dzstd=disabled", "-Dzlib=enabled",
        "-Dxmlconfig=disabled", "-Dexpat=disabled",
    ]
    if not (build / "build.ninja").is_file():
        run([meson, "setup", build, mesa, "--buildtype=debugoptimized", *options], env=env, timeout=600)
    else:
        run([meson, "setup", "--reconfigure", build, mesa, *options], env=env, timeout=600)
    run(["ninja", "-C", build, f"-j{jobs}",
         "src/compiler/air/air2nir",
         "src/gallium/drivers/freedreno/ir3_compiler",
         "src/gallium/drivers/freedreno/a540_stage_link_probe"], env=env, timeout=1800)
    tools = {
        "air2nir": build / "src/compiler/air/air2nir",
        "ir3_compiler": build / "src/gallium/drivers/freedreno/ir3_compiler",
        "stage_link_probe": build / "src/gallium/drivers/freedreno/a540_stage_link_probe",
    }
    for name, path in tools.items():
        require(path.is_file() and os.access(path, os.X_OK), f"build did not produce executable {name}: {path}")
    return {"paths": tools, "env": env, "mesa_source": mesa, "hakios_source": hakios, "venv": venv}


def parse_interface(text: str) -> dict[str, Any]:
    result: dict[str, Any] = {"fields": {}, "entries": [], "notes": []}
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("note\t"):
            result["notes"].append(line.split("\t", 1)[1])
            continue
        parts = line.split("\t")
        if (all("=" in part for part in parts) and
                parts[0].split("=", 1)[0] in ("entry", "inputs_read", "vertex_attributes")):
            for field in parts:
                key, value = field.split("=", 1)
                result["fields"][key] = value
            continue
        pairs = [part.split("=", 1) for part in parts if "=" in part]
        if not pairs:
            continue
        kind = parts[0] if "=" not in parts[0] else pairs[0][0]
        record: dict[str, Any] = {"kind": kind}
        for key, value in pairs:
            if kind == "note":
                result["notes"].append(value)
                break
            if key == "kind":
                record["resource_kind"] = int(value)
                continue
            if re.fullmatch(r"-?\d+", value):
                record[key] = int(value)
            else:
                record[key] = value
        if kind != "note":
            result["entries"].append(record)
    return result


def parse_report_line(text: str) -> dict[str, Any]:
    line = next((item for item in text.splitlines() if item.startswith("module=")), "")
    require(bool(line), "air2nir --report produced no module line")
    result: dict[str, Any] = {}
    for part in line.split("\t"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        if re.fullmatch(r"-?\d+", value):
            result[key] = int(value)
        else:
            result[key] = value
    return result


def classify_ir3_log(text: str) -> dict[str, Any]:
    lines = text.splitlines()
    disasm_lines: list[str] = []
    in_disasm = False
    for line in lines:
        if ": NIR compiler" in line:
            in_disasm = True
        if in_disasm:
            disasm_lines.append(line)
    instructions = []
    for line in disasm_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(";") or stripped.startswith("@"):
            continue
        if re.match(r"^[a-z][a-z0-9_.]*\b", stripped):
            instructions.append(stripped)
    registers = sorted({int(value) for value in re.findall(r"\br(\d+)\b", "\n".join(disasm_lines))})
    return {"line_count": len(lines), "disassembly_lines": len(disasm_lines),
            "instruction_like_lines": len(instructions), "register_numbers": registers,
            "max_register_number": max(registers) if registers else None,
            "sha256": hashlib.sha256(text.encode()).hexdigest()}


def probe_paths(tools: dict[str, Any], workdir: Path) -> Path:
    return _ensure_managed(workdir, workdir)


def run_probe(workdir: Path, output: Path, quartzcore: Path, renderbox: Path, spec: dict[str, Any],
              tools_info: dict[str, Any], jobs: int = 4) -> dict[str, Any]:
    tools = tools_info["paths"]
    env = dict(tools_info["env"])
    env["IR3_SHADER_DEBUG"] = "asmroundtrip"
    output.mkdir(parents=True, exist_ok=True)
    disasm_dir = output / "disasm"
    nir_dir = output / "nir"
    disasm_dir.mkdir(parents=True, exist_ok=True)
    nir_dir.mkdir(parents=True, exist_ok=True)

    selected: dict[str, air.ParsedModule] = {}
    for library, path in (("QuartzCore", quartzcore), ("RenderBox", renderbox)):
        data = path.read_bytes()
        library_spec = spec["libraries"][library]
        require(len(data) == library_spec["bytes"] and air.sha256_bytes(data) == library_spec["sha256"],
                f"{library}: input differs from the pinned 20G81 library")
        modules, _ = air.parse_metallib(data, library, spec["target"], library_spec)
        for index_text in library_spec["required_modules"]:
            index = int(index_text)
            selected[f"{library}#{index}"] = modules[index]
    with tempfile.TemporaryDirectory(prefix="a540-ir3-") as temp_name:
        temp = Path(temp_name)
        bitcodes: dict[str, Path] = {}
        for key, module in selected.items():
            path = temp / (key.replace("#", "-") + ".bc")
            path.write_bytes(module.bitcode)
            bitcodes[key] = path

        query = run([tools["stage_link_probe"], "--query", spec["target"]["physical_chip_id"]], env=env, timeout=60)
        query_json = json.loads(query.stdout)
        require(query_json["fd_dev_gen"] == spec["target"]["fd_dev_generation"], "A540 query did not return gen5")
        require(query_json["gpu_id"] == 540 and query_json["name"] == spec["target"]["expected_fd_name"],
                f"A540 query resolved to {query_json['name']}/{query_json['gpu_id']}")

        control = temp / "gen5_control.tgsi"
        control.write_text("VERT\nDCL IN[0]\nDCL OUT[0], POSITION\nDCL TEMP[0]\n"
                           "MOV TEMP[0], IN[0]\nMOV OUT[0], TEMP[0]\nEND\n")
        control_run = run([tools["ir3_compiler"], "--chip-id", spec["target"]["physical_chip_id"], control],
                          env=env, timeout=120)
        require(": NIR compiler" in control_run.stdout, "gen5 TGSI-to-NIR-to-IR3 control did not reach compilation")
        control_stats = classify_ir3_log(control_run.stdout)

        compile_results: dict[str, Any] = {}
        ordered_keys = ["QuartzCore#2", "QuartzCore#17", "QuartzCore#8", "QuartzCore#50",
                        "RenderBox#0", "RenderBox#5"]
        for key in ordered_keys:
            require(key in selected, f"manifest does not select required probe module {key}")
            bitcode = bitcodes[key]
            report = parse_report_line(run([tools["air2nir"], "--report", bitcode], env=env, timeout=120).stdout)
            report.pop("module", None)
            report["selected_module"] = selected[key].name
            require(report.get("reader") == "ok" and report.get("translate") == "ok",
                    f"{key}: air2nir report did not qualify: {report}")
            interface_run = run([tools["air2nir"], "--interface", bitcode], env=env, timeout=120)
            interface = parse_interface(interface_run.stdout)
            nir_run = run([tools["air2nir"], bitcode], env=env, timeout=120)
            nir_target = nir_dir / (key.replace("#", "-") + ".nir")
            nir_target.write_text(nir_run.stdout)
            ir3_run = run([tools["ir3_compiler"], "--chip-id", spec["target"]["physical_chip_id"], bitcode],
                          env=env, timeout=180)
            disasm_target = disasm_dir / (key.replace("#", "-") + ".ir3.log")
            disasm_target.write_text(ir3_run.stdout)
            compile_results[key] = {
                "module": {"name": selected[key].name, "wrapper_sha256": selected[key].wrapper_sha256,
                           "bitcode_sha256": selected[key].bitcode_sha256},
                "nir": {"report": report, "interface": interface, "text_sha256": hashlib.sha256(nir_run.stdout.encode()).hexdigest(),
                        "saved_as": str(nir_target.relative_to(output))},
                "ir3": {"disassembly": classify_ir3_log(ir3_run.stdout),
                        "saved_as": str(disasm_target.relative_to(output))},
            }

        def link_pair(vs_key: str, fs_key: str) -> dict[str, Any]:
            linked = run([tools["stage_link_probe"], "--link", spec["target"]["physical_chip_id"],
                          bitcodes[vs_key], bitcodes[fs_key], selected[vs_key].name, selected[fs_key].name],
                         env=env, timeout=120)
            linked_json = json.loads(linked.stdout)
            require(linked_json["strict_inputs_have_vs_output"] and linked_json["missing_vs_outputs"] == 0,
                    f"positive {vs_key}/{fs_key} stage link did not match every fragment varying")
            return linked_json

        positive_json = link_pair("QuartzCore#2", "QuartzCore#17")
        additional_links = [
            {"pair": "QuartzCore#8 path_rect_vert_lpf -> QuartzCore#50 path_rect_frag_lpf",
             "result": link_pair("QuartzCore#8", "QuartzCore#50")},
            {"pair": "RenderBox#0 plane__vertex -> RenderBox#5 plane_color_fragment",
             "result": link_pair("RenderBox#0", "RenderBox#5")},
        ]

        negative = run([tools["stage_link_probe"], "--link", spec["target"]["physical_chip_id"],
                        bitcodes["RenderBox#0"], bitcodes["QuartzCore#17"],
                        selected["RenderBox#0"].name, selected["QuartzCore#17"].name],
                       env=env, timeout=120, check=False)
        if negative.returncode != 6:
            raise ProbeError(f"negative stage-link mismatch returned {negative.returncode}, expected 6\n{negative.stderr[-3000:]}")
        negative_json = json.loads(negative.stdout)
        require(not negative_json["strict_inputs_have_vs_output"] and negative_json["missing_vs_outputs"] > 0,
                "negative stage link was not refused for a missing VS output")

    report = {
        "schema": 1,
        "target": spec["target"],
        "host": {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()},
        "upstream": {
            "hakios": spec["upstream"]["hakios"]["commit"],
            "mesa": spec["upstream"]["mesa"]["commit"],
            "mesa_tag": spec["upstream"]["mesa"]["tag"],
            "libdrm": spec["upstream"]["libdrm"]["commit"],
        },
        "tools": {
            "air2nir_sha256": sha256_file(tools["air2nir"]),
            "ir3_compiler_sha256": sha256_file(tools["ir3_compiler"]),
            "stage_link_probe_sha256": sha256_file(tools["stage_link_probe"]),
        },
        "gen5_control": {"chip_query": query_json, "tgsi_to_nir_to_ir3": control_stats},
        "shaders": compile_results,
        "stage_link": {"positive": positive_json, "additional_positive": additional_links,
                       "negative": negative_json,
                       "negative_pair": "RenderBox#0 plane__vertex -> QuartzCore#17 upsample_frag_lpf"},
        "qualification": {"air_container": True, "nir": True, "ir3": True,
                          "ir3_stage_link_registers": True, "hardware": False, "pixels": False},
        "policies": {"original_proprietary_files_modified": False,
                     "proprietary_content_in_report": False, "air_bitcode_in_report": False,
                     "hardware_access": False, "rpm_access": False},
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--workdir", type=Path, required=True, help="dedicated cache/build directory outside Git")
    parser.add_argument("--output", type=Path, required=True, help="report/output directory outside Git")
    parser.add_argument("--quartzcore", type=Path, required=True)
    parser.add_argument("--renderbox", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 4))
    parser.add_argument("--skip-build", action="store_true", help="reuse already built tools in --workdir")
    args = parser.parse_args(argv)
    spec = json.loads(args.manifest.read_text())
    try:
        workdir = args.workdir.resolve()
        output = args.output.resolve()
        workdir.mkdir(parents=True, exist_ok=True)
        if args.skip_build:
            build = workdir / "build/mesa"
            tools = {"air2nir": build / "src/compiler/air/air2nir",
                     "ir3_compiler": build / "src/gallium/drivers/freedreno/ir3_compiler",
                     "stage_link_probe": build / "src/gallium/drivers/freedreno/a540_stage_link_probe"}
            for name, path in tools.items():
                require(path.is_file(), f"missing prebuilt tool {name}: {path}")
            _, env = ensure_python_tools(workdir)
            prefix = workdir / "deps/libdrm"
            env["PKG_CONFIG_PATH"] = str(prefix / "lib/pkgconfig") + os.pathsep + env.get("PKG_CONFIG_PATH", "")
            env["LD_LIBRARY_PATH"] = str(prefix / "lib") + os.pathsep + env.get("LD_LIBRARY_PATH", "")
            tools_info = {"paths": tools, "env": env}
        else:
            tools_info = build_tools(workdir, spec, args.jobs)
        report = run_probe(workdir, output, args.quartzcore, args.renderbox, spec, tools_info, args.jobs)
    except (ProbeError, air.InventoryError, OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        parser.exit(2, f"FAIL: {error}\n")
    output.mkdir(parents=True, exist_ok=True)
    target = output / "report.json"
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("PASS: gen5 control", report["gen5_control"]["chip_query"])
    for key, value in report["shaders"].items():
        print(f"PASS: {key} {value['module']['name']} NIR instrs={value['nir']['report'].get('nir_instrs')} "
              f"IR3 instrs={value['ir3']['disassembly']['instruction_like_lines']}")
    print("PASS: stage link max_loc", report["stage_link"]["positive"]["link"]["max_loc"],
          "cnt", report["stage_link"]["positive"]["link"]["cnt"])
    print("PASS: negative stage link missing outputs", report["stage_link"]["negative"]["missing_vs_outputs"])
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
