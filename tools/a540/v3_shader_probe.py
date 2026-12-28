#!/usr/bin/env python3
"""Compile the project-authored V3.1 AIR VS/FS pair for A540 offline."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import air_ir3_probe as probe  # noqa: E402
import a5xx_v31  # noqa: E402


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command: list[str | Path], *, env: dict[str, str] | None = None,
        allow_failure: bool = False) -> dict:
    argv = [str(item) for item in command]
    proc = subprocess.run(argv, text=True, capture_output=True, env=env,
                          timeout=180)
    if proc.returncode and not allow_failure:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(argv)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return {"argv": argv, "returncode": proc.returncode,
            "stdout": proc.stdout, "stderr": proc.stderr}


def locate_tools(workdir: Path) -> dict[str, Path]:
    build = workdir / "build/mesa"
    tools = {
        "air2nir": build / "src/compiler/air/air2nir",
        "stage_link_probe": build / "src/gallium/drivers/freedreno/a540_stage_link_probe",
        "ir3_compiler": build / "src/gallium/drivers/freedreno/ir3_compiler",
    }
    missing = [name for name, path in tools.items() if not path.is_file()]
    if missing:
        raise RuntimeError(
            "Mesa probe build is missing in workdir: " + ", ".join(missing))
    return tools


def compile_shader(source: Path, bitcode: Path, entry: str, stage: str,
                   tools: dict[str, Path], env: dict[str, str]) -> dict:
    bitcode.parent.mkdir(parents=True, exist_ok=True)
    assemble = run([shutil.which("llvm-as"), source, "-o", bitcode], env=env)
    report_run = run([tools["air2nir"], "--report", bitcode], env=env)
    report = probe.parse_report_line(report_run["stdout"])
    report["module"] = f"<workdir>/v31-bitcode/{bitcode.name}"
    iface_run = run([tools["air2nir"], "--interface", bitcode], env=env)
    interface = probe.parse_interface(iface_run["stdout"])
    nir_run = run([tools["air2nir"], bitcode], env=env)
    compile_run = run([tools["stage_link_probe"], "--compile-binary",
                       "0x05040001", bitcode, entry, stage], env=env)
    compiled = json.loads(compile_run["stdout"])
    compiled["binary_sha256"] = a5xx_v31.sha256_le32(compiled["binary_words"])
    disasm_run = run([tools["stage_link_probe"], "--disasm",
                      "0x05040001", bitcode, entry, stage], env=env)
    return {
        "source": str(source.relative_to(ROOT)).replace("\\", "/"),
        "source_sha256": sha256_file(source),
        "bitcode_sha256": sha256_file(bitcode),
        "assemble": {"returncode": assemble["returncode"]},
        "report": report,
        "interface": interface,
        "nir_text": nir_run["stdout"],
        "compile_binary": compiled,
        "disasm": disasm_run["stdout"],
    }




def compile_nir_reference(source: Path, entry: str, stage: str,
                           tools: dict[str, Path], env: dict[str, str]) -> dict:
    run_result = run([tools["stage_link_probe"], "--nir-reference",
                      "0x05040001", source, entry, stage], env=env)
    compiled = json.loads(run_result["stdout"])
    compiled["binary_sha256"] = a5xx_v31.sha256_le32(compiled["binary_words"])
    return {"source": str(source.relative_to(ROOT)).replace("\\", "/"),
            "source_sha256": sha256_file(source), "compile_binary": compiled}

def build_report(workdir: Path, output: Path, *, skip_build: bool = False) -> dict:
    spec = json.loads((HERE / "target_20g81.json").read_text())
    if skip_build:
        tools_info = {"paths": locate_tools(workdir), "env": dict(os.environ)}
    else:
        tools_info = probe.build_tools(workdir, spec, 8)
    tools = tools_info["paths"]
    env = dict(tools_info["env"])
    env["IR3_SHADER_DEBUG"] = "asmroundtrip"
    generated = workdir / "v31-bitcode"
    generated.mkdir(parents=True, exist_ok=True)

    vs_source = HERE / "shaders/v31_attr_vs.ll"
    fs_source = HERE / "shaders/v31_interp_fs.ll"
    dead_source = HERE / "shaders/v31_dead_fs.ll"
    vs = compile_shader(vs_source, generated / "v31_attr_vs.bc",
                        "v31_attr_vs", "vertex", tools, env)
    fs = compile_shader(fs_source, generated / "v31_interp_fs.bc",
                        "v31_interp_fs", "fragment", tools, env)
    dead = compile_shader(dead_source, generated / "v31_dead_fs.bc",
                          "v31_dead_fs", "fragment", tools, env)
    nir_vs_source = HERE / "shaders/v31_nir_ref.vert.tgsi"
    nir_fs_source = HERE / "shaders/v31_nir_ref.frag.tgsi"
    nir_vs = compile_nir_reference(nir_vs_source, "v31_nir_ref_vs", "vertex",
                                   tools, env)
    nir_fs = compile_nir_reference(nir_fs_source, "v31_nir_ref_fs", "fragment",
                                   tools, env)

    link_run = run([tools["stage_link_probe"], "--link", "0x05040001",
                    generated / "v31_attr_vs.bc",
                    generated / "v31_interp_fs.bc",
                    "v31_attr_vs", "v31_interp_fs"], env=env)
    link = json.loads(link_run["stdout"])
    dead_link_run = run([tools["stage_link_probe"], "--link", "0x05040001",
                         generated / "v31_attr_vs.bc",
                         generated / "v31_dead_fs.bc",
                         "v31_attr_vs", "v31_dead_fs"],
                        env=env, allow_failure=True)
    try:
        dead_link = json.loads(dead_link_run["stdout"])
    except json.JSONDecodeError:
        dead_link = None

    evidence = {
        "schema": 1,
        "qualification": {
            "air_full_chain_reader": True,
            "air_full_chain_nir": True,
            "air_full_chain_ir3": True,
            "air_full_chain_assembler": True,
            "stage_link": True,
            "independent_nir_backend": True,
            "hardware": False,
            "pixels": False,
            "gpu_executable": False,
            "device_access": False,
        },
        "target": {
            "physical_chip_id": "0x05040001",
            "fd_name": link.get("name"),
            "fd_dev_gen": link.get("fd_dev_gen"),
            "gpu_id": link.get("gpu_id"),
            "air_triple": spec["target"]["air_triple"],
        },
        "upstream": {
            "mesa_commit": spec["upstream"]["mesa"]["commit"],
            "hakios_commit": spec["upstream"]["hakios"]["commit"],
            "local_patch": spec["local_patches"],
        },
        "sources": {
            "vs_air": {"path": "tools/a540/shaders/v31_attr_vs.ll",
                       "sha256": sha256_file(vs_source)},
            "fs_air": {"path": "tools/a540/shaders/v31_interp_fs.ll",
                       "sha256": sha256_file(fs_source)},
            "dead_fs_air": {"path": "tools/a540/shaders/v31_dead_fs.ll",
                            "sha256": sha256_file(dead_source)},
            "nir_reference_vs": {"path": "tools/a540/shaders/v31_nir_ref.vert.tgsi",
                                 "sha256": sha256_file(nir_vs_source)},
            "nir_reference_fs": {"path": "tools/a540/shaders/v31_nir_ref.frag.tgsi",
                                 "sha256": sha256_file(nir_fs_source)},
        },
        "air_full_chain": {
            "vs": vs,
            "fs": fs,
            "link": {"returncode": link_run["returncode"], "json": link},
            "negative_compiler_eliminated_fs": {
                "compile_binary": dead["compile_binary"],
                "link_returncode": dead_link_run["returncode"],
                "link_json": dead_link,
                "link_stderr": dead_link_run["stderr"],
            },
            "commands": [
                "llvm-as tools/a540/shaders/v31_attr_vs.ll -o <workdir>/v31-bitcode/v31_attr_vs.bc",
                "llvm-as tools/a540/shaders/v31_interp_fs.ll -o <workdir>/v31-bitcode/v31_interp_fs.bc",
                "<air2nir> --report <workdir>/v31-bitcode/v31_attr_vs.bc",
                "<air2nir> --report <workdir>/v31-bitcode/v31_interp_fs.bc",
                "<stage_link_probe> --compile-binary 0x05040001 <workdir>/v31-bitcode/v31_attr_vs.bc v31_attr_vs vertex",
                "<stage_link_probe> --compile-binary 0x05040001 <workdir>/v31-bitcode/v31_interp_fs.bc v31_interp_fs fragment",
                "<stage_link_probe> --link 0x05040001 <workdir>/v31-bitcode/v31_attr_vs.bc <workdir>/v31-bitcode/v31_interp_fs.bc v31_attr_vs v31_interp_fs",
                "<stage_link_probe> --nir-reference 0x05040001 tools/a540/shaders/v31_nir_ref.vert.tgsi v31_nir_ref_vs vertex",
                "<stage_link_probe> --nir-reference 0x05040001 tools/a540/shaders/v31_nir_ref.frag.tgsi v31_nir_ref_fs fragment",
            ],
        },
        "independent_nir_backend": {
            "path": "TGSI text -> tgsi_to_nir_noscreen -> IR3 compile/assemble",
            "purpose": ("Independent front-end/back-end sanity path; it does not use "
                        "the AIR reader and is not claimed to produce identical IR3"),
            "vs": nir_vs,
            "fs": nir_fs,
            "binary_matches_air": {
                "vs": nir_vs["compile_binary"]["binary_sha256"] == vs["compile_binary"]["binary_sha256"],
                "fs": nir_fs["compile_binary"]["binary_sha256"] == fs["compile_binary"]["binary_sha256"],
            },
        },
    }

    # Validate the real two-stage result through the same contract consumed by
    # the host model before emitting the evidence file.
    pair = a5xx_v31.ProgramPair.from_compiled_evidence(evidence)
    require_link = pair.link
    evidence["air_full_chain"]["derived_contract"] = {
        "vs_binary_sha256": pair.vs.binary_sha256,
        "fs_binary_sha256": pair.fs.binary_sha256,
        "vs_linked_outputs": [
            {"slot": item["slot"], "regid": item["regid"], "compmask": item["compmask"],
             "loc": item["loc"]} for item in require_link["vars"]
        ],
        "program_alignment_bytes": 128,
        "program_bytes": {
            "vs": pair.vs.binary_bytes,
            "fs": pair.fs.binary_bytes,
        },
        "program_instruction_groups": {
            "vs": pair.vs.instrlen,
            "fs": pair.fs.instrlen,
        },
        "constant_state": a5xx_v31.derive_program_registers(pair)["constant_state"],
    }
    assert nir_vs["compile_binary"]["stage"] == "vertex"
    assert nir_fs["compile_binary"]["stage"] == "fragment"
    assert nir_vs["compile_binary"]["constlen"] == 0
    assert nir_fs["compile_binary"]["constlen"] == 0
    assert dead["compile_binary"]["total_in"] == 0
    assert dead["compile_binary"]["varying_in"] == 0
    assert dead["compile_binary"]["inputs"][0]["compmask"] == 0
    assert dead_link is not None
    assert dead_link["strict_inputs_have_vs_output"] is False
    assert "fragment IR3 input is missing" in dead_link["first_error"]
    return evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, required=True,
                        help="dedicated Mesa/Hakios cache outside Git")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args(argv)
    evidence = build_report(args.workdir.resolve(), args.output,
                            skip_build=args.skip_build)
    text = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(text.encode())
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())