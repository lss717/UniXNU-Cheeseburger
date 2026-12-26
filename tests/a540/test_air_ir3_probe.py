import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import air_ir3_probe as probe  # noqa: E402


class ProbeParsingTests(unittest.TestCase):
    def test_interface_parser_reads_fields_resources_and_varyings(self):
        text = (
            "entry=upsample_frag_lpf\tstage=fragment\n"
            "inputs_read=0x1f\n"
            "varying\tslot=32\tcomponents=4\tname=texmat0\n"
            "resource\tkind=3\tindex=3\tsize=0\tname=texture0\tset=-1\tid=-1\tread=1\twrite=0\tir_write=0\n"
            "note\tone explicit caveat\n"
        )
        parsed = probe.parse_interface(text)
        self.assertEqual("upsample_frag_lpf", parsed["fields"]["entry"])
        self.assertEqual("fragment", parsed["fields"]["stage"])
        self.assertEqual(32, parsed["entries"][0]["slot"])
        self.assertEqual(3, parsed["entries"][1]["index"])
        self.assertEqual(["one explicit caveat"], parsed["notes"])

    def test_report_line_parser_requires_module_and_preserves_error(self):
        parsed = probe.parse_report_line("module=x\treader=ok\ttranslate=ok\tnir_instrs=18\tnotes=a;b\n")
        self.assertEqual("x", parsed["module"])
        self.assertEqual("ok", parsed["translate"])
        self.assertEqual(18, parsed["nir_instrs"])
        with self.assertRaises(probe.ProbeError):
            probe.parse_report_line("nothing here\n")

    def test_ir3_classifier_counts_only_disassembly_region(self):
        log = "; VERT: NIR compiler\n; num_ubos: 0\n@in(r0.x)\nmov.u32u32 r1.x, r0.x\nfma.f32 r2.x, r1.x, r1.x, r1.x\nend\n; comment\n"
        result = probe.classify_ir3_log(log)
        self.assertEqual(7, result["line_count"])
        self.assertEqual(3, result["instruction_like_lines"])
        self.assertNotIn("register_numbers", result)
        self.assertNotIn("max_register_number", result)
        self.assertEqual(64, len(result["sha256"]))

    def test_semantic_disassembly_keeps_scheduling_prefixes_and_headers(self):
        log = (
            "; VERT: NIR compiler\n"
            "cov.f32f16 (even)hr0.x, r1.x\n"
            "(sy)cov.f16f32 (even)r3.y, hr1.z\n"
            "  ldlv.u32 r2.x, l[2], 1\n"
            "stib.typed.2d.f16.4 g[3], r0.w, r3.z, r5.y\n"
            "; VERT: outputs: r3.y (VARYING_SLOT_VAR3)\n"
        )
        lines = probe.extract_semantic_disassembly(log)
        self.assertIn("(sy)cov.f16f32 (even)r3.y, hr1.z", lines)
        self.assertIn("ldlv.u32 r2.x, l[2], 1", lines)
        self.assertIn("stib.typed.2d.f16.4 g[3], r0.w, r3.z, r5.y", lines)
        self.assertIn("; VERT: outputs: r3.y (VARYING_SLOT_VAR3)", lines)

    def test_interface_crosscheck_rejects_resource_or_varying_difference(self):
        module = type("Module", (), {"container_type": 0, "name": "f"})()
        interface = {
            "fields": {"entry": "f", "stage": "MESA_SHADER_VERTEX"},
            "entries": [
                {"kind": "resource", "resource_kind": 0, "index": 2, "size": 16,
                 "name": "mvp", "read": 1, "write": 0},
                {"kind": "varying", "name": "generated(4dataDv4_f)", "slot": 32, "components": 4},
            ],
        }
        probe_data = {
            "entry": "f", "stage": "vertex",
            "resources": [{"kind": 0, "index": 2, "size": 16, "name": "mvp",
                           "read": True, "write": False}],
            "varyings": [{"name": "generated(4dataDv4_f)", "slot": 32, "components": 4}],
        }
        probe.validate_probe_against_interface("Test#0", module, interface, probe_data)
        bad_resource = json.loads(json.dumps(probe_data))
        bad_resource["resources"][0]["index"] = 3
        with self.assertRaisesRegex(probe.ProbeError, "resources differ"):
            probe.validate_probe_against_interface("Test#0", module, interface, bad_resource)
        bad_width = json.loads(json.dumps(probe_data))
        bad_width["varyings"][0]["components"] = 2
        with self.assertRaisesRegex(probe.ProbeError, "varying"):
            probe.validate_probe_against_interface("Test#0", module, interface, bad_width)

    def test_pinned_upstream_and_safety_scope(self):
        spec = json.loads((ROOT / "tools/a540/target_20g81.json").read_text())
        self.assertEqual("63fc2b4633bac3af8e57dadab9f5a8d4cb940438", spec["upstream"]["hakios"]["commit"])
        self.assertEqual("742a20f48c59e8649533c84c4d49dd95b403f5da", spec["upstream"]["mesa"]["commit"])
        self.assertEqual("76a1e97a9a7c29fa3035bb370d654791bdc23d90", spec["upstream"]["libdrm"]["commit"])
        self.assertEqual("mask_accumulate_fragment", spec["negative_type_modules"]["RenderBox#35"]["name"])
        c_source = (ROOT / "tools/a540/a540_stage_link_probe.c").read_text()
        self.assertNotIn("/dev/", c_source)
        self.assertNotIn("mmap(", c_source)
        self.assertIn("AIR entry name mismatch: got %s, expected %s", c_source)
        self.assertIn("AIR stage mismatch: got %s, expected %s", c_source)
        self.assertIn("varying base type mismatch", c_source)
        self.assertNotIn("duplicate AIR resource binding", c_source)
        python_source = (ROOT / "tools/a540/air_ir3_probe.py").read_text()
        self.assertNotIn("fastboot", python_source)
        self.assertNotIn("ssh ", python_source)
        self.assertIn("local_mesa_patches", python_source)

    def test_local_mesa_half_io_patch_is_pinned(self):
        import hashlib
        spec = json.loads((ROOT / "tools/a540/target_20g81.json").read_text())
        patches = spec["local_patches"]
        self.assertEqual({"tools/a540/patches/a5xx-air-half.patch"}, set(patches))
        path = ROOT / "tools/a540/patches/a5xx-air-half.patch"
        self.assertEqual(patches["tools/a540/patches/a5xx-air-half.patch"],
                         hashlib.sha256(path.read_bytes()).hexdigest())
        text = path.read_text()
        self.assertIn("src/freedreno/ir3/ir3_compiler_nir.c", text)
        self.assertIn("src/freedreno/ir3/ir3.h", text)
        self.assertIn("src/freedreno/ir3/ir3_validate.c", text)
        self.assertIn("A5xx flat inputs use ldlv.u32", text)
        self.assertIn("A5xx VPC output registers only carry an 8-bit register id", text)
        self.assertIn("ir3_validate_stib_types", text)
        self.assertIn("nir_op_f2f32", text)
        self.assertIn("nir_op_i2i32", text)
        self.assertIn("nir_op_u2u32", text)


if __name__ == "__main__":
    unittest.main()
