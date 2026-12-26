import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "tools/a540/evidence"


def load(name):
    return json.loads((EVIDENCE / name).read_text())


class CommittedEvidenceTests(unittest.TestCase):
    def test_committed_reports_contain_no_host_paths_or_binary_content(self):
        for path in sorted(EVIDENCE.glob("*.json")):
            text = path.read_text()
            for marker in ("/Users/", "/Volumes/", "/home/", "/tmp/", "BC\xc0\xde", "\x7fELF"):
                self.assertNotIn(marker, text, f"{path.name} contains {marker!r}")

    def test_air_inventory_index_is_complete_and_contains_no_raw_air(self):
        report = load("20g81-air-inventory-index.json")
        self.assertEqual(188, len(report["modules"]))
        self.assertEqual({"fragment": 124, "kernel": 7, "vertex": 57}, report["stage_counts"])
        self.assertEqual(141, report["inputs"][0]["functions"])
        self.assertEqual(47, report["inputs"][1]["functions"])
        by_key = {(item["library"], item["index"]): item for item in report["modules"]}
        self.assertEqual("upsample_vert_lpf", by_key[("QuartzCore", 2)]["name"])
        self.assertEqual("590d0de59bb7fc64e81e059105517472da7476e81782f6c251aaf4988c5c8030",
                         by_key[("QuartzCore", 2)]["bitcode_sha256"])
        self.assertEqual("upsample_frag_lpf", by_key[("QuartzCore", 17)]["name"])
        self.assertEqual("22de9a7742fb452a892544410a528864e850dc9cd69a39fe9899f825ac4f56d0",
                         by_key[("QuartzCore", 17)]["bitcode_sha256"])
        self.assertTrue(report["qualification"]["air_container"])
        self.assertFalse(report["qualification"]["hardware"])
        self.assertFalse(report["qualification"]["pixels"])
        text = (EVIDENCE / "20g81-air-inventory-index.json").read_text()
        for marker in ("/Users/", "/Volumes/", "/home/", "/tmp/", "BC\xc0\xde"):
            self.assertNotIn(marker, text)

    def test_air_ir3_evidence_qualifies_offline_path_only(self):
        report = load("20g81-air-ir3-report.json")
        q = report["qualification"]
        self.assertTrue(q["air_container"] and q["nir"] and q["ir3"] and q["ir3_stage_link_registers"])
        self.assertFalse(q["hardware"] or q["pixels"])
        self.assertTrue(q["full_corpus_compile"]["isolated_subprocess_per_module"])
        self.assertTrue(q["full_corpus_compile"]["reader"])
        self.assertFalse(q["full_corpus_compile"]["nir"])
        self.assertFalse(q["full_corpus_compile"]["ir3"])
        self.assertFalse(q["full_corpus_compile"]["assemble"])
        self.assertFalse(q["full_corpus_compile"]["pixels"])
        self.assertEqual("742a20f48c59e8649533c84c4d49dd95b403f5da", report["upstream"]["mesa"])
        self.assertIn("tools/a540/patches/a5xx-air-half.patch", report["upstream"]["local_mesa_patches"])
        self.assertEqual("FD540", report["gen5_control"]["chip_query"]["name"])
        self.assertEqual(540, report["gen5_control"]["chip_query"]["gpu_id"])
        self.assertEqual(5, report["gen5_control"]["chip_query"]["fd_dev_gen"])
        self.assertEqual(88, report["shaders"]["QuartzCore#2"]["nir"]["report"]["nir_instrs"])
        self.assertEqual(27, report["shaders"]["QuartzCore#2"]["ir3"]["disassembly"]["instruction_like_lines"])
        self.assertEqual(211, report["shaders"]["QuartzCore#17"]["nir"]["report"]["nir_instrs"])
        self.assertEqual(70, report["shaders"]["QuartzCore#17"]["ir3"]["disassembly"]["instruction_like_lines"])
        self.assertEqual(192, report["shaders"]["QuartzCore#8"]["nir"]["report"]["nir_instrs"])
        self.assertEqual(54, report["shaders"]["QuartzCore#8"]["ir3"]["disassembly"]["instruction_like_lines"])
        self.assertEqual(36, report["shaders"]["QuartzCore#50"]["nir"]["report"]["nir_instrs"])
        self.assertEqual(25, report["shaders"]["QuartzCore#50"]["ir3"]["disassembly"]["instruction_like_lines"])
        self.assertEqual(-1, report["shaders"]["QuartzCore#2"]["ir3"]["mesa_variant"]["max_half_reg"])
        self.assertEqual(0, report["shaders"]["QuartzCore#8"]["ir3"]["mesa_variant"]["max_half_reg"])
        self.assertEqual(1, report["shaders"]["RenderBox#5"]["ir3"]["mesa_variant"]["max_half_reg"])
        positive = report["stage_link"]["positive"]
        self.assertTrue(positive["strict_inputs_have_vs_output"])
        self.assertEqual(0, positive["missing_vs_outputs"])
        self.assertEqual(3, positive["link"]["cnt"])
        self.assertEqual(8, positive["link"]["max_loc"])
        self.assertEqual([15, 19, 21], [item["regid"] for item in positive["link"]["vars"]])
        self.assertEqual(256, positive["vs"]["binary_bytes"])
        self.assertEqual(640, positive["fs"]["binary_bytes"])
        additional = report["stage_link"]["additional_positive"]
        self.assertEqual(2, len(additional))
        path_rect = additional[0]["result"]
        self.assertTrue(path_rect["strict_inputs_have_vs_output"])
        self.assertEqual(3, path_rect["link"]["cnt"])
        self.assertEqual(3, path_rect["link"]["max_loc"])
        plane = additional[1]["result"]
        self.assertTrue(plane["strict_inputs_have_vs_output"])
        self.assertEqual(0, plane["link"]["cnt"])
        self.assertEqual(0, plane["link"]["max_loc"])
        link = report["stage_link"]
        negative = link["negative"]
        self.assertFalse(negative["strict_inputs_have_vs_output"])
        self.assertEqual(3, negative["missing_vs_outputs"])
        for key in ("negative", "negative_width", "negative_type", "negative_name"):
            self.assertFalse(link[key]["link"]["called"], key)
            self.assertFalse(link[key]["strict_inputs_have_vs_output"], key)
        self.assertIn("width mismatch", link["negative_width"]["first_error"])
        self.assertIn("base type mismatch", link["negative_type"]["first_error"])
        self.assertIn("name mismatch", link["negative_name"]["first_error"])
        preconditions = link["compile_preconditions"]
        self.assertEqual(5, preconditions["wrong_entry"]["returncode"])
        self.assertEqual(5, preconditions["wrong_stage"]["returncode"])
        self.assertIn("AIR entry name mismatch", preconditions["wrong_entry"]["actual_error"])
        self.assertIn("AIR stage mismatch", preconditions["wrong_stage"]["actual_error"])
        fc = report["function_constant_variants"]
        self.assertEqual(1, fc["index"])
        self.assertEqual("i1", fc["declared_type"])
        self.assertIsNone(fc["module_default"])
        variants = {item["variant"]: item for item in fc["variants"]}
        self.assertEqual({"missing", "explicit_zero", "explicit_nonzero"}, set(variants))
        self.assertTrue(all(item["is_ca_value"] is False for item in variants.values()))
        missing = variants["missing"]["mesa_variant"]["function_constants"][0]
        zero = variants["explicit_zero"]["mesa_variant"]["function_constants"][0]
        nonzero = variants["explicit_nonzero"]["mesa_variant"]["function_constants"][0]
        self.assertEqual((1, 0, False, "missing_defaulted_to_zero"),
                         (missing["index"], missing["bits"], missing["supplied"], missing["provenance"]))
        self.assertEqual((1, 0, True, "synthetic_zero_override"),
                         (zero["index"], zero["bits"], zero["supplied"], zero["provenance"]))
        self.assertEqual((1, 1, True, "synthetic_nonzero_override"),
                         (nonzero["index"], nonzero["bits"], nonzero["supplied"], nonzero["provenance"]))
        self.assertEqual("hakios_missing_default_zero", variants["missing"]["value_source"])
        self.assertEqual("probe_override_0", variants["explicit_zero"]["value_source"])
        self.assertEqual("probe_override_1", variants["explicit_nonzero"]["value_source"])
        summary = report["corpus_summary"]
        self.assertEqual(188, summary["total"])
        self.assertEqual(4, summary["failure_count"])
        self.assertEqual({"vertex": 57, "fragment": 124, "kernel": 7},
                         {stage: row["total"] for stage, row in summary["stages"].items()})
        for stage in ("vertex", "fragment"):
            row = summary["stages"][stage]
            self.assertEqual(row["total"], row["assemble_ok"])
            self.assertEqual(0, row["crash"])
            self.assertEqual(0, row["timeout"])
        kernel = summary["stages"]["kernel"]
        self.assertEqual((7, 3, 3, 3, 0, 0),
                         (kernel["reader_ok"], kernel["nir_ok"], kernel["ir3_ok"],
                          kernel["assemble_ok"], kernel["crash"], kernel["timeout"]))
        self.assertEqual({"ok": 7, "fail": 0, "timeout": 0, "crash": 0, "not-run": 0},
                         kernel["phase_status"]["reader"])
        self.assertEqual({"ok": 3, "fail": 4, "timeout": 0, "crash": 0, "not-run": 0},
                         kernel["phase_status"]["nir"])
        self.assertEqual({"ok": 124, "fail": 0, "timeout": 0, "crash": 0, "not-run": 0},
                         summary["stages"]["fragment"]["phase_status"]["assemble"])
        corpus = load("20g81-air-corpus.json")
        self.assertEqual(188, corpus["total"])
        self.assertEqual(4, corpus["failure_count"])
        self.assertEqual([72, 73, 74, 75],
                         [failure["index"] for failure in corpus["failures"]])
        for failure in corpus["failures"]:
            self.assertEqual("kernel", failure["stage"])
            self.assertEqual("nir", failure["first_failure"]["stage"])
            self.assertIn("imageblock input", failure["first_failure"]["message"])
            self.assertIn("supportsTileShaders", failure["first_failure"]["message"])
            self.assertIn("Apple4", failure["first_failure"]["message"])

    def test_board_and_firmware_evidence_are_pinned_metadata_only(self):
        board = load("20g81-board-inventory.json")
        self.assertEqual("0x05040001", board["board"]["chip_id"])
        self.assertEqual("0x40000", hex(board["board"]["kgsl"]["mmio"][0]["size"]))
        self.assertEqual(300, board["board"]["kgsl"]["interrupts"]["entries"][0]["number"])
        smmu = board["board"]["smmu"]
        self.assertEqual("0x5040000", smmu["mmio"][0]["base"])
        self.assertEqual(["qcom,kgsl-smmu-v2", "qcom,smmu-v2"],
                         [smmu["wrapper"]["compatible"][0], smmu["provider"]["compatible"][0]])
        self.assertEqual(1, smmu["provider"]["iommu_cells"])
        self.assertEqual(0, smmu["provider"]["global_interrupt_count"])
        self.assertEqual([329, 330, 331],
                         [item["number"] for item in smmu["provider"]["interrupts"]["context_irq_candidates"]])
        self.assertTrue(all(item["verified"] is False
                            for item in smmu["provider"]["interrupts"]["context_irq_candidates"]))
        self.assertEqual({0, 2}, {item["stream_id_argument"] for item in smmu["context_requests"]})
        self.assertTrue(all(item["context_bank_number_from_dt"] is None
                            for item in smmu["context_requests"]))
        self.assertFalse(smmu["irq_mapping"]["verified_context_bank_to_irq"])
        self.assertTrue(smmu["provider"]["options"]["skip_init"])
        self.assertTrue(smmu["provider"]["options"]["dynamic"])
        self.assertTrue(smmu["provider"]["options"]["register_save"])
        self.assertEqual("0x95600000", board["board"]["reserved_gpu"]["regions"][0]["base"])
        self.assertTrue(board["board"]["reserved_gpu"]["no_map"])
        lineage = board["lineage_reference"]
        self.assertTrue(lineage["files_verified"])
        self.assertEqual("9932c9e387c8e9a82f3ce57b2104216c3ae958bb", lineage["commit"])
        self.assertEqual(6, len(lineage["files"]))
        self.assertEqual(13, board["board"]["zap_pas"]["loader"]["pas_id"])
        self.assertEqual("a540_zap", board["board"]["zap_pas"]["loader"]["firmware_name"])
        self.assertFalse(board["board"]["zap_pas"]["hardware_access_allowed"])
        self.assertEqual(4, len(board["board"]["validation"]["blockers"]))
        firmware = load("20g81-firmware-manifest.json")
        self.assertEqual("6ed7a0c53dbbd804e68b7de64faaa5d4f2fb75585b905303cc7b5df1b4a45acd",
                         firmware["input"]["sha256"])
        self.assertEqual(8, len(firmware["files"]))
        self.assertEqual(240051, firmware["vendor_image"]["mapped_new_blocks"])
        self.assertEqual(262144, firmware["vendor_image"]["logical_blocks"])
        self.assertEqual(4096, firmware["vendor_image"]["ext4"]["block_bytes"])


if __name__ == "__main__":
    unittest.main()
