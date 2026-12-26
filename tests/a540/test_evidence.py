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
        self.assertEqual(
            "2db3c435333ea9339e96c97c2908944d40c37c6ed251cb1c21bf5152c5e982aa",
            report["upstream"]["local_mesa_patches"]["tools/a540/patches/a5xx-air-half.patch"])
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
        self.assertEqual(4, len(additional))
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


    def test_synthetic_link_sparse_masks_and_stib_source_contract(self):
        report = load("20g81-air-ir3-report.json")
        synthetic = {item["name"]: item for item in report["synthetic_stage_link"]["cases"]}
        self.assertEqual({
            "partial_0x3", "sparse_0xb", "multi_sparse_disjoint_packed",
            "reject_zero_mask", "reject_mask_exceeds_declared",
            "reject_packed_overrun", "reject_inloc_at_total_in",
            "reject_packed_overlap",
        }, set(synthetic))
        for name, case in synthetic.items():
            self.assertEqual(case["expected_accept"], case["accepted"], name)
            self.assertEqual(case["accepted"], case["link"]["called"], name)

        partial = synthetic["partial_0x3"]
        self.assertEqual((4, 3, 2, 2, 4), (
            partial["inputs"][0]["declared_components"],
            partial["inputs"][0]["compmask"],
            partial["inputs"][0]["consumed_components"],
            partial["inputs"][0]["packed_start"],
            partial["inputs"][0]["packed_end"]))
        self.assertEqual((1, 4, [12, 0, 0, 0]), (
            partial["link"]["cnt"], partial["link"]["max_loc"],
            partial["link"]["varmask"]))
        self.assertEqual({"slot": 32, "regid": 8, "compmask": 3, "loc": 2},
                         partial["link"]["vars"][0])

        sparse = synthetic["sparse_0xb"]
        self.assertEqual((4, 3, 4), (
            sparse["inputs"][0]["mesa_last_bit_span"],
            sparse["inputs"][0]["consumed_components"],
            sparse["inputs"][0]["packed_end"]))
        self.assertEqual((1, 5, [30, 0, 0, 0]), (
            sparse["link"]["cnt"], sparse["link"]["max_loc"],
            sparse["link"]["varmask"]))
        self.assertEqual({"slot": 32, "regid": 8, "compmask": 0xb, "loc": 1},
                         sparse["link"]["vars"][0])

        multi = synthetic["multi_sparse_disjoint_packed"]
        self.assertEqual([(3, 0, 3), (2, 3, 5)], [
            (item["consumed_components"], item["packed_start"], item["packed_end"])
            for item in multi["inputs"]])
        self.assertEqual([(0xb, 0), (0x5, 3)], [
            (item["compmask"], item["loc"]) for item in multi["link"]["vars"]])
        # Actual packed ranges are disjoint [0,3)+[3,5), while Mesa's
        # util_last_bit varmask conservatively marks [0,4)+[3,6).
        self.assertEqual((2, 6, [63, 0, 0, 0]), (
            multi["link"]["cnt"], multi["link"]["max_loc"],
            multi["link"]["varmask"]))
        self.assertEqual("slot 32: IR3 component mask is empty",
                         synthetic["reject_zero_mask"]["reason"])
        self.assertIn("exceeds declared mask", synthetic["reject_mask_exceeds_declared"]["reason"])
        self.assertIn("exceeds total_in", synthetic["reject_packed_overrun"]["reason"])
        self.assertIn("overlaps another input", synthetic["reject_packed_overlap"]["reason"])

        stib = {item["name"]: item for item in report["stib_typed_sources"]["cases"]}
        for name, case in stib.items():
            self.assertEqual(case["expected_accept"], case["accepted"], name)
        for name in ("a5_f16_src1_half", "a5_u16_src1_half", "a5_s16_src1_half",
                     "a6_f16_src3_half", "a6_u16_src3_half", "a6_s16_src3_half"):
            self.assertTrue(stib[name]["accepted"], name)
        for name in ("a5_f16_src1_full", "a5_f32_src1_half", "a5_f16_src2_half",
                     "a5_f16_src3_half", "a6_f16_src1_half_only", "a6_f16_src3_full"):
            self.assertFalse(stib[name]["accepted"], name)

    def test_half_varying_direction_and_cpu_reference_are_distinct(self):
        report = load("20g81-air-ir3-report.json")
        semantics = report["half_varying_semantics"]
        vectors = semantics["conversion_vectors"]
        self.assertEqual(22, len(vectors))
        self.assertTrue(all(item["exact_roundtrip"] for item in vectors))
        by_key = {(item["kind"], item["source_16"]): item for item in vectors}
        self.assertEqual((0x3F800000, 0x3C00), (
            by_key[("float16", 0x3C00)]["widened_32"],
            by_key[("float16", 0x3C00)]["narrowed_16"]))
        self.assertEqual(0xFFFF8000, by_key[("int16", 0x8000)]["widened_32"])
        self.assertEqual(0x0000FFFF, by_key[("uint16", 0xFFFF)]["widened_32"])
        self.assertIsNone(semantics["unsigned_16bit_real_pair"])
        self.assertIn("u2u32/u2u16", semantics["note"])

        pairs = {item["label"]: item for item in semantics["real_pairs"]}
        self.assertEqual({"float16_flat", "int16_flat"}, set(pairs))
        for item in pairs.values():
            self.assertFalse(item["vs_output"]["half"])
            self.assertFalse(item["fs_input"]["half"])
            self.assertFalse(item["hardware_value_verified"])
            self.assertTrue(any("ldlv.u32" in line for line in item["fs_key_instructions"]))
        self.assertTrue(any("cov.f16f32" in line
                            for line in pairs["float16_flat"]["vs_key_instructions"]))
        self.assertTrue(any("cov.f32f16" in line
                            for line in pairs["float16_flat"]["fs_key_instructions"]))
        self.assertTrue(any("cov.s16s32" in line
                            for line in pairs["int16_flat"]["vs_key_instructions"]))
        self.assertTrue(any("cov.s32s16" in line
                            for line in pairs["int16_flat"]["fs_key_instructions"]))

        additional = report["stage_link"]["additional_positive"]
        by_pair = {item["pair"]: item["result"] for item in additional}
        half_link = by_pair["RenderBox#27 path_exterior_vertex -> RenderBox#30 path_exterior_fragment"]
        self.assertTrue(half_link["link"]["called"])
        self.assertEqual([3, 1, 1, 1],
                         [item["compmask"] for item in half_link["link"]["vars"]])
        int_link = by_pair["RenderBox#18 stroke_joins_vertex -> RenderBox#21 stroke_joins_fragment"]
        self.assertTrue(int_link["link"]["called"])
        self.assertEqual(16, int_link["link"]["max_loc"])

    def test_host_v0_v1_evidence_pins_fixed_command_and_fence_contract(self):
        report = load("a5xx-host-v0-v1.json")
        q = report["qualification"]
        self.assertTrue(q["host_encoder_contract"] and q["independent_decoder"])
        self.assertFalse(q["hardware"] or q["pixels"] or q["device_access"])
        self.assertEqual("742a20f48c59e8649533c84c4d49dd95b403f5da",
                         report["provenance"]["mesa_commit"])
        self.assertEqual("9932c9e387c8e9a82f3ce57b2104216c3ae958bb",
                         report["provenance"]["lineage_commit"])
        self.assertEqual("e3257f90670dc9ca7c5f54e26373a3aac19c1bb879385c51e28c12b2fb05fcda",
                         report["v0"]["command_sha256_le32"])
        self.assertEqual("bf2991689e4bcc6c8a7e92b830fd060cd82f671b13df00f5d5320d7ad39ce5d2",
                         report["v1"]["command_sha256_le32"])
        ring = report["v0"]["ring_contract"]
        self.assertEqual(0xA5A5A5A5, ring["tail_one_dword_wrap"]["fixed_last_word"])
        self.assertEqual(1, ring["tail_one_dword_wrap"]["pad_skip_dwords"])
        self.assertEqual(0xA5A5A5A5,
                         ring["exact_fill_and_atomic_refusal"]["fixed_last_word"])
        self.assertTrue(ring["atomic_insufficient_space"]["storage_unchanged"])
        self.assertEqual("completed", report["v1"]["completion"]["final_status"])
        self.assertEqual(1, report["v1"]["completion"]["completed_count"])
        self.assertEqual("quarantined",
                         report["completion_contract"]["timeout_quarantine"]["status"])
        self.assertEqual("writeback_ignored",
                         report["completion_contract"]["reopen_stale_generation"]["stale_writeback"])

    def test_qc_tile_and_wifi_crosscheck_remains_read_only(self):
        text = (ROOT / "tools/a540/A540-QC72-75-WIFI-CROSSCHECK.md").read_text()
        for token in ("tile_downsample_1", "tile_downsample_8",
                      "supportsTileShaders=false", "184/188",
                      "cb9da7541cb8bace72459994010f068d5d69f34c",
                      "4ada2c49ea76b3c2da619cefffcf23fdc6cdcd42",
                      "cad846b8b923f388e4fa8e2ee62952a69012291c",
                      "0e7ced777b27953040d1dcccca6a200ae2aebc1c",
                      "fd1b5787ee793b1af88a3c9f29b402d1478eb4a7",
                      "e086cb7fed9625212e8173cbf76e06d798fcb6a8",
                      "PAS 13", "no retry, no write", "explicit on-device permission"):
            self.assertIn(token, text)
        self.assertIn("does not authorize device access", text)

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


    def test_gfx_power_evidence_pins_offsets_fmax_cpr4_and_shared_mx(self):
        board = load("20g81-board-inventory.json")["board"]
        power = board["gfx_power"]
        self.assertEqual(power["gpucc_window"],
                         {"base": "0x5065000", "size": 36864,
                          "aliased_by_gpucc_and_gfxcc": True})
        addresses = {row["name"]: (row["offset"], row["address"])
                     for row in power["gpucc_register_map"]}
        self.assertEqual(addresses["GPU_GX_BCR"], ("0x1090", "0x5066090"))
        self.assertEqual(addresses["GPU_GX_GDSCR"], ("0x1094", "0x5066094"))
        self.assertEqual(addresses["GPUCC_GFX3D_CMD_RCGR"], ("0x1070", "0x5066070"))
        self.assertEqual(addresses["GPUCC_GFX3D_CBCR"], ("0x1098", "0x5066098"))
        self.assertEqual(addresses["GPUCC_CXO_CBCR"], ("0x1020", "0x5066020"))
        self.assertEqual(addresses["GPUCC_GX_DOMAIN_MISC"], ("0x130", "0x5065130"))
        target = power["initial_target"]
        self.assertEqual((target["pwrlevel_index"], target["frequency_hz"],
                          target["gfx_corner"], target["mx_level"]),
                         (6, 257000000, 2, "0x80"))
        self.assertEqual(target["first_nonzero_table_row"],
                         {"frequency_hz": 180000000, "gfx_corner": 1, "mx_level": "0x80"})
        self.assertEqual(power["fmax"]["gfx3d_speedbin0"][1]["mx_level"], 0x80)
        self.assertEqual(power["fmax"]["mx_speedbin0"][-1]["mx_level"], 0x180)
        cpr = power["cpr4"]
        self.assertEqual(cpr["corner_fmax_map"], [1, 3, 5, 8])
        self.assertEqual(cpr["mem_acc_voltage"], [1, 1, 1, 2, 2, 2, 2, 2])
        self.assertFalse(cpr["calibration"]["actual_runtime_voltage_derivable_from_dtb"])
        self.assertEqual(cpr["pm8005_s1"]["transport"], "spmi")
        self.assertEqual(cpr["pm8005_s1"]["compatible"], ["qcom,qpnp-regulator"])
        shared = power["shared_mx"]
        self.assertEqual((shared["transport"], shared["resource_name"],
                          shared["resource_id"], shared["max_level"]),
                         ("rpm-smd", "rwmx", 0, 384))
        self.assertTrue(shared["must_use_single_owner"])


if __name__ == "__main__":
    unittest.main()
