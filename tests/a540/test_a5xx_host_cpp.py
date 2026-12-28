from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "tools/a540/evidence/a5xx-host-cpp-core.json"
CHECK = ROOT / "scripts/check-adreno-a5xx-host.py"


class A5xxHostCppCoreTests(unittest.TestCase):
    def test_committed_host_evidence_has_no_hardware_claim(self):
        if not EVIDENCE.is_file():
            self.skipTest("C++ host core evidence not generated in this checkout")
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "host-only-pass")
        self.assertTrue(all(report["comparison"][key] for key in (
            "python_vs_cpp_v0_equal", "python_vs_cpp_ring_equal",
            "python_vs_cpp_iova_equal", "python_vs_cpp_v1_equal",
            "python_vs_cpp_completion_equal", "python_vs_cpp_v2_equal",
            "python_vs_cpp_v31_equal", "python_vs_cpp_v33_equal",
            "python_vs_cpp_v34_equal")))
        self.assertTrue(report["comparison"]["hardware_model_only"])
        self.assertFalse(report["comparison"]["cuda_or_device_access"])
        self.assertFalse(report["model_boundary"]["hardware"])
        self.assertFalse(report["model_boundary"]["pixels"])
        self.assertFalse(report["model_boundary"]["device_access"])
        self.assertEqual(report["model_boundary"]["fixed_v2_ring_dwords"], 64)
        self.assertEqual(report["model_boundary"]["fixed_v2_max_target_bytes"], 262144)
        self.assertEqual(report["model_boundary"]["fixed_v31_ring_dwords"], 512)
        self.assertEqual(report["model_boundary"]["fixed_v31_stream_dwords"], 344)
        self.assertEqual(report["model_boundary"]["fixed_v31_target_bytes"], 11840)
        self.assertEqual(report["model_boundary"]["fixed_v31_shader_object_packets"],
                         [151, 158])
        self.assertTrue(report["model_boundary"][
            "fixed_v31_compiled_program_not_ir3_execution"])
        self.assertEqual(report["model_boundary"]["v33_controlled_buffer_kinds"],
                         ["target", "vertex", "index", "marker",
                          "vs_code", "fs_code"])
        self.assertEqual(report["model_boundary"]["v33_typed_relocation_sites"],
                         ["target", "vs_object", "fs_object", "vertex_fetch0",
                          "vertex_fetch1", "index", "fence"])
        self.assertTrue(report["model_boundary"][
            "v33_direct_shader_bytes_not_relocated"])
        self.assertTrue(report["model_boundary"][
            "v33_no_arbitrary_address_patch"])
        self.assertEqual(report["model_boundary"]["v34_template_words"], 549)
        self.assertEqual(report["model_boundary"]["v34_ring_dwords"], 1024)
        self.assertTrue(report["model_boundary"][
            "v34_encoder_generated_relocations"])
        self.assertTrue(report["model_boundary"][
            "v34_inline_shader_not_relocated"])
        self.assertTrue(report["model_boundary"][
            "v34_inline_shader_not_ir3_execution"])
        self.assertEqual(len(report["mesa_semantics"]["differences"]), 3)
        text = EVIDENCE.read_text(encoding="utf-8")
        for marker in ("/Users/", "/Volumes/", "/home/", "/tmp/"):
            self.assertNotIn(marker, text)

    def test_cpp_core_sources_are_fixed_buffer_and_reuse_adrenopm4(self):
        header = (ROOT / "kits/AdrenoPM4/AdrenoA5xxHost.h").read_text(encoding="utf-8")
        source = (ROOT / "kits/AdrenoPM4/AdrenoA5xxHost.cpp").read_text(encoding="utf-8")
        self.assertIn("#include \"AdrenoPM4.h\"", header)
        self.assertIn("template <uint32_t Capacity>", header)
        self.assertIn("std::array<uint32_t, Capacity>", header)
        self.assertIn("using Ring16 = FixedRing<16>", header)
        self.assertIn("using RingV2 = FixedRing<64>", header)
        self.assertIn("kMarkerIova = 0x0000000200001000ULL", header)
        v2 = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV2.cpp").read_text(encoding="utf-8")
        v2_header = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV2.h").read_text(encoding="utf-8")
        self.assertIn("AdrenoPM4Type7", source)
        self.assertIn("AdrenoPM4Type4", source)
        self.assertIn("kHostGoldenCacheFlushFlags", header + v2_header + v2)
        self.assertIn("kMesaFd5CacheFlushFlags", header + v2_header + v2)
        self.assertNotIn("new ", source)
        self.assertNotIn("malloc", source)
        self.assertNotIn("mmap", source)
        self.assertNotIn("ioctl", source)
        v31_header = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV31.h").read_text(encoding="utf-8")
        v31_source = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV31.cpp").read_text(encoding="utf-8")
        v31_program = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV31Program.h").read_text(encoding="utf-8")
        self.assertIn("kStreamDwords = 344u", v31_header)
        self.assertIn("kV31FenceSequence = 0x22220001u", v31_header)
        self.assertIn("AdrenoA5xxV31Program.h", v31_header)
        self.assertIn("V31CommandBuffer = FixedPm4BufferT<344>", header)
        self.assertIn("RingV31 = FixedRing<512>", header)
        self.assertIn("appendType7", header)
        self.assertIn("appendEventWrite", header)
        self.assertIn("ResourceLedger", v31_header + v31_source)
        self.assertIn("decode_vfd_attribute", v31_source)
        self.assertIn("cpu_reference_triangle", v31_source)
        self.assertIn("execute_decoded_triangle", v31_source)
        self.assertNotIn("new ", v31_source)
        self.assertNotIn("malloc", v31_source)
        self.assertNotIn("mmap", v31_source)
        self.assertNotIn("ioctl", v31_source)
        self.assertIn("6cd39280f9596b305c0e80311c1b4dc73a05e210a6382c285debb22eeeec9ece",
                      v31_program)
        self.assertIn("026c60df5accb7a7a02331adf1f069816608de99d49cf1ac8fc3b63b2c73b040",
                      v31_program)
        v33_header = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV33.h").read_text(encoding="utf-8")
        v33_source = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV33.cpp").read_text(encoding="utf-8")
        v33_test = (ROOT / "kits/AdrenoPM4/test_a5xx_v33_host.cpp").read_text(encoding="utf-8")
        self.assertIn("enum class BufferKind", v33_header)
        self.assertIn("enum class RelocSite", v33_header)
        self.assertIn("struct BufferTable", v33_header)
        self.assertIn("struct RelocationPlan", v33_header)
        self.assertIn("relocation_sites()", v33_header + v33_source)
        self.assertIn("layout_a()", v33_header + v33_source)
        self.assertIn("layout_b()", v33_header + v33_source)
        self.assertIn("build_relocation_plan", v33_header + v33_source)
        self.assertIn("validate_relocation_plan", v33_header + v33_source)
        self.assertIn("enqueue_triangle", v33_header + v33_source)
        self.assertIn("layout_b", v33_test)
        for forbidden in ("new ", "malloc", "mmap", "ioctl"):
            self.assertNotIn(forbidden, v33_source)
        v34_header = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV34.h").read_text(encoding="utf-8")
        v34_source = (ROOT / "kits/AdrenoPM4/AdrenoA5xxV34.cpp").read_text(encoding="utf-8")
        v34_test = (ROOT / "kits/AdrenoPM4/test_a5xx_v34_host.cpp").read_text(encoding="utf-8")
        self.assertIn("struct V34Template", v34_header)
        self.assertIn("struct RelocationSlot", v34_header)
        self.assertIn("enum class RelocSiteV34", v34_header)
        self.assertIn("decode_v34_stream", v34_header + v34_source)
        self.assertIn("build_v34_template", v34_header + v34_source)
        self.assertIn("enqueue_v34_triangle", v34_header + v34_source)
        self.assertIn("ProgramVfdChunk", v34_source)
        self.assertIn("RingV34", header)
        self.assertIn("V34CommandBuffer = FixedPm4BufferT<1024>", header)
        self.assertIn("prior_pollution", v34_test)
        for forbidden in ("new ", "malloc", "mmap", "ioctl"):
            self.assertNotIn(forbidden, v34_source)

    def test_v31_differential_and_frame_hashes_are_pinned(self):
        if not EVIDENCE.is_file():
            self.skipTest("C++ host core evidence not generated in this checkout")
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        v31 = report["v31_differential"]
        self.assertTrue(v31["python_vs_cpp_v31_equal"])
        self.assertEqual(v31["stream_dwords"], 344)
        self.assertEqual(
            v31["stream_sha256"],
            "7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c")
        self.assertEqual(v31["decoded_frame_sha256"],
                         "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a")
        self.assertEqual(v31["reference_frame_sha256"],
                         v31["decoded_frame_sha256"])
        self.assertEqual(v31["row_tail_bytes"], 68)
        self.assertEqual(v31["ring_wrap_pad_index"], 400)
        self.assertEqual(v31["ring_wrap_pad_skip"], 111)
        self.assertEqual(v31["shader_object_packet_indices"], {"vs": 151, "fs": 158})
        self.assertTrue(v31["shader_object_high_word_negatives"])
        self.assertTrue(v31["resource_alias_and_ownership_negatives"])

    def test_v33_differential_layout_hashes_and_negatives_are_pinned(self):
        if not EVIDENCE.is_file():
            self.skipTest("C++ host core evidence not generated in this checkout")
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        v33 = report["v33_differential"]
        self.assertTrue(v33["python_vs_cpp_v33_equal"])
        self.assertEqual(v33["fixed_v32_stream_sha256"],
                         "7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c")
        for name in ("layout_a", "layout_b"):
            self.assertEqual(v33["layouts"][name]["decoded_frame_sha256"],
                             "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a")
            self.assertEqual(v33["layouts"][name]["reference_frame_sha256"],
                             v33["layouts"][name]["decoded_frame_sha256"])
            self.assertEqual(v33["layouts"][name]["ring_wrap_pad_index"], 400)
            self.assertEqual(v33["layouts"][name]["ring_wrap_pad_skip"], 111)
        self.assertTrue(v33["layouts"]["layout_b"]["carry_observed"])
        self.assertTrue(all(v33["negative_tests"].values()))

    def test_v34_sysmem_differential_and_recovery_are_pinned(self):
        if not EVIDENCE.is_file():
            self.skipTest("C++ host core evidence not generated in this checkout")
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        v34 = report["v34_differential"]
        self.assertTrue(v34["python_vs_cpp_v34_equal"])
        self.assertEqual(v34["fixed_v33_stream_sha256"],
                         "7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c")
        self.assertEqual(v34["template"]["word_count"], 549)
        self.assertEqual(v34["template"]["slot_word_indices"],
                         [130, 338, 345, 488, 498, 523, 536, 541, 546])
        self.assertEqual(v34["layouts"]["layout_a"]["word_count"], 549)
        self.assertEqual(v34["layouts"]["layout_b"]["word_count"], 549)
        for name in ("layout_a", "layout_b"):
            self.assertEqual(v34["layouts"][name]["decoded_frame_sha256"],
                             "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a")
        self.assertEqual(v34["prefix_tests"]["1"]["word_count"], 551)
        self.assertEqual(v34["prefix_tests"]["5"]["word_count"], 555)
        self.assertTrue(v34["pollution_recovery"]["critical_recovered"])
        self.assertTrue(v34["pollution_recovery"]["frame_matches_reference"])
        self.assertTrue(all(v34["negative_tests"].values()))
        self.assertEqual(v34["disabled_features"]["event_ids"],
                         [25, 38, 29, 28, 4])

    def test_v35_kernel_ring_completion_differential_is_pinned(self):
        if not EVIDENCE.is_file():
            self.skipTest("C++ host core evidence not generated in this checkout")
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        v35 = report["v35_differential"]
        self.assertTrue(v35["python_vs_cpp_v35_equal"])
        self.assertEqual(
            "862865a515e7c41eff00e84cf7d37dd2858f6b97b8f390739976c2be700f3fa3",
            v35["fixed_v34_stream_sha256"])
        self.assertEqual(631, v35["template"]["word_count"])
        self.assertEqual(
            "1ae0794c65ca951a0b8c49f51286ec68da6461cebf58cec10d0e70ee86baf684",
            v35["template"]["stream_sha256"])
        self.assertEqual(
            [212, 420, 427, 570, 580, 605, 618, 623, 628],
            v35["template"]["slot_word_indices"])
        for name in ("layout_a", "layout_b"):
            self.assertEqual(631, v35["layouts"][name]["word_count"])
            self.assertEqual(
                "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a",
                v35["layouts"][name]["decoded_frame_sha256"])
        self.assertEqual(21, v35["kernel_wrapper"]["wrapper_dwords"])
        self.assertTrue(v35["kernel_wrapper"]["independent_reference_equal"])
        self.assertTrue(v35["kernel_wrapper"]["completion_model_contract"])
        self.assertTrue(v35["kernel_wrapper"]["ring_no_early_reuse"])
        self.assertTrue(v35["kernel_wrapper"]["timeout_quarantine"])
        self.assertTrue(v35["kernel_wrapper"]["reopen_generation_isolation"])
        self.assertTrue(all(v35["negative_tests"].values()))

    def test_v2_golden_digests_and_frame_hashes_are_pinned(self):
        if not EVIDENCE.is_file():
            self.skipTest("C++ host core evidence not generated in this checkout")
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        v2 = report["v2_differential"]
        self.assertEqual(v2["clear_256x256_rgba8_linear"]["stream_dwords"], 54)
        self.assertEqual(v2["clear_256x256_rgba8_linear"]["stream_sha256"],
                         "3643faafd26850391ef5a684170d963e4c8ea0aee415c72d82405349a4f4e8fd")
        self.assertEqual(v2["clear_256x256_rgba8_linear"]["cpu_reference_sha256"],
                         v2["clear_256x256_rgba8_linear"]["decoded_result_sha256"])
        self.assertEqual(v2["clear_63x37_noncompact_bgra8"]["stream_dwords"], 54)
        self.assertEqual(v2["clear_63x37_noncompact_bgra8"]["stream_sha256"],
                         "2932ddad7452eb42f8780745db5d091125b10d7a77ec83660ac8b3a033d61f8b")
        self.assertTrue(v2["clear_63x37_noncompact_bgra8"]["row_tail_sentinels_intact"])
        self.assertEqual(report["mesa_semantics"]["host_golden_cache_flush_flags"], 0x80000004)
        self.assertEqual(report["mesa_semantics"]["mesa_fd5_cache_flush_flags"], 4)

    def test_mesa_source_pins_match_local_reference_when_present(self):
        if not EVIDENCE.is_file():
            self.skipTest("C++ host core evidence not generated in this checkout")
        base = ROOT / ".cache/a540/mesa/mesa-25.0.7"
        if not base.is_dir():
            self.skipTest("Mesa 25.0.7 local reference is not present")
        pins = json.loads(EVIDENCE.read_text(encoding="utf-8"))["mesa_semantics"]["source_pins"]
        files = {
            "freedreno_pm4_h_sha256": "src/freedreno/common/freedreno_pm4.h",
            "adreno_pm4_xml_sha256": "src/freedreno/registers/adreno/adreno_pm4.xml",
            "a5xx_xml_sha256": "src/freedreno/registers/adreno/a5xx.xml",
            "fd5_emit_c_sha256": "src/gallium/drivers/freedreno/a5xx/fd5_emit.c",
            "fd5_draw_c_sha256": "src/gallium/drivers/freedreno/a5xx/fd5_draw.c",
            "fd5_gmem_c_sha256": "src/gallium/drivers/freedreno/a5xx/fd5_gmem.c",
            "fd5_format_c_sha256": "src/gallium/drivers/freedreno/a5xx/fd5_format.c",
        }
        for key, relative in files.items():
            self.assertEqual(__import__("hashlib").sha256((base / relative).read_bytes()).hexdigest(),
                             pins[key], key)

    def test_differential_check_runs_when_compiler_available(self):
        compiler = shutil.which("xcrun") or shutil.which("clang")
        if not compiler:
            self.skipTest("host clang unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.json"
            subprocess.run([sys.executable, str(CHECK), "--output", str(output)],
                           check=True, timeout=120)
            generated = json.loads(output.read_text(encoding="utf-8"))
        if EVIDENCE.is_file():
            committed = json.loads(EVIDENCE.read_text(encoding="utf-8"))
            self.assertEqual(generated, committed)


if __name__ == "__main__":
    unittest.main()