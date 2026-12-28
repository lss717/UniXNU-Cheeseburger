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
            "python_vs_cpp_completion_equal", "python_vs_cpp_v2_equal")))
        self.assertTrue(report["comparison"]["hardware_model_only"])
        self.assertFalse(report["comparison"]["cuda_or_device_access"])
        self.assertFalse(report["model_boundary"]["hardware"])
        self.assertFalse(report["model_boundary"]["pixels"])
        self.assertFalse(report["model_boundary"]["device_access"])
        self.assertEqual(report["model_boundary"]["fixed_v2_ring_dwords"], 64)
        self.assertEqual(report["model_boundary"]["fixed_v2_max_target_bytes"], 262144)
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