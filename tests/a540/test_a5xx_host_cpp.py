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
            "python_vs_cpp_completion_equal")))
        self.assertTrue(report["comparison"]["hardware_model_only"])
        self.assertFalse(report["comparison"]["cuda_or_device_access"])
        self.assertFalse(report["model_boundary"]["hardware"])
        self.assertFalse(report["model_boundary"]["pixels"])
        self.assertFalse(report["model_boundary"]["device_access"])
        text = EVIDENCE.read_text(encoding="utf-8")
        for marker in ("/Users/", "/Volumes/", "/home/", "/tmp/"):
            self.assertNotIn(marker, text)

    def test_cpp_core_sources_are_fixed_buffer_and_reuse_adrenopm4(self):
        header = (ROOT / "kits/AdrenoPM4/AdrenoA5xxHost.h").read_text(encoding="utf-8")
        source = (ROOT / "kits/AdrenoPM4/AdrenoA5xxHost.cpp").read_text(encoding="utf-8")
        self.assertIn("#include \"AdrenoPM4.h\"", header)
        self.assertIn("std::array<uint32_t, kRingDwords>", header)
        self.assertIn("kMarkerIova = 0x0000000200001000ULL", header)
        self.assertIn("AdrenoPM4Type7", source)
        self.assertIn("AdrenoPM4Type4", source)
        self.assertNotIn("new ", source)
        self.assertNotIn("malloc", source)
        self.assertNotIn("mmap", source)
        self.assertNotIn("ioctl", source)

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