from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r249_reader_pipeline_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r249_reader_pipeline_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

RUN = next((candidate for candidate in (
    WORKSPACE / "img/ab-runs/r248-npa-token-20261231",
    Path("/Users/lss/ios16/r248-npa-token-20261231"),
) if candidate.is_dir()), WORKSPACE / "img/ab-runs/r248-npa-token-20261231")
LEGACY = next((candidate for candidate in (
    WORKSPACE / "img/com-reboot-77f0645f-delayed.log",
    Path("/Users/lss/ios16/img/com-reboot-77f0645f-delayed.log"),
) if candidate.is_file()), WORKSPACE / "img/com-reboot-77f0645f-delayed.log")


class RpmR249SourceTests(unittest.TestCase):
    def test_current_reader_emits_expected_cb_rebs_formats(self):
        formats = audit.source_reader_format_strings()
        self.assertGreaterEqual(len(formats), 9)
        self.assertTrue(any("efail=%u" in item for item in formats))
        self.assertTrue(any(item.startswith("CB-REBS ev seq=") for item in formats))


@unittest.skipUnless((RUN / "payload.img").is_file(), "R2.48 payload artifact is unavailable")
class RpmR249PayloadReaderTests(unittest.TestCase):
    def test_payload_kernel_contains_current_reader_formats(self):
        with tempfile.TemporaryDirectory(prefix="r249-payload-") as td:
            result = audit.audit_payload_reader(
                RUN / "payload.img", RUN / "payload.json", Path(td))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["payload_kernel_sha256"],
                         "57c227cb49ca022d3d58d4c1b004a4f8d0ffb267bdcf8ddc5e8b7644cab0baaf")
        self.assertTrue(result["all_current_format_strings_present"])


@unittest.skipUnless((RUN / "firmware/MSM8998PKG_UEFI.fd").is_file()
                     and (shutil.which("xcrun") or shutil.which("clang++")),
                     "R2.48 FD or host C++ compiler is unavailable")
class RpmR249HostPipelineTests(unittest.TestCase):
    def test_production_glue_to_xnu_reader_to_python_validator(self):
        with tempfile.TemporaryDirectory(prefix="r249-host-") as td:
            tmp = Path(td)
            modules = tmp / "modules"
            modules.mkdir()
            audit.r244.extract_fixture_modules(RUN / "firmware/MSM8998PKG_UEFI.fd", modules)
            output = tmp / "pipeline.txt"
            host = audit.run_host_pipeline(modules, output, False)
            self.assertTrue(host.get("ok"), host)
            legacy = LEGACY.read_bytes() if LEGACY.is_file() else None
            result = audit.analyze_host_output(output.read_text(encoding="utf-8"), legacy)
            self.assertTrue(result["ok"], result)
            self.assertTrue(result["checks"]["npa_first_ready"])
            self.assertTrue(result["checks"]["glink_first_ready"])
            self.assertTrue(result["checks"]["before_failure_not_ready"])
            self.assertTrue(result["checks"]["realloc_not_ready"])
            self.assertTrue(result["checks"]["stack_range_not_ready"])
            self.assertTrue(result["checks"]["truncation_not_ready"])
            self.assertTrue(result["checks"]["tx_marker_splits_preserve_ready"])
            self.assertTrue(result["checks"]["raw_newline_without_tx_not_ready"])
            self.assertTrue(result["wrong_boot"]["nonzero_mix_is_unobservable_with_current_reader_format"])


if __name__ == "__main__":
    unittest.main()
