from pathlib import Path
import importlib.util
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_partition_compare.py"
SPEC = importlib.util.spec_from_file_location("rpm_partition_compare", MODULE)
compare = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = compare
SPEC.loader.exec_module(compare)


def sample_candidate() -> bytes:
    payload = bytes((index * 37 + 11) & 0xFF for index in range(9000))
    return (
        b"\0" * 32
        + b"OEM_IMAGE_UUID_STRING=Q_SENTINEL_{TEST_UUID}_20200908_0002\0"
        + b"QC_IMAGE_VERSION_STRING=RPM.BF.1.7-00128\0"
        + b"IMAGE_VARIANT_STRING=AAAAANAZR\0"
        + b"OEM_IMAGE_VERSION_STRING=rd-build-106\0"
        + payload
    )


class RpmPartitionCompareTests(unittest.TestCase):
    def setUp(self):
        self.candidate = sample_candidate()
        self.padded = compare.pad_to_4k(self.candidate)
        self.full_size = 16384
        self.full = self.padded + b"\0" * (self.full_size - len(self.padded))

    def test_hash_scopes_are_separate_and_metadata_is_context_only(self):
        report = compare.analyze({"candidate-a": self.candidate}, self.full,
                                 expected_partition_bytes=self.full_size)
        candidate = report["candidates"]["candidate-a"]
        self.assertEqual(candidate["bytes"], len(self.candidate))
        self.assertEqual(candidate["sha256"], compare.sha256_bytes(self.candidate))
        self.assertEqual(candidate["sha256_4k_padded"], compare.sha256_bytes(self.padded))
        self.assertNotEqual(candidate["sha256"], candidate["sha256_4k_padded"])
        self.assertEqual(candidate["metadata"]["OEM_IMAGE_UUID_STRING"]["value"],
                         "Q_SENTINEL_{TEST_UUID}_20200908_0002")
        comparison = report["partitions"]["rpm"]["comparisons"]["candidate-a"]
        self.assertEqual(comparison["partition_full_sha256"], compare.sha256_bytes(self.full))
        self.assertNotEqual(comparison["partition_full_sha256"], candidate["sha256"])
        self.assertTrue(comparison["payload_exact_match"])
        self.assertTrue(comparison["padded_4k_prefix_match"])
        self.assertTrue(comparison["zero_padded_full_partition_match"])
        self.assertEqual(comparison["status"], "payload_and_zero_padded_partition_match")
        self.assertFalse(report["runtime_identity"]["same_boot_readback_proven"])
        self.assertFalse(report["runtime_identity"]["same_boot_handoff_or_exclusivity_proven"])

    def test_different_lengths_truncation_and_padding_errors_are_distinguished(self):
        truncated = self.candidate[:5000]
        short_result = compare.compare_backup_to_candidate(self.candidate, truncated, 16384)
        self.assertTrue(short_result["truncated_before_payload_end"])
        self.assertFalse(short_result["payload_exact_match"])
        self.assertEqual(short_result["status"], "truncated_before_payload_end")

        exact_payload = compare.compare_backup_to_candidate(
            self.candidate, self.candidate, 16384)
        self.assertTrue(exact_payload["payload_exact_match"])
        self.assertFalse(exact_payload["padded_4k_prefix_match"])
        self.assertTrue(exact_payload["truncated_before_4k_padding_end"])
        self.assertEqual(exact_payload["status"], "payload_match_only")

        bad_padding = bytearray(self.full)
        bad_padding[len(self.candidate) + 16] = 1
        bad_pad = compare.compare_backup_to_candidate(self.candidate, bytes(bad_padding), 16384)
        self.assertTrue(bad_pad["payload_exact_match"])
        self.assertFalse(bad_pad["padded_4k_prefix_match"])
        self.assertEqual(bad_pad["first_mismatch_offset"], len(self.candidate) + 16)
        self.assertEqual(bad_pad["status"], "payload_match_only")

        bad_tail = bytearray(self.full)
        bad_tail[self.full_size - 1] = 1
        tail = compare.compare_backup_to_candidate(self.candidate, bytes(bad_tail), 16384)
        self.assertTrue(tail["payload_exact_match"])
        self.assertTrue(tail["padded_4k_prefix_match"])
        self.assertFalse(tail["zero_padded_full_partition_match"])
        self.assertEqual(tail["first_mismatch_offset"], self.full_size - 1)
        self.assertEqual(tail["status"], "payload_and_4k_prefix_match_tail_differs")

    def test_corruption_or_uuid_only_never_produces_a_payload_match(self):
        corrupted = bytearray(self.full)
        corrupted[100] ^= 0x01
        result = compare.compare_backup_to_candidate(self.candidate, bytes(corrupted), self.full_size)
        self.assertFalse(result["payload_exact_match"])
        self.assertFalse(result["zero_padded_full_partition_match"])
        self.assertEqual(result["first_mismatch_offset"], 100)
        self.assertEqual(result["status"], "payload_mismatch")

        report = compare.analyze({"candidate-a": self.candidate}, bytes(corrupted),
                                 expected_partition_bytes=self.full_size)
        self.assertEqual(report["content_status"], "no_candidate_payload_match")

    def test_primary_and_backup_relationships(self):
        other = sample_candidate()[:-1] + b"\x00"
        identical = compare.analyze({"candidate-a": self.candidate}, self.full, self.full,
                                    expected_partition_bytes=self.full_size)
        self.assertEqual(identical["primary_backup_relation"], "primary_backup_identical")
        self.assertEqual(identical["content_status"], "single_candidate_payload_match")

        changed_tail = bytearray(self.full)
        changed_tail[-1] = 7
        tail = compare.analyze({"candidate-a": self.candidate}, self.full, bytes(changed_tail),
                               expected_partition_bytes=self.full_size)
        self.assertEqual(tail["primary_backup_relation"],
                         "same_candidate_payload_but_tail_or_full_bytes_differ")
        self.assertFalse(tail["primary_backup"]["same_bytes"])
        self.assertTrue(tail["primary_backup"]["same_candidate_match_sets"])

        mixed = compare.analyze(
            {"candidate-a": self.candidate, "candidate-b": other},
            self.full,
            compare.pad_to_4k(other) + b"\0" * (self.full_size - len(compare.pad_to_4k(other))),
            expected_partition_bytes=self.full_size)
        self.assertEqual(mixed["primary_backup_relation"],
                         "primary_backup_mismatch_or_truncated")
        self.assertEqual(mixed["content_status"], "mixed_or_inconsistent_candidate_payload_match")

        no_backup = compare.analyze({"candidate-a": self.candidate}, self.full, None,
                                    expected_partition_bytes=self.full_size)
        self.assertEqual(no_backup["primary_backup_relation"], "backup_not_supplied")
        self.assertFalse(no_backup["primary_backup"]["available"])

    def test_r2_37_whole_partition_match_requires_exact_expected_length(self):
        expected = 524288
        base_padded = self.padded
        for length in (237568, 524287, 524289):
            with self.subTest(length=length):
                if length < len(base_padded):
                    sample = base_padded[:length]
                else:
                    sample = base_padded + b"\x00" * (length - len(base_padded))
                result = compare.compare_backup_to_candidate(
                    self.candidate, sample, expected)
                self.assertTrue(result["payload_exact_match"])
                self.assertTrue(result["padded_4k_prefix_match"])
                self.assertFalse(result["expected_partition_bytes_match"])
                self.assertFalse(result["zero_padded_full_partition_match"])
                self.assertEqual(result["status"],
                                 "payload_and_4k_prefix_match_length_mismatch")
                report = compare.analyze({"candidate-a": self.candidate}, sample,
                                         expected_partition_bytes=expected)
                self.assertEqual(
                    report["partitions"]["rpm"]["zero_padded_full_partition_matches"], [])

        exact = base_padded + b"\x00" * (expected - len(base_padded))
        result = compare.compare_backup_to_candidate(self.candidate, exact, expected)
        self.assertTrue(result["expected_partition_bytes_match"])
        self.assertTrue(result["zero_padded_full_partition_match"])
        self.assertEqual(result["status"], "payload_and_zero_padded_partition_match")

    def test_r2_37_primary_only_match_never_claims_matching_backup_prefix(self):
        full = self.full
        truncated = full[:len(self.candidate) // 2]
        report = compare.analyze({"candidate-a": self.candidate}, full, truncated,
                                 expected_partition_bytes=self.full_size)
        self.assertEqual(report["partitions"]["rpm"]["payload_matches"], ["candidate-a"])
        self.assertEqual(report["partitions"]["rpmbak"]["payload_matches"], [])
        self.assertEqual(report["content_status"],
                         "mixed_or_inconsistent_candidate_payload_match")
        self.assertEqual(report["primary_backup_relation"],
                         "primary_backup_mismatch_or_truncated")
        self.assertNotIn("same_candidate", report["primary_backup_relation"])

        mismatched = bytearray(full)
        mismatched[100] ^= 1
        report = compare.analyze({"candidate-a": self.candidate}, full,
                                 bytes(mismatched),
                                 expected_partition_bytes=self.full_size)
        self.assertEqual(report["primary_backup_relation"],
                         "primary_backup_mismatch_or_truncated")
        self.assertFalse(report["primary_backup"]["same_candidate_match_sets"])

    def test_r2_37_missing_authorized_backup_is_explicitly_unknown(self):
        report = compare.analyze({"candidate-a": self.candidate}, None, None,
                                 expected_partition_bytes=self.full_size)
        self.assertEqual(report["content_status"], "unknown_no_authorized_backup")
        self.assertEqual(report["primary_backup_relation"],
                         "unknown_no_authorized_backup")
        self.assertEqual(report["partitions"], {})
        self.assertFalse(report["primary_backup"]["available"])
        self.assertEqual(report["runtime_identity"]["current_running_rpm"], "unknown")

    def test_real_candidates_metadata_and_padded_hash_if_assets_present(self):
        workspace = ROOT.parent
        ops_path = workspace / "img/a7-boot-handoff-20261228/extracted-boot/rpm.mbn"
        if not ops_path.is_file():
            self.skipTest("local OPS rpm.mbn candidate is unavailable")
        import zipfile
        ota_zip = next(workspace.glob("*/OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip"), None)
        if ota_zip is None:
            self.skipTest("local OTA archive is unavailable")
        ops = ops_path.read_bytes()
        with zipfile.ZipFile(ota_zip) as archive:
            ota = archive.read("firmware-update/rpm.mbn")
        self.assertEqual(compare.sha256_bytes(ops),
                         "3d4a3ba923abdededda71375a3ae3a272ec4e06a4c63ac0a54c83bfdd59cf044")
        self.assertEqual(compare.sha256_bytes(ota),
                         "97500e52a29c2f438f6880afdea2519e0f18bd5530790e22a2eb7fe400f11bdb")
        self.assertEqual(compare.sha256_bytes(compare.pad_to_4k(ops)),
                         "09c60b27cd91d91e4fc1b55c394b4cc7dcd7e43367bc3cbabe842cee89229553")
        ops_meta = compare.extract_metadata(ops)
        ota_meta = compare.extract_metadata(ota)
        self.assertEqual(ops_meta["OEM_IMAGE_UUID_STRING"]["value"],
                         "Q_SENTINEL_{A2663CE5-C09D-4D7A-B288-5100461EEFB0}_20200908_0002")
        self.assertEqual(ota_meta["OEM_IMAGE_UUID_STRING"]["value"],
                         "Q_SENTINEL_{2D31DAEC-4CE6-4D79-81B5-C8042F053F9F}_20201203_0314")
        self.assertEqual(ops_meta["OEM_IMAGE_UUID_STRING"]["offset"], 0x90040)
        self.assertEqual(ota_meta["OEM_IMAGE_UUID_STRING"]["offset"], 0x90040)


if __name__ == "__main__":
    unittest.main()
