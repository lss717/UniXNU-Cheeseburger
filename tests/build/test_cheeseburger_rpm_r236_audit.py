from pathlib import Path
import importlib.util
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r236_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r236_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def _assets_present() -> bool:
    return all((WORKSPACE / rel).is_file() for rel in (
        audit.OPS_RPM_REL,
        audit.Q10_SOCINFO_REL,
        audit.Q10_SMEM_REL,
        audit.NPA_DXE_REL,
    )) and any(WORKSPACE.glob(audit.OTA_GLOB))


@unittest.skipUnless(_assets_present(), "local R2.36 evidence inputs are unavailable")
class RpmR236AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.build_report(WORKSPACE, ROOT)

    def test_candidates_share_version_but_have_distinct_rpm_uuids(self):
        candidates = self.report["candidate_identity"]["candidates"]
        ops = candidates["ops_200908"]
        ota = candidates["ota_201203"]
        self.assertEqual(ops["metadata"]["QC_IMAGE_VERSION_STRING"]["value"],
                         "RPM.BF.1.7-00128")
        self.assertEqual(ota["metadata"]["QC_IMAGE_VERSION_STRING"]["value"],
                         "RPM.BF.1.7-00128")
        self.assertEqual(ops["metadata"]["OEM_IMAGE_UUID_STRING"]["value"],
                         "Q_SENTINEL_{A2663CE5-C09D-4D7A-B288-5100461EEFB0}_20200908_0002")
        self.assertEqual(ota["metadata"]["OEM_IMAGE_UUID_STRING"]["value"],
                         "Q_SENTINEL_{2D31DAEC-4CE6-4D79-81B5-C8042F053F9F}_20201203_0314")
        self.assertEqual(ops["metadata"]["OEM_IMAGE_UUID_STRING"]["relative_address"], 0x90040)
        self.assertEqual(ota["metadata"]["OEM_IMAGE_UUID_STRING"]["relative_address"], 0x90040)
        self.assertTrue(self.report["candidate_identity"]["different_oem_image_uuid_string"])
        self.assertEqual(ops["sha256"],
                         "3d4a3ba923abdededda71375a3ae3a272ec4e06a4c63ac0a54c83bfdd59cf044")
        self.assertEqual(ota["sha256"],
                         "97500e52a29c2f438f6880afdea2519e0f18bd5530790e22a2eb7fe400f11bdb")

    def test_existing_records_and_device_identity_do_not_resolve_live_rpm(self):
        records = self.report["existing_device_records"]
        self.assertEqual(records["record_scan"]["hit_count"], 0)
        self.assertFalse(records["same_boot_rpm_or_rpmbak_body_present"])
        self.assertEqual(records["boot_read_status"], "unknown-permission-denied")
        self.assertTrue(records["running_kernel_matches_ota_201203"])
        self.assertIn("no RPM body/UUID readback", records["conclusion"])

    def test_smem_socinfo_exposes_only_fixed_three_field_views(self):
        smem = self.report["smem_socinfo"]
        self.assertEqual(smem["table"]["blocks"], 32)
        self.assertEqual(smem["table"]["block_bytes"], 128)
        self.assertEqual(smem["table"]["total_bytes"], 4096)
        self.assertEqual(smem["table"]["apps_partition_index"], 10)
        self.assertEqual(smem["table"]["current_image_default"], 0)
        self.assertFalse(smem["table"]["current_image_default_is_apps"])
        self.assertEqual([(field["name"], field["offset"], field["max_bytes"])
                          for field in smem["fields"]],
                         [("CRM", 0, 75), ("Variant", 75, 20), ("Version", 95, 33)])
        self.assertTrue(smem["fixed_fields_are_same_three_strings"])
        self.assertEqual(smem["full_uuid_string_length"], 85)
        self.assertFalse(smem["full_labeled_uuid_fits_one_field"])
        self.assertFalse(smem["direct_oem_uuid_export_proven"])

    def test_npa_mq_counts_are_internal_but_not_a_public_observation_interface(self):
        npa = self.report["npa_dxe"]
        self.assertEqual(npa["result"], "verified_match")
        self.assertEqual(npa["image"]["sha256"],
                         "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5")
        mq = npa["mq_model"]
        self.assertTrue(mq["internal_counts_exist"])
        self.assertFalse(mq["fixed_public_count_interface_exists"])
        self.assertFalse(mq["stable_non_heap_pending_counter_exists"])
        self.assertFalse(mq["published_protocol_getter_found"])
        self.assertIn("list+0x04", mq["list_count_field"])
        self.assertIn("not a pending-message total", mq["waiter_activity_counter_role"])
        self.assertFalse(npa["callback_evidence"]["npa_wait_or_drain_in_callback"])
        self.assertIn("global AP FIFO exclusion", npa["callback_evidence"]["what_counts_cannot_show"])

    def test_two_independent_callbacks_are_modeled_without_a_drain_timestamp(self):
        model = self.report["callback_model"]
        self.assertEqual(model["static_expected_invocation_order"],
                         "NpaDxe 0x1548 before GlinkDxe 0x4c18")
        self.assertEqual(model["runtime_order"], "unknown")
        self.assertTrue(model["same_event_group"]["same"])
        partial = model["partial_order"]
        self.assertIn("npa_close_call", partial["npa_chain"])
        self.assertIn("npa_close_return", partial["npa_chain"])
        self.assertIn("glink_zero_index_scan", partial["glink_chain"])
        self.assertFalse(partial["npa_drain_is_timestamp"])
        self.assertFalse(partial["last_access_is_implied"])
        self.assertIn("requires same-boot observation", partial["cross_edge"])

    def test_all_gates_remain_closed_and_next_action_is_specific(self):
        for name, value in self.report["gates"].items():
            self.assertFalse(value, name)
        next_action = self.report["next_action"]
        self.assertIn("cheeseburger_rpm_partition_compare.py",
                      next_action["most_actionable_offline"])
        self.assertIn("candidate bytes", next_action["expected_new_information"])
        self.assertIn("no RPM remote PC producer", next_action["reason_not_remote_pc_request"])


if __name__ == "__main__":
    unittest.main()