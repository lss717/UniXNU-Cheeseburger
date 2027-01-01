from pathlib import Path
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from unixnu.devicetree import node as adt_node  # noqa: E402

SCRIPT = ROOT / "scripts/cheeseburger_rpm_r289_cold_evidence_chain.py"
SPEC = importlib.util.spec_from_file_location("r289_chain_test_module", SCRIPT)
CHAIN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHAIN)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sample(nonce: str):
    return {
        "valid": True, "tx_valid": True, "rx_valid": True,
        "tx_stable": True, "rx_stable": True, "local_ops": 0,
        "tx_read": 0, "tx_write": 0, "rx_read": 0, "rx_write": 0,
        "tx_read2": 0, "tx_write2": 0, "rx_read2": 0, "rx_write2": 0,
        "nonce": nonce, "tx_offset": 0x200, "tx_bytes": 0x6f8,
        "rx_offset": 0x900, "rx_bytes": 0x6f8,
    }


def make_cold():
    return struct.pack("<10I", 1, 40, 7, 0x7000, 0x200, 0x6f8,
                       0x900, 0x6f8, 2, 0)


def make_usb_stop():
    return struct.pack("<4I2Q4I2Q", 1, 64, 7, 1,
                       0x0a800000, 0xcd00, 5, 4, 3, 0, 0, 0)


def make_adt(cold: bytes, stop: bytes, *,
             version_bytes: bytes | None = None,
             place_in_chosen: bool = False,
             duplicate_node: bool = False,
             duplicate_prop: bool = False):
    version = struct.pack("<I", 3) if version_bytes is None else version_bytes
    cold_props = [("qcom,rpm-transport-cold-handoff", cold)]
    if duplicate_prop:
        cold_props.append(("qcom,rpm-transport-cold-handoff", cold))
    rpm_props = [("qcom,rpm-handoff-version", version), *cold_props]
    if place_in_chosen:
        chosen = adt_node("chosen", [
            ("qcom,rpm-handoff-version", version),
            ("qcom,rpm-transport-cold-handoff", cold),
            ("qcom,usb-firmware-stop", stop),
        ])
        return adt_node("root", [], [adt_node("soc", [], []), chosen])
    rpm_nodes = [adt_node("power-controller@778000", rpm_props)]
    if duplicate_node:
        rpm_nodes.append(adt_node("power-controller@778000", rpm_props))
    chosen = adt_node("chosen", [("qcom,usb-firmware-stop", stop)])
    soc = adt_node("soc", [], rpm_nodes)
    return adt_node("root", [], [soc, chosen])


CAPTURE_HASHES = {
    "capture_jsonl_sha256": "1" * 64,
    "raw_frames_sha256": "2" * 64,
    "events_jsonl_sha256": "3" * 64,
}


def synthetic_inputs(nonce="0123456789abcdef",
                     com_boot_id=34565293,
                     cold=None, stop=None,
                     adt_bytes: bytes | None = None):
    cold = make_cold() if cold is None else cold
    stop = make_usb_stop() if stop is None else stop
    adt = make_adt(cold, stop) if adt_bytes is None else adt_bytes
    rebs = {
        "synthetic_marker": True,
        "capture_integrity": {
            "boot_ids": [com_boot_id],
            "source_sha256": "0" * 64,
            "capture_source_ok": True,
            "capture_session_ok": True,
            "capture_lossless_during_capture": True,
            "dropped_bytes_initial": 0,
            "dropped_bytes_final": 0,
        },
        "strict_acceptance": {"ready": True, "reasons": []},
        "blocks": [{
            "status": {"decoded": 1, "nonce_hex": nonce},
            "record_integrity_valid": True,
            "identity_valid": True,
            "capture_complete": True,
            "status_clean": True,
            "allocation_verified": True,
            "callback_order": "npa_before_glink",
            "npa_counts": {
                "observed": True, "pre_snapshot_valid": True,
                "post_snapshot_valid": True, "context_stable": True,
                "counts_comparable": True, "pre": [0, 0, 0, 50],
                "post": [0, 0, 0, 50], "waiter": 0,
            },
            "blockers": {
                "names": ["RPM_REMOTE_UNOBSERVED", "LAST_ACCESS_UNOBSERVED",
                          "GLOBAL_EXCLUSION_UNOBSERVED"],
            },
        }],
    }
    desc = {
        "synthetic_marker": True,
        "diagnosis_complete": True,
        "outcome": "stable",
        "stationary_proves_exclusivity": False,
        "predecessor_exit_proven": False,
        "ap_fifo_global_exclusion_proven": False,
        "r3_authorized": False,
        "samples": {phase: sample(nonce) for phase in (
            "postebs", "first", "prelocal")},
    }
    envelope = {
        "schema": 1,
        "synthetic": True,
        "boot_nonce": nonce,
        "com_boot_id": com_boot_id,
        "adt_sha256": sha(adt),
        "cold_record_sha256": sha(cold),
        "usb_stop_sha256": sha(stop),
        "firmware_sha256": dict(CHAIN.EXPECTED_FIRMWARE),
        **CAPTURE_HASHES,
    }
    audit = {"evidence": {"main_fd": {
        "glink_pe_sha256": CHAIN.EXPECTED_FIRMWARE["glink_sha256"],
        "npa_pe_sha256": CHAIN.EXPECTED_FIRMWARE["npa_sha256"],
        "usbconfig_pe_sha256": CHAIN.EXPECTED_FIRMWARE["usbconfig_sha256"],
    }}}
    capture_verification = {
        "provided": True,
        "verified_from_files": False,
        "strict_ready": True,
        "raw_frames_verified": True,
        "events_sidecar_ok": True,
        "single_boot": True,
        "reconnect_observed": False,
        "capture_source_sha256": "0" * 64,
        "boot_ids": [com_boot_id],
        "files": {
            "capture_jsonl": {"present": True, "sha256": CAPTURE_HASHES["capture_jsonl_sha256"]},
            "raw_frames": {"present": True, "sha256": CAPTURE_HASHES["raw_frames_sha256"]},
            "events_jsonl": {"present": True, "sha256": CAPTURE_HASHES["events_jsonl_sha256"]},
        },
    }
    return rebs, desc, adt, envelope, audit, capture_verification


def run_eval(rebs, desc, adt_bytes, envelope=None, audit=None, cv=None,
             *, cold_bytes=None, usb_stop_bytes=None):
    with tempfile.TemporaryDirectory(prefix="r289-chain-") as td:
        adt_path = Path(td) / "adt.bin"
        adt_path.write_bytes(adt_bytes)
        return CHAIN.evaluate(
            rebs, desc, adt_path=adt_path, envelope=envelope,
            firmware_audit=audit, cold_bytes=cold_bytes,
            usb_stop_bytes=usb_stop_bytes, capture_verification=cv)


class RpmR289EvidenceChainTests(unittest.TestCase):
    def test_synthetic_positive_is_logic_only(self):
        rebs, desc, adt, envelope, audit, cv = synthetic_inputs()
        report = run_eval(rebs, desc, adt, envelope, audit, cv)
        v = report["verdict"]
        self.assertTrue(v["local_chain_logic_complete"], v)
        self.assertTrue(v["simulation_only"])
        self.assertFalse(v["raw_capture_provenance_verified"])
        self.assertFalse(v["hardware_evidence_ready"])
        self.assertFalse(v["remote_cleanup_proven"])
        self.assertFalse(v["global_exclusion_proven"])
        self.assertFalse(v["r3_authorized"])
        self.assertEqual(report["inputs"]["adt_layout"]["rpm_nodes"],
                         ["/root/soc/power-controller@778000"])
        self.assertTrue(report["inputs"]["rpm_handoff_version"]["valid"])
        self.assertEqual(report["inputs"]["rpm_handoff_version"]["little_endian"], 3)
        self.assertEqual(report["binding"]["boot_nonce_matches_rebs"], True)
        self.assertEqual(report["binding"]["boot_nonce_matches_desc"], True)
        self.assertEqual(report["binding"]["com_boot_id_matches_capture"], True)
        self.assertEqual(report["npa_evidence"]["permanent_blockers"], [
            "GLOBAL_EXCLUSION_UNOBSERVED", "LAST_ACCESS_UNOBSERVED",
            "RPM_REMOTE_UNOBSERVED"])
        self.assertFalse(report["npa_evidence"]["npa_global_stop_proven"])

    def test_removing_synthetic_flag_alone_does_not_make_hardware_ready(self):
        rebs, desc, adt, envelope, audit, cv = synthetic_inputs()
        rebs = json.loads(json.dumps(rebs))
        desc = json.loads(json.dumps(desc))
        rebs.pop("synthetic_marker", None)
        desc.pop("synthetic_marker", None)
        envelope = dict(envelope, synthetic=False)
        report = run_eval(rebs, desc, adt, envelope, audit, cv)
        v = report["verdict"]
        self.assertFalse(v["simulation_only"])
        self.assertTrue(v["local_chain_logic_complete"], v)
        self.assertFalse(v["raw_capture_provenance_verified"])
        self.assertFalse(v["hardware_evidence_ready"])
        self.assertIn("raw_capture_verification_missing", v["blockers"])

    def test_reference_layout_rejections(self):
        rebs, desc, adt, envelope, audit, cv = synthetic_inputs()

        # Version 3 is little-endian in the final ADT; big-endian is a fixture
        # format mismatch even though DTS source cells start big-endian.
        adt_be = make_adt(make_cold(), make_usb_stop(),
                          version_bytes=struct.pack(">I", 3))
        report = run_eval(rebs, desc, adt_be, envelope, audit, cv)
        self.assertIn("rpm_handoff_version_not_3", report["verdict"]["blockers"])
        self.assertIn("rpm_handoff_version_wrong_endian",
                      report["verdict"]["contradictions"])

        # Properties must be at the sagit reference path: version/cold under
        # power-controller@778000, USB stop under chosen.  Putting all in
        # chosen is the old R2.89 bug and must not pass.
        adt_wrong = make_adt(make_cold(), make_usb_stop(), place_in_chosen=True)
        report = run_eval(rebs, desc, adt_wrong, envelope, audit, cv)
        for blocker in ("rpm_handoff_node_missing", "rpm_handoff_version_missing",
                        "cold_record_missing",
                        "property_wrong_node:qcom,rpm-handoff-version",
                        "property_wrong_node:qcom,rpm-transport-cold-handoff"):
            self.assertIn(blocker, report["verdict"]["blockers"])

        adt_dup_node = make_adt(make_cold(), make_usb_stop(), duplicate_node=True)
        report = run_eval(rebs, desc, adt_dup_node, envelope, audit, cv)
        self.assertIn("rpm_handoff_node_duplicate", report["verdict"]["blockers"])

        adt_dup_prop = make_adt(make_cold(), make_usb_stop(), duplicate_prop=True)
        report = run_eval(rebs, desc, adt_dup_prop, envelope, audit, cv)
        self.assertIn("adt_duplicate_target_property", report["verdict"]["blockers"])
        self.assertTrue(any(x.startswith("adt_duplicate_property:")
                            for x in report["verdict"]["contradictions"]))

        # Empty preallocated slots are invalid, not valid records.
        empty_adt = make_adt(b"\0" * 40, b"\0" * 64, version_bytes=b"\0" * 4)
        report = run_eval(rebs, desc, empty_adt, envelope, audit, cv)
        self.assertIn("cold_record_invalid", report["verdict"]["blockers"])
        self.assertIn("usb_firmware_stop_invalid", report["verdict"]["blockers"])
        self.assertIn("rpm_handoff_version_not_3", report["verdict"]["blockers"])
        self.assertTrue(report["cold_record"]["empty_slot"])
        self.assertTrue(report["usb_firmware_stop"]["empty_slot"])

    def test_external_file_conflict_and_missing(self):
        rebs, desc, adt, envelope, audit, cv = synthetic_inputs()
        different_cold = bytearray(make_cold())
        different_cold[36:40] = struct.pack("<I", 9)
        report = run_eval(rebs, desc, adt, envelope, audit, cv,
                          cold_bytes=bytes(different_cold))
        self.assertIn("cold_record_external_conflict", report["verdict"]["blockers"])
        self.assertFalse(report["verdict"]["local_chain_logic_complete"])

        # Extra external files are allowed only when byte-identical.
        same = run_eval(rebs, desc, adt, envelope, audit, cv,
                        cold_bytes=make_cold(), usb_stop_bytes=make_usb_stop())
        self.assertNotIn("cold_record_external_conflict",
                         same["verdict"]["blockers"])
        self.assertTrue(same["verdict"]["local_chain_logic_complete"])

        missing_adt = make_adt(make_cold(), make_usb_stop(),
                               version_bytes=b"")
        report = run_eval(rebs, desc, missing_adt, envelope, audit, cv)
        self.assertIn("rpm_handoff_version_invalid_length",
                      report["verdict"]["blockers"])

    def test_negative_binding_and_firmware_cases(self):
        rebs, desc, adt, envelope, audit, cv = synthetic_inputs()
        env_bad_nonce = dict(envelope, boot_nonce="ffffffffffffffff")
        report = run_eval(rebs, desc, adt, env_bad_nonce, audit, cv)
        self.assertIn("binding_boot_nonce_mismatch", report["verdict"]["blockers"])
        env_bad_com = dict(envelope, com_boot_id=1)
        report = run_eval(rebs, desc, adt, env_bad_com, audit, cv)
        self.assertIn("binding_com_boot_id_mismatch", report["verdict"]["blockers"])
        env_bad_hash = dict(envelope, raw_frames_sha256="f" * 64)
        report = run_eval(rebs, desc, adt, env_bad_hash, audit, cv)
        self.assertIn("binding_raw_frames_sha256_mismatch",
                      report["verdict"]["blockers"])

        bad_stop = bytearray(make_usb_stop())
        struct.pack_into("<Q", bad_stop, 48, 1)
        adt_bad_stop = make_adt(make_cold(), bytes(bad_stop))
        env_bad_stop = dict(envelope, adt_sha256=sha(adt_bad_stop),
                            usb_stop_sha256=sha(bytes(bad_stop)))
        report = run_eval(rebs, desc, adt_bad_stop, env_bad_stop, audit, cv)
        self.assertIn("usb_firmware_stop_invalid", report["verdict"]["blockers"])

    def test_cold_and_usb_parser_boundaries(self):
        self.assertTrue(CHAIN.parse_cold_record(make_cold())["valid"])
        self.assertFalse(CHAIN.parse_cold_record(make_cold()[:-1])["valid"])
        self.assertTrue(CHAIN.parse_usb_stop(make_usb_stop())["valid"])
        self.assertFalse(CHAIN.parse_usb_stop(make_usb_stop()[:-1])["valid"])
        bad = bytearray(make_usb_stop())
        struct.pack_into("<Q", bad, 48, 2)
        self.assertFalse(CHAIN.parse_usb_stop(bytes(bad))["valid"])

    def test_historical_r264_raw_replay_and_local_adt_path(self):
        run = ROOT.parent / "img/ab-runs/r264-session-lease-20261231"
        audit = ROOT.parent / "img/ab-runs/r283-ios-sagit-audit-20270101/r283-ios-sagit-audit.json"
        raw = run / "com.raw"
        jsonl = run / "com.txt.jsonl"
        events = run / "com.txt.events.jsonl"
        inputs = [raw, jsonl, events, run / "r264-desc-parse.json",
                  run / "r264.adt", audit]
        if not all(p.is_file() for p in inputs):
            self.skipTest("local R2.64 historical inputs absent")
        rebuilt, cv = CHAIN._capture_verification_from_files(jsonl, raw, events)
        report = CHAIN.evaluate(
            rebuilt,
            json.loads((run / "r264-desc-parse.json").read_text(encoding="utf-8")),
            adt_path=run / "r264.adt",
            firmware_audit=json.loads(audit.read_text(encoding="utf-8")),
            capture_verification=cv,
        )
        v = report["verdict"]
        self.assertFalse(v["hardware_evidence_ready"])
        self.assertFalse(v["local_chain_logic_complete"])
        self.assertTrue(v["local_fence_observed"])
        self.assertFalse(v["remote_cleanup_proven"])
        self.assertFalse(v["global_exclusion_proven"])
        self.assertFalse(report["capture_integrity"]["raw_capture_provenance_verified"])
        self.assertEqual(report["inputs"]["adt_layout"]["rpm_nodes"], [])
        for blocker in ("strict_capture_not_ready", "rpm_handoff_node_missing",
                        "rpm_handoff_version_missing", "cold_record_missing",
                        "usb_firmware_stop_missing",
                        "cold_boot_binding_envelope_missing"):
            self.assertIn(blocker, v["blockers"])
        self.assertFalse(cv["verified_from_files"])

        # The same old R2.64 COM raw stream was not independently verified:
        # raw-frame parsing failed exact-consumption and the strict gate stayed
        # false.  Local NPA/CB-RAD evidence is still local-only.
        self.assertFalse(cv["raw_frames_verified"])
        self.assertFalse(cv["strict_ready"])
        self.assertTrue(report["boot_identity"]["rebs_desc_nonce_match"])
        self.assertEqual(report["boot_identity"]["com_boot_id"], 34565293)
        self.assertEqual(report["boot_identity"]["rebs_nonce"], "9f329ae61a37580b")
        self.assertEqual(report["npa_evidence"]["pre_counts"], [0, 0, 0, 50])
        self.assertEqual(report["npa_evidence"]["post_counts"], [0, 0, 0, 50])
        self.assertTrue(report["npa_evidence"]["local_empty_observed"])
        self.assertEqual(report["xnu_review"]["outcome"], "stable")


if __name__ == "__main__":
    unittest.main()
