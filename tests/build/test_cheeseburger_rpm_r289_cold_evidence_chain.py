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


def make_adt(cold: bytes, stop: bytes):
    chosen = adt_node("chosen", [
        ("qcom,rpm-handoff-version", struct.pack("<I", 3)),
        ("qcom,rpm-transport-cold-handoff", cold),
        ("qcom,usb-firmware-stop", stop),
    ])
    return adt_node("root", [], [chosen])


def synthetic_inputs(nonce="0123456789abcdef",
                     com_boot_id=34565293,
                     cold=None, stop=None):
    cold = make_cold() if cold is None else cold
    stop = make_usb_stop() if stop is None else stop
    rebs = {
        "synthetic_marker": True,
        "capture_integrity": {
            "boot_ids": [com_boot_id],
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
    adt = make_adt(cold, stop)
    envelope = {
        "schema": 1,
        "synthetic": True,
        "boot_nonce": nonce,
        "com_boot_id": com_boot_id,
        "adt_sha256": sha(adt),
        "cold_record_sha256": sha(cold),
        "usb_stop_sha256": sha(stop),
        "firmware_sha256": dict(CHAIN.EXPECTED_FIRMWARE),
    }
    audit = {"evidence": {"main_fd": {
        "glink_pe_sha256": CHAIN.EXPECTED_FIRMWARE["glink_sha256"],
        "npa_pe_sha256": CHAIN.EXPECTED_FIRMWARE["npa_sha256"],
        "usbconfig_pe_sha256": CHAIN.EXPECTED_FIRMWARE["usbconfig_sha256"],
    }}}
    return rebs, desc, adt, envelope, audit


class RpmR289EvidenceChainTests(unittest.TestCase):
    def test_synthetic_positive_is_logic_only(self):
        rebs, desc, adt, envelope, audit = synthetic_inputs()
        with tempfile.TemporaryDirectory(prefix="r289-chain-") as td:
            adt_path = Path(td) / "adt.bin"
            adt_path.write_bytes(adt)
            report = CHAIN.evaluate(rebs, desc, adt_path=adt_path,
                                    envelope=envelope, firmware_audit=audit)
        v = report["verdict"]
        self.assertTrue(v["local_chain_logic_complete"], v)
        self.assertTrue(v["simulation_only"])
        self.assertFalse(v["hardware_evidence_ready"])
        self.assertFalse(v["remote_cleanup_proven"])
        self.assertFalse(v["global_exclusion_proven"])
        self.assertFalse(v["r3_authorized"])
        self.assertEqual(report["binding"]["boot_nonce_matches_rebs"], True)
        self.assertEqual(report["binding"]["boot_nonce_matches_desc"], True)
        self.assertEqual(report["binding"]["com_boot_id_matches_capture"], True)
        self.assertEqual(report["npa_evidence"]["permanent_blockers"], [
            "GLOBAL_EXCLUSION_UNOBSERVED", "LAST_ACCESS_UNOBSERVED",
            "RPM_REMOTE_UNOBSERVED"])
        self.assertFalse(report["npa_evidence"]["npa_global_stop_proven"])

    def test_negative_cases_reject(self):
        cases = []
        rebs, desc, adt, envelope, audit = synthetic_inputs()
        env_bad_nonce = dict(envelope, boot_nonce="ffffffffffffffff")
        cases.append(("boot_nonce", rebs, desc, adt, env_bad_nonce, audit,
                      "binding_boot_nonce_mismatch"))
        env_bad_com = dict(envelope, com_boot_id=1)
        cases.append(("com_boot_id", rebs, desc, adt, env_bad_com, audit,
                      "binding_com_boot_id_mismatch"))
        bad_stop = bytearray(make_usb_stop())
        struct.pack_into("<Q", bad_stop, 48, 1)  # grants != 0
        adt_bad_stop = make_adt(make_cold(), bytes(bad_stop))
        env_bad_stop = dict(envelope, adt_sha256=sha(adt_bad_stop),
                            usb_stop_sha256=sha(bytes(bad_stop)))
        cases.append(("usb_stop", rebs, desc, adt_bad_stop, env_bad_stop, audit,
                      "usb_firmware_stop_invalid"))
        bad_cold = bytearray(make_cold())
        struct.pack_into("<I", bad_cold, 8, 3)  # flags != 7
        adt_bad_cold = make_adt(bytes(bad_cold), make_usb_stop())
        env_bad_cold = dict(envelope, adt_sha256=sha(adt_bad_cold),
                            cold_record_sha256=sha(bytes(bad_cold)))
        cases.append(("cold_record", rebs, desc, adt_bad_cold, env_bad_cold,
                      audit, "cold_record_invalid"))

        for name, r, d, adt_bytes, env, fw, expected in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory(prefix="r289-neg-") as td:
                adt_path = Path(td) / "adt.bin"
                adt_path.write_bytes(adt_bytes)
                report = CHAIN.evaluate(r, d, adt_path=adt_path,
                                        envelope=env, firmware_audit=fw)
                self.assertFalse(report["verdict"]["local_chain_logic_complete"])
                self.assertIn(expected, report["verdict"]["blockers"])

    def test_cold_and_usb_parser_boundaries(self):
        self.assertTrue(CHAIN.parse_cold_record(make_cold())["valid"])
        self.assertFalse(CHAIN.parse_cold_record(make_cold()[:-1])["valid"])
        self.assertTrue(CHAIN.parse_usb_stop(make_usb_stop())["valid"])
        self.assertFalse(CHAIN.parse_usb_stop(make_usb_stop()[:-1])["valid"])
        bad = bytearray(make_usb_stop())
        struct.pack_into("<Q", bad, 48, 2)
        self.assertFalse(CHAIN.parse_usb_stop(bytes(bad))["valid"])

    def test_historical_r264_replay_is_incomplete_but_local_only(self):
        run = ROOT.parent / "img/ab-runs/r264-session-lease-20261231"
        audit = ROOT.parent / "img/ab-runs/r283-ios-sagit-audit-20270101/r283-ios-sagit-audit.json"
        inputs = [run / "r264-capture-strict.json", run / "r264-desc-parse.json",
                  run / "r264.adt", audit]
        if not all(p.is_file() for p in inputs):
            self.skipTest("local R2.64 historical inputs absent")
        report = CHAIN.evaluate(
            json.loads((run / "r264-capture-strict.json").read_text(encoding="utf-8")),
            json.loads((run / "r264-desc-parse.json").read_text(encoding="utf-8")),
            adt_path=run / "r264.adt",
            firmware_audit=json.loads(audit.read_text(encoding="utf-8")),
        )
        v = report["verdict"]
        self.assertFalse(v["hardware_evidence_ready"])
        self.assertFalse(v["local_chain_logic_complete"])
        self.assertTrue(v["local_fence_observed"])
        self.assertFalse(v["remote_cleanup_proven"])
        self.assertFalse(v["global_exclusion_proven"])
        for blocker in ("strict_capture_not_ready", "cold_record_missing",
                        "usb_firmware_stop_missing",
                        "cold_boot_binding_envelope_missing"):
            self.assertIn(blocker, v["blockers"])
        self.assertTrue(report["boot_identity"]["rebs_desc_nonce_match"])
        self.assertEqual(report["boot_identity"]["com_boot_id"], 34565293)
        self.assertEqual(report["boot_identity"]["rebs_nonce"], "9f329ae61a37580b")
        self.assertEqual(report["npa_evidence"]["pre_counts"], [0, 0, 0, 50])
        self.assertEqual(report["npa_evidence"]["post_counts"], [0, 0, 0, 50])
        self.assertTrue(report["npa_evidence"]["local_empty_observed"])
        self.assertEqual(report["xnu_review"]["outcome"], "stable")


if __name__ == "__main__":
    unittest.main()
