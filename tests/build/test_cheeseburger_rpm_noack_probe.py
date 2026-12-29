import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_android_kernel_baseline_audit as baseline_audit  # noqa: E402
import cheeseburger_rpm_noack_probe as probe  # noqa: E402

CAPTURE = ROOT.parent / "img" / "b3e-rpm-trace-20261229"
BASELINE_EVIDENCE = ROOT / "tools/rpm-trace-probe/kernel-baseline-audit.json"
PATCH = ROOT / "tools/rpm-trace-probe/lineage-9932c9e3-passive-trace.patch"
LINEAGE = ROOT.parent / (
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-"
    "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
)


def stats_text(blocks=8, dropped=0, overrun=0, commit_overrun=0):
    parts = []
    for _ in range(blocks):
        parts.append(
            f"entries: 1\noverrun: {overrun}\ncommit overrun: {commit_overrun}\n"
            "bytes: 64\noldest event ts:  1.000000\nnow ts:  2.000000\n"
            f"dropped events: {dropped}\nread events: 0\n"
        )
    return "".join(parts)


def meta(**overrides):
    data = {
        "boot_id": "a" * 64,
        "trace_clock": "global",
        "window": [9.0, 12.0],
        "expected_cpus": 8,
        "stats_present": True,
        "stats_parse_ok": True,
        "stats_cpu_blocks": 8,
        "stats_lost_events": 0,
        "stats_overrun": False,
        "evidence_class": "synthetic_fixture",
        "kernel_identity_matched": False,
    }
    data.update(overrides)
    return data


def ev(kind, ts, msg_id=7, **fields):
    item = {"kind": kind, "ts": ts, "msg_id": msg_id,
            "event": "rpm_smd_" + {
                "wait_add": "wait_add",
                "send_result": "send_result",
                "ack_process": "ack_process",
                "glink_filtered": "glink_rx_filtered",
                "wait_return": "wait_return",
            }[kind]}
    item.update(fields)
    return item


def success_events(err=0, ack_first=False):
    wait = ev("wait_add", 10.0, delete_on_ack=True, rc=0)
    send = ev("send_result", 10.2, msg_size=56, ret=56, set=0,
              noirq=False, noack=True)
    ack = ev("ack_process", 10.1, err=err, had_entry=True, matched=True,
             delete_on_ack=True, deleted=True)
    return [wait, ack, send] if ack_first else [wait, send, ack]


class RpmNoackProbeParserTests(unittest.TestCase):
    def test_trace_text_parser_reads_all_new_fields(self):
        text = "\n".join([
            "bluetooth-11 [2] .... 10.000000: rpm_smd_wait_add: msg_id:7 delete_on_ack:1 rc:0",
            "bluetooth-11 [2] .... 10.100000: rpm_smd_send_result: msg_id:7 msg_size:56 ret:56 set:0 noirq:0 noack:1",
            "bluetooth-11 [3] .... 10.125000: rpm_smd_ack_process: msg_id:7 err:0 had_entry:1 matched:1 delete_on_ack:1 deleted:1",
            "bluetooth-11 [3] .... 10.150000: rpm_smd_glink_rx_filtered: msg_id:8 err:0",
            "bluetooth-11 [3] .... 10.175000: rpm_smd_wait_return: msg_id:9 rc:0 path:4 noirq:0",
        ])
        events = probe.parse_trace_text(text)
        by_event = {e["event"]: e for e in events}
        self.assertEqual(by_event["rpm_smd_wait_add"]["kind"], "wait_add")
        self.assertTrue(by_event["rpm_smd_wait_add"]["delete_on_ack"])
        self.assertEqual(by_event["rpm_smd_send_result"]["msg_size"], 56)
        self.assertTrue(by_event["rpm_smd_send_result"]["noack"])
        self.assertTrue(by_event["rpm_smd_ack_process"]["matched"])
        self.assertTrue(by_event["rpm_smd_ack_process"]["deleted"])
        self.assertEqual(by_event["rpm_smd_glink_rx_filtered"]["msg_id"], 8)
        self.assertEqual(by_event["rpm_smd_wait_return"]["path"], 4)

    def test_fast_ack_before_send_result_is_structural_success_only(self):
        result = probe.classify(success_events(0, ack_first=True), [7], meta())
        tx = result["transactions"][0]
        self.assertEqual(tx["classification"], "no_wait_ack_success")
        self.assertTrue(tx["proven_by_probe"])
        self.assertFalse(tx["runtime_eligible"])
        self.assertTrue(result["synthetic_fixture_only"])
        self.assertEqual(result["runtime_eligible_count"], 0)

    def test_real_capture_class_requires_identity_match(self):
        result = probe.classify(success_events(), [7], meta(
            evidence_class="captured_probe", kernel_identity_matched=True))
        self.assertEqual(result["transactions"][0]["classification"],
                         "no_wait_ack_success")
        self.assertTrue(result["transactions"][0]["runtime_eligible"])

    def test_nack_is_failure_not_success(self):
        result = probe.classify(success_events(-22), [7], meta())
        tx = result["transactions"][0]
        self.assertEqual(tx["classification"], "no_wait_ack_failure")
        self.assertIn("rpm-errno:-22", tx["notes"])
        self.assertNotIn("no_wait_ack_success", tx["classification"])

    def test_missing_ack_is_not_observed_not_no_ack(self):
        events = success_events()[:2]
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "ack_not_observed_in_window")
        self.assertFalse(tx["proven_by_probe"])

    def test_glink_filtered_and_wait_add_failure_are_distinct(self):
        events = [
            ev("wait_add", 10.0, delete_on_ack=True, rc=-12),
            ev("glink_filtered", 10.1, err=0),
        ]
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"],
                         "glink_filtered_after_wait_add_failure")
        self.assertFalse(tx["proven_by_probe"])

    def test_unmatched_and_incomplete_delete_do_not_upgrade(self):
        events = success_events()
        events[2]["matched"] = False
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "ack_unmatched_no_waiter")
        self.assertFalse(tx["proven_by_probe"])

        events = success_events()
        events[2]["deleted"] = False
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "delete_not_confirmed")
        self.assertFalse(tx["proven_by_probe"])

    def test_stats_parser_requires_complete_nonempty_blocks(self):
        empty = probe.parse_stats_text("", expected_blocks=8)
        self.assertFalse(empty["present"])
        self.assertFalse(empty["parse_ok"])
        self.assertFalse(empty["complete"])

        good = probe.parse_stats_text(stats_text(), expected_blocks=8)
        self.assertTrue(good["present"])
        self.assertTrue(good["parse_ok"])
        self.assertTrue(good["complete"])
        self.assertEqual(good["blocks"], 8)

        partial = probe.parse_stats_text(stats_text(blocks=7), expected_blocks=8)
        self.assertTrue(partial["parse_ok"])
        self.assertFalse(partial["complete"])
        self.assertEqual(partial["blocks"], 7)

        malformed = probe.parse_stats_text(stats_text() + "junk\n", expected_blocks=8)
        self.assertFalse(malformed["parse_ok"])
        self.assertFalse(malformed["complete"])

    def test_capture_integrity_requires_complete_cpu_stats(self):
        cases = [
            (meta(stats_present=False, stats_parse_ok=False,
                  stats_cpu_blocks=0, stats_lost_events=None, stats_overrun=None),
             "missing-cpu-stats"),
            (meta(stats_present=True, stats_parse_ok=False), "unparsed-or-empty-cpu-stats"),
            (meta(stats_cpu_blocks=7), "incomplete-cpu-stats"),
            (meta(stats_lost_events=1), "nonzero-lost-events"),
            (meta(stats_overrun=1), "trace-overrun"),
            (meta(stats_lost_events=1, declared_lost_events=0),
             "nonzero-lost-events"),
        ]
        for metadata, expected_reason in cases:
            with self.subTest(reason=expected_reason):
                result = probe.classify(success_events(), [7], metadata)
                tx = result["transactions"][0]
                self.assertFalse(result["capture_integrity"]["ok"])
                self.assertEqual(tx["classification"], "capture_incomplete")
                self.assertIn(expected_reason, tx["capture_reasons"])
                self.assertFalse(tx["runtime_eligible"])

    def test_capture_integrity_and_same_boot_are_gating(self):
        result = probe.classify(success_events(), [7], meta(stats_lost_events=1))
        self.assertEqual(result["transactions"][0]["classification"],
                         "capture_incomplete")
        self.assertIn("nonzero-lost-events",
                      result["transactions"][0]["capture_reasons"])

        events = success_events()
        events[0]["boot_id"] = "b" * 64
        result = probe.classify(events, [7], meta())
        self.assertEqual(result["transactions"][0]["classification"],
                         "capture_incomplete")
        self.assertIn("cross-boot-event",
                      result["transactions"][0]["capture_reasons"])

        result = probe.classify(success_events(), [7], meta(trace_clock="local"))
        self.assertEqual(result["transactions"][0]["classification"],
                         "capture_incomplete")
        self.assertIn("incomparable-trace-clock",
                      result["transactions"][0]["capture_reasons"])

        events = success_events() + [ev("glink_filtered", 12.5, err=0)]
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"],
                         "probe_event_outside_capture_window")
        self.assertFalse(tx["proven_by_probe"])

    def test_duplicate_probe_events_are_ambiguous(self):
        events = success_events()
        events.append(dict(events[-1]))
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"],
                         "ambiguous_duplicate_probe_events")
        self.assertFalse(tx["proven_by_probe"])

    def test_wait_ack_requires_matching_return_path_and_rc(self):
        events = [
            ev("wait_add", 10.0, delete_on_ack=False, rc=0),
            ev("send_result", 10.05, msg_size=56, ret=56, set=0,
               noirq=False, noack=False),
            ev("ack_process", 10.1, err=0, had_entry=True, matched=True,
               delete_on_ack=False, deleted=False),
            ev("wait_return", 10.2, wait_rc=0, path=4, noirq=False),
        ]
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "wait_ack_success")
        self.assertTrue(tx["proven_by_probe"])

        events[-1]["wait_rc"] = -5
        tx = probe.classify(events, [7], meta())["transactions"][0]
        self.assertEqual(tx["classification"], "wait_return_mismatch")
        self.assertFalse(tx["proven_by_probe"])

    def test_cli_missing_or_bad_stats_never_overrides_raw_evidence(self):
        trace = "\n".join([
            "bluetooth-11 [2] .... 10.000000: rpm_smd_wait_add: msg_id:7 delete_on_ack:1 rc:0",
            "bluetooth-11 [2] .... 10.100000: rpm_smd_send_result: msg_id:7 msg_size:56 ret:56 set:0 noirq:0 noack:1",
            "bluetooth-11 [3] .... 10.125000: rpm_smd_ack_process: msg_id:7 err:0 had_entry:1 matched:1 delete_on_ack:1 deleted:1",
        ]) + "\n"
        with tempfile.TemporaryDirectory(prefix="rpm-noack-cli-") as td:
            root = Path(td)
            trace_path = root / "trace.txt"
            config_path = root / "config.txt"
            trace_path.write_text(trace, encoding="utf-8")
            config_path.write_text("[global] local counter uptime\n", encoding="utf-8")
            script = ROOT / "scripts/cheeseburger_rpm_noack_probe.py"
            base = [
                sys.executable, str(script), "--trace", str(trace_path),
                "--config", str(config_path), "--boot-id", "a" * 64,
                "--window", "9", "12", "--evidence-class", "captured_probe",
                "--kernel-identity-matched",
            ]

            def run(extra):
                proc = subprocess.run(base + extra, capture_output=True, text=True,
                                      timeout=30)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return json.loads(proc.stdout)

            missing = run([])
            self.assertFalse(missing["capture_integrity"]["ok"])
            self.assertIn("missing-cpu-stats", missing["capture_integrity"]["reasons"])
            self.assertEqual(missing["runtime_eligible_count"], 0)

            empty_path = root / "empty_stats.txt"
            empty_path.write_text("  \n", encoding="utf-8")
            empty = run(["--stats", str(empty_path)])
            self.assertFalse(empty["capture_integrity"]["ok"])
            self.assertIn("unparsed-or-empty-cpu-stats",
                          empty["capture_integrity"]["reasons"])
            self.assertEqual(empty["runtime_eligible_count"], 0)

            partial_path = root / "partial_stats.txt"
            partial_path.write_text(stats_text(blocks=7), encoding="utf-8")
            partial = run(["--stats", str(partial_path)])
            self.assertFalse(partial["capture_integrity"]["ok"])
            self.assertIn("incomplete-cpu-stats",
                          partial["capture_integrity"]["reasons"])
            self.assertEqual(partial["runtime_eligible_count"], 0)

            malformed_path = root / "malformed_stats.txt"
            malformed_path.write_text("entries: 1\n", encoding="utf-8")
            malformed = run(["--stats", str(malformed_path)])
            self.assertFalse(malformed["capture_integrity"]["ok"])
            self.assertIn("unparsed-or-empty-cpu-stats",
                          malformed["capture_integrity"]["reasons"])
            self.assertEqual(malformed["runtime_eligible_count"], 0)

            bad_path = root / "bad_stats.txt"
            bad_path.write_text(stats_text(blocks=8, dropped=1), encoding="utf-8")
            bad = run(["--stats", str(bad_path), "--lost-events", "0"])
            self.assertFalse(bad["capture_integrity"]["ok"])
            self.assertIn("nonzero-lost-events",
                          bad["capture_integrity"]["reasons"])
            self.assertIn("declared-lost-events-does-not-match-stats",
                          bad["capture_integrity"]["reasons"])
            self.assertEqual(bad["runtime_eligible_count"], 0)

            overrun_path = root / "overrun_stats.txt"
            overrun_path.write_text(stats_text(blocks=8, overrun=1), encoding="utf-8")
            overrun = run(["--stats", str(overrun_path), "--lost-events", "0"])
            self.assertFalse(overrun["capture_integrity"]["ok"])
            self.assertIn("trace-overrun", overrun["capture_integrity"]["reasons"])
            self.assertEqual(overrun["runtime_eligible_count"], 0)

            good_path = root / "good_stats.txt"
            good_path.write_text(stats_text(), encoding="utf-8")
            good = subprocess.run(
                [sys.executable, str(script), "--trace", str(trace_path),
                 "--stats", str(good_path), "--config", str(config_path),
                 "--boot-id", "a" * 64, "--window", "9", "12",
                 "--evidence-class", "synthetic_fixture"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(good.returncode, 0, good.stderr)
            good_json = json.loads(good.stdout)
            self.assertTrue(good_json["capture_integrity"]["ok"])
            self.assertEqual(good_json["outcome_counts"],
                             {"no_wait_ack_success": 1})
            self.assertEqual(good_json["runtime_eligible_count"], 0)
            self.assertTrue(good_json["synthetic_fixture_only"])

    def test_legacy_capture_never_upgrades(self):
        if not CAPTURE.is_dir():
            self.skipTest("legacy captured trace not present")
        result = probe.audit_legacy_capture(CAPTURE)
        self.assertEqual(result["transaction_count"], 31)
        self.assertEqual(result["legacy_capture"]["new_probe_event_count"], 0)
        self.assertEqual(result["legacy_capture"]["upgraded_transaction_count"], 0)
        self.assertEqual(result["outcome_counts"],
                         {"legacy_capture_lacks_probe_fields": 31})
        self.assertEqual(result["runtime_eligible_count"], 0)
        self.assertFalse(result["kernel_identity_matched"])


class RpmNoackProbeArtifactTests(unittest.TestCase):
    def test_patch_has_required_events_and_obeys_guard_placement(self):
        text = PATCH.read_text(encoding="utf-8")
        for token in (
            "rpm_smd_wait_add", "rpm_smd_send_result",
            "rpm_smd_ack_process", "rpm_smd_glink_rx_filtered",
            "rpm_smd_wait_return", "wait_rc", "send_ret",
            "delete_on_ack", "deleted", "had_entry",
        ):
            self.assertIn(token, text)
        # All TRACE_EVENT definitions must be inside the header guard.
        trace_hunk = text.split("--- a/drivers/soc/qcom/rpm-smd.c", 1)[0]
        self.assertLess(trace_hunk.rfind("TRACE_EVENT("),
                        trace_hunk.rfind("#endif"))

    @unittest.skipUnless(LINEAGE.is_dir(), "Lineage reference tree not present")
    def test_patch_applies_to_reference_tree_in_temp_copy(self):
        with tempfile.TemporaryDirectory(prefix="rpm-trace-patch-") as td:
            root = Path(td)
            for rel in ("include/trace/events/trace_rpm_smd.h",
                        "drivers/soc/qcom/rpm-smd.c"):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(LINEAGE / rel, dst)
            r = subprocess.run(["git", "apply", "--check", str(PATCH)],
                               cwd=root, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_committed_baseline_evidence_is_quarantined(self):
        data = json.loads(BASELINE_EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(data["current_baseline"]["kernel_identity"], "unknown")
        self.assertFalse(data["current_baseline"]["same_version_source_proven"])
        self.assertEqual(data["current_baseline"]["lineage_9932c9e3_role"],
                         "reference_only")
        self.assertIsNone(data["capture_b3e"]["linux_version_observed"])
        self.assertFalse(data["capture_b3e"]["same_boot_kernel_identity_proven"])
        ops = data["local_candidates"]["ops_200908_boot_candidate"]
        self.assertIn("4.4.205-perf+", ops["linux_version"])
        self.assertEqual(ops["identity_status"], "parsed_candidate_not_same_boot")
        self.assertTrue(ops["extraction"]["padded_hash_matches_package_metadata"])
        self.assertFalse(ops["extraction"]["raw_hash_matches_package_metadata"])
        self.assertEqual(ops["extraction"]["actual_bytes_read"], 22345000)
        self.assertEqual(ops["hash_scopes"]["ops_boot_exact_bytes"]["length_bytes"],
                         22345000)
        self.assertEqual(ops["hash_scopes"]["ops_boot_exact_bytes"]["sha256"],
                         "283ceff4f02a8acc1e31b19d5f63da00df23d46e99d0fd382472fe60d78b7019")
        self.assertEqual(ops["hash_scopes"]["ops_boot_4k_padded"]["sha256"],
                         "b41bc7f41ebe9807ceaeae72225c9db0d3008a9767dcb67697a73e4247c0aad0")
        self.assertEqual(ops["hash_scopes"]["whole_boot_partition"]["length_bytes"],
                         67108864)
        self.assertIsNone(ops["hash_scopes"]["whole_boot_partition"]["sha256"])
        self.assertEqual(ops["device_comparison_contract"]["length_bytes"], 22345000)
        self.assertEqual(ops["config_flags"]["CONFIG_KPROBES"], "n")
        self.assertEqual(ops["config_flags"]["CONFIG_BPF_SYSCALL"], "n")
        self.assertEqual(ops["config_flags"]["CONFIG_TRACING"], "y")
        for command in data["minimal_readonly_acquisition_when_authorised"]:
            if command.startswith("adb shell"):
                self.assertTrue(command.startswith("adb shell '"),
                                "PowerShell-unsafe adb command: " + command)
                self.assertIn("'", command[11:], command)
        self.assertEqual(
            data["local_candidates"]["historical_ramoops"]["linux_version"].split()[2],
            "4.4.153-blu_spark-CUSTOM",
        )
        official = data["official_q10_source_reference"]
        self.assertEqual(official["commit"],
                         "2103804389449d228b7b1080b99ccdbab7148668")
        self.assertEqual(official["makefile_version"], "4.4.205")
        self.assertEqual(
            official["file_hashes"]["drivers/soc/qcom/rpm-smd.c"],
            "2dd8fd79e80c438ff1bea41d2211afdb5211426090c63cb85d1d7f1ae2f2c2ef",
        )
        self.assertIn("drivers/soc/qcom/rpm-smd.c",
                      official["target_files_equal_to_local_reference"])
        self.assertEqual(
            official["file_hashes"]["drivers/misc/bootloader_log.c"],
            "5dbcb4c80066cf890604dfd0cdec603c70300e775a5007b673a42ef6509095cf",
        )
        handoff = data["same_boot_handoff_candidates"]["proc_bootloader_log"]
        self.assertEqual(handoff["interface"], "/proc/bootloader_log")
        self.assertTrue(handoff["same_boot"])
        self.assertEqual(handoff["content_verifies_ap_fifo_handoff"], "unknown")
        self.assertFalse(data["probe_build_judgment"]["build_now"])
        self.assertEqual(data["probe_build_judgment"]["technical_value"],
                         "high_prepared_for_next_compile_review")
        self.assertTrue(data["probe_build_judgment"]["ready_for_next_compile_review"])

    def test_boot_parse_failures_are_unknown_without_empty_digest(self):
        empty = baseline_audit.parse_boot_image(b"")
        self.assertEqual(empty["identity_status"], "unknown")
        self.assertIsNone(empty["sha256_raw"])
        self.assertIsNone(empty["sha256_4k_padded"])

        header = bytearray(4096 + 1)
        header[:8] = b"ANDROID!"
        # kernel_size=1, ramdisk_size=0, page_size=4096, valid boot magic,
        # but the one-byte kernel is not gzip.
        import struct
        struct.pack_into("<10I", header, 8, 1, 32768, 0, 0, 0, 0, 0, 4096, 0, 0)
        bad = baseline_audit.parse_boot_image(bytes(header))
        self.assertEqual(bad["identity_status"], "unknown")
        self.assertIn("kernel-gzip-error", bad["parse_error"])
        self.assertNotIn("kernel_raw_sha256", bad)

    def test_ops_short_read_and_unreadable_are_unknown(self):
        settings_xml = (
            "<settings><program filename='boot.img' FileOffsetInSrc='0' "
            "SizeInByteInSrc='16' Sha256='00' SECTOR_SIZE_IN_BYTES='4096' "
            "num_partition_sectors='4'/></settings>"
        )
        with tempfile.TemporaryDirectory(prefix="rpm-ops-short-") as td:
            root = Path(td)
            settings = root / "settings.xml"
            settings.write_text(settings_xml, encoding="utf-8")
            short_ops = root / "short.ops"
            short_ops.write_bytes(b"short")
            short = baseline_audit.find_ops_boot(settings, short_ops)
            self.assertEqual(short["identity_status"], "unknown")
            self.assertFalse(short["read_ok"])
            self.assertNotIn("sha256_raw", short)

            missing = baseline_audit.find_ops_boot(settings, root / "missing.ops")
            self.assertEqual(missing["identity_status"], "unknown")
            self.assertFalse(missing["read_ok"])
            self.assertIn("read_error", missing)

    def test_current_android_metadata_keeps_builds_and_boots_separate(self):
        data = json.loads((ROOT / "tools/rpm-trace-probe/android-metadata-20261229.json").read_text(
            encoding="utf-8"))
        boot = data["capture_boot"]
        self.assertEqual(boot["boot_id_sha256_start"], boot["boot_id_sha256_end"])
        self.assertTrue(boot["same_boot_id"])
        kernel = data["running_kernel"]
        self.assertEqual(kernel["kernel_release"], "4.4.205-perf+")
        self.assertTrue(kernel["matches_201203_ota_boot_linux_version"])
        self.assertFalse(kernel["matches_200908_ops_boot_linux_version"])
        self.assertTrue(kernel["config_raw_sha256_matches_ops_200908"])
        self.assertTrue(kernel["config_raw_sha256_matches_ota_201203"])
        self.assertFalse(data["judgments"]["historical_b3e"]["same_boot_as_current"])
        self.assertEqual(
            data["unreadable_or_permission_denied"]["boot_partition_exact_22345000"]["status"],
            "unknown-permission-denied",
        )
        self.assertIn("Permission denied",
                      data["unreadable_or_permission_denied"]["proc_bootloader_log"])
        self.assertFalse(data["judgments"]["probe_build_decision"]["build_now"])

        modules = json.loads((ROOT / "tools/rpm-trace-probe/vendor-module-audit-20261229.json")
                             .read_text(encoding="utf-8"))
        self.assertEqual(len(modules["modules"]), 3)
        for module in modules["modules"]:
            self.assertEqual(module["vermagic"],
                             "4.4.205-perf+ SMP preempt mod_unload modversions aarch64")
            self.assertTrue(module["signed"])
            self.assertTrue(module["modversions_section_present"])
            self.assertGreater(module["modversions_entry_count_64b"], 0)
        self.assertFalse(modules["verification"]["cryptographic_signature_verified_against_built_kernel"])

        prep = json.loads((ROOT / "tools/rpm-trace-probe/official-q10-build-prep-20261229.json")
                          .read_text(encoding="utf-8"))
        self.assertEqual(prep["official_source"]["commit"],
                         "2103804389449d228b7b1080b99ccdbab7148668")
        self.assertTrue(prep["official_source"]["passive_trace_patch_applies"])
        self.assertEqual(prep["toolchain"]["commit"],
                         "5e030eafe024784a73cdf47e6936ac0dbfc763dc")
        self.assertTrue(prep["toolchain"]["compiler_version_verified_in_wsl"])
        self.assertTrue(prep["toolchain"]["trivial_aarch64_compile_verified"])
        self.assertTrue(prep["build_judgment"]["ready_for_next_compile_review"])
        self.assertFalse(prep["build_judgment"]["build_now"])

    def test_offline_kernel_build_and_module_crc_audit(self):
        data = json.loads((ROOT / "tools/rpm-trace-probe/offline-kernel-build-audit-20261229.json")
                          .read_text(encoding="utf-8"))
        self.assertTrue(data["probe_build"]["tracepoints_present_in_linked_vmlinux"])
        self.assertEqual(set(data["probe_build"]["tracepoints_present_in_rpm_smd_object"]),
                         {"rpm_smd_wait_add", "rpm_smd_send_result",
                          "rpm_smd_ack_process", "rpm_smd_glink_rx_filtered",
                          "rpm_smd_wait_return"})
        self.assertEqual(data["baseline_build"]["module_symvers_sha256"],
                         data["probe_build"]["module_symvers_sha256"])
        for group in ("200908_ops_vendor_modules", "201203_ota_vendor_modules"):
            for row in data["module_crc_compatibility"][group].values():
                self.assertEqual(row["crc_matched"], row["entries"])
                self.assertEqual(row["mismatched"], 0)
                self.assertEqual(row["missing"], 0)
        self.assertFalse(data["signature_trust"]["vendor_modules_trusted_by_default_in_rebuilt_kernel"])
        self.assertFalse(data["judgment"]["ready_for_image_packaging"])
        ota = json.loads((ROOT / "tools/rpm-trace-probe/ota-201203-vendor-module-audit-20261229.json")
                         .read_text(encoding="utf-8"))
        self.assertEqual(len(ota["modules"]), 3)
        for row in ota["modules"].values():
            self.assertEqual(row["crc_mismatched"], 0)
            self.assertEqual(row["crc_missing"], 0)
            self.assertEqual(row["sig_key"], "F5:0A:C7:D6:9A:8E:68:B0")

    def test_wlan_bt_dependency_audit(self):
        data = json.loads((ROOT / "tools/rpm-trace-probe/wlan-bt-dependency-audit-20261229.json")
                          .read_text(encoding="utf-8"))
        cfg = data["config_flags"]["from_device_config"]
        self.assertEqual(cfg["CONFIG_MSM_BT_POWER"], "y")
        self.assertEqual(cfg["CONFIG_RFKILL"], "y")
        self.assertEqual(cfg["CONFIG_SERIAL_MSM_HS"], "y")
        self.assertEqual(cfg["CONFIG_MSM_RPM_SMD"], "y")
        self.assertEqual(cfg["CONFIG_REGULATOR_RPM_SMD"], "y")
        self.assertEqual(cfg["CONFIG_MSM_GLINK"], "y")
        self.assertEqual(cfg["CONFIG_CNSS"], "not_set")
        self.assertEqual(cfg["CONFIG_ICNSS"], "y")
        self.assertEqual(cfg["CONFIG_WIL6210"], "m")
        self.assertEqual(cfg["CONFIG_MSM_11AD"], "m")
        self.assertEqual(cfg["CONFIG_MODULE_SIG_FORCE"], "y")
        self.assertEqual(cfg["CONFIG_MODVERSIONS"], "y")
        bt = data["bt_kernel_dependency"]
        self.assertEqual(bt["probe_vmlinux_symbols_absent"], ["cnss_get_platform_cap"])
        self.assertFalse(bt["cnss_get_platform_cap_branch"]["compiled_in"])
        self.assertEqual(bt["bluetooth_power_object_cnss_or_icnss_references"],
                         "none (nm -u of build-q10-probe/drivers/bluetooth/bluetooth-power.o: no cnss/icnss symbols)")
        comp = data["boot_reference_comparison"]
        self.assertTrue(comp["comparison"]["ramdisk_identical"])
        self.assertTrue(comp["comparison"]["embedded_dtb_identical"])
        self.assertTrue(comp["comparison"]["cmdline_identical"])
        self.assertTrue(comp["comparison"]["kernel_differs"])
        self.assertEqual(comp["200908_ops_boot"]["bytes"], 22345000)
        self.assertEqual(comp["201203_ota_boot"]["bytes"], 22340904)
        self.assertNotEqual(comp["200908_ops_boot"]["sha256_raw"], comp["201203_ota_boot"]["sha256_raw"])
        cert = data["certificate_trust"]
        self.assertNotEqual(cert["rebuilt_baseline"]["cert_sha256"],
                            cert["rebuilt_probe"]["cert_sha256"])
        self.assertTrue(cert["stock_200908"]["verifies_200908_qca_cld3_wlan_ko_pkcs7_signature"])
        self.assertTrue(cert["stock_201203"]["verifies_201203_qca_cld3_wlan_ko_pkcs7_signature"])
        self.assertTrue(cert["rebuilt_probe"]["embedded_in_vmlinux_occurrences"] >= 1)
        self.assertEqual(cert["rebuilt_probe"]["baseline_cert_occurrences_in_probe_vmlinux"], 0)
        build = json.loads((ROOT / "tools/rpm-trace-probe/offline-kernel-build-audit-20261229.json")
                           .read_text(encoding="utf-8"))
        self.assertEqual(build["signature_trust"]["probe_rebuild_cert_sha256"],
                         cert["rebuilt_probe"]["cert_sha256"])
        self.assertNotEqual(build["signature_trust"]["baseline_rebuild_cert_sha256"],
                            cert["rebuilt_probe"]["cert_sha256"])
        shared = " ".join(data["shared_resources"]["impact_on_warm_off_on_off_baseline"]).lower()
        self.assertIn("icnss", shared)
        self.assertIn("b3e", shared)
        corr = data["b3e_capture_correlation"]
        self.assertFalse(corr["capture"]["same_boot_as_current"])
        self.assertEqual(corr["capture"]["dropped_events"], 0)
        self.assertGreater(len(corr["blocked_or_missing"]), 0)
        self.assertGreater(len(corr["next_minimal_actions"]), 0)

    def test_baseline_audit_reproduces_when_external_inputs_present(self):
        ops = ROOT.parent / baseline_audit.OPS_200908_REL
        settings = ROOT.parent / baseline_audit.SETTINGS_200908_REL
        if not ops.is_file() or not settings.is_file() or not CAPTURE.is_dir():
            self.skipTest("external Windows/offline kernel artifacts not present")
        actual = baseline_audit.audit(ROOT.parent)
        expected = json.loads(BASELINE_EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(actual["current_baseline"],
                         expected["current_baseline"])
        self.assertEqual(actual["capture_b3e"], expected["capture_b3e"])
        self.assertEqual(actual["official_q10_source_reference"],
                         expected["official_q10_source_reference"])
        self.assertEqual(actual["probe_build_judgment"],
                         expected["probe_build_judgment"])
        self.assertEqual(actual["same_boot_handoff_candidates"],
                         expected["same_boot_handoff_candidates"])
        self.assertEqual(
            actual["local_candidates"]["ops_200908_boot_candidate"]["sha256_4k_padded"],
            expected["local_candidates"]["ops_200908_boot_candidate"]["sha256_4k_padded"],
        )


if __name__ == "__main__":
    unittest.main()
