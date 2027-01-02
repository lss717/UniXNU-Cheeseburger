from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def compiler_command():
    env_cxx = os.environ.get("CXX")
    if env_cxx:
        command = shlex.split(env_cxx, posix=(os.name != "nt"))
        if command:
            base = Path(command[0]).name.lower()
            if base in {"zig", "zig.exe"} and len(command) == 1:
                command.append("c++")
            return command
    for name in ("zig", "clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            command = [found]
            if Path(found).name.lower() in {"zig", "zig.exe"}:
                command.append("c++")
            return command
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local.is_file():
        return [str(local), "c++"]
    return None


class RpmSessionArbiterTests(unittest.TestCase):
    def run_host_core(self, name):
        compiler = compiler_command()
        if not compiler:
            self.skipTest("no C++ compiler available")
        source = ROOT / "tests/macos" / f"cheeseburger_{name}.cpp"
        with tempfile.TemporaryDirectory(prefix="rpm-session-") as temp:
            output = Path(temp) / ("rpm-session.exe" if os.name == "nt" else "rpm-session")
            result = subprocess.run(
                compiler + [
                    "-std=c++17", "-Wall", "-Wextra", "-Werror",
                    "-I", str(ROOT / "drivers/CheeseburgerInput"),
                    str(source), "-o", str(output),
                ],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0,
                             msg=result.stdout + result.stderr)
            run = subprocess.run([str(output)], capture_output=True,
                                 text=True, timeout=30)
            self.assertEqual(run.returncode, 0,
                             msg=run.stdout + run.stderr)
            return run.stdout

    def test_shared_rpm_cores(self):
        for name in (
            "rpm_v0_core", "rpm_mx_core", "gpu_rpm_owner_core", "shared_rpm_owner_core",
            "rpm_rx_dispatch_core", "rpm_reply_reassembly_core", "rpm_ring_core",
            "rpm_owner_dispatch_core", "rpm_owner_session_core",
            "rpm_session_slot", "rpm_shared_entry_core",
            "rpm_production_port_core", "bt_rpm_boundary",
            "bt_rpm_shared_adapter",
        ):
            with self.subTest(core=name):
                self.run_host_core(name)

    def test_host_arbiter_and_native_w1_wiring(self):
        self.assertIn("rpm-session-arbiter: PASS", self.run_host_core("rpm_session_arbiter"))

        native = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
            encoding="utf-8")
        for token in (
            '#include "CheeseburgerRpmSessionArbiter.h"',
            '#include "CheeseburgerRpmSessionSlot.h"',
            "static rpmarbiter::RpmSessionArbiter gRpmSessionArbiter;",
            "static rpmarbiter::RpmSessionSlot gRpmSessionSlot(&gRpmSessionArbiter);",
            "gRpmSessionSlot.validFor(role)", "gRpmSessionSlot.ensure(role, &blocker)",
            "gRpmSessionSlot.releaseOwned(role)",
            "rpmarbiter::rpmSessionWrite(",
            "w1RpmSessionEnsure()", "w1RpmLeaseWrite",
            "rpmDiagProbe = probe >= 17 && probe <= 35",
            "w1RpmSessionEnsure()",
            "w1RpmSessionEnd();", "CB-RPMG role=w1 acquire=1",
            "w1RpmA2b24SessionEnsure()", "w1RpmA2b24SessionEnd()",
            "rpmarbiter::RpmSessionRole::Production",
            "w1RpmLeaseWrite(io->irq, 0, cb_smem::rpmIrqMask, io->role)",
        ):
            self.assertIn(token, native)
        # Exactly one arbiter and one slot; role calls go through the slot, not
        # through direct arbiter acquisition from Native.
        self.assertEqual(native.count("RpmSessionArbiter gRpmSessionArbiter"), 1)
        self.assertNotIn("w1RpmSessionLease", native)
        self.assertNotIn("acquireDiagnostic", native)
        self.assertNotIn("acquireProduction", native)
        # R2.65: the three external "unobserved" bits from RpmEbsCapture are
        # diagnostic only and must never be wired into production admission.
        gate_files = {
            "NativeCheeseburgerInput.cpp": native,
            "CheeseburgerRpmSessionArbiter.h": (
                ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionArbiter.h"
            ).read_text(encoding="utf-8"),
            "CheeseburgerRpmSessionSlot.h": (
                ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionSlot.h"
            ).read_text(encoding="utf-8"),
            "CheeseburgerRpmSharedEntryCore.h": (
                ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h"
            ).read_text(encoding="utf-8"),
            "CheeseburgerRpmOwnerSessionCore.h": (
                ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h"
            ).read_text(encoding="utf-8"),
            "CheeseburgerRpmProductionPortCore.h": (
                ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmProductionPortCore.h"
            ).read_text(encoding="utf-8"),
        }
        ebs_blockers = (
            "RPM_EBS_BLOCK_RPM_REMOTE_UNOBSERVED",
            "RPM_EBS_BLOCK_LAST_ACCESS_UNOBSERVED",
            "RPM_EBS_BLOCK_GLOBAL_EXCLUSION_UNOBSERVED",
        )
        for name, source in gate_files.items():
            for blocker in ebs_blockers:
                self.assertNotIn(blocker, source, f"{blocker} wired into {name}")
        capture = (
            ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h"
        ).read_text(encoding="utf-8")
        for blocker in ebs_blockers:
            self.assertIn(blocker, capture)
        self.assertIn("Assessment->RemoteResetProven = 0u;", capture)
        self.assertIn("Assessment->GlobalExclusionProven = 0u;", capture)

        # R2.64 shares one early descriptor lease across postebs -> first ->
        # prelocal.  The descriptor helper must not release it per phase; the
        # normal final path and each early/start-failure cleanup release once.
        self.assertEqual(native.count("w1RpmSessionEnd();"), 6)
        desc_start = native.index("static void w1RpmDescDiagPhase(")
        desc_end = native.index("static unsigned w1RpmTxAppend(", desc_start)
        desc_body = native[desc_start:desc_end]
        self.assertNotIn("w1RpmSessionEnd();", desc_body)
        self.assertNotIn("release_session", desc_body)
        self.assertIn("postebs -> first ->", desc_body)

        start = native.index("struct W1RpmRingIo")
        end = native.index("static bool w1MssClockOn", start)
        rpm_section = native[start:end]
        self.assertIsNone(re.search(r"writeMmio\((?:reg|irq),", rpm_section))
        self.assertIn("w1RpmLeaseWrite", rpm_section)
        self.assertIn("writeMmio(b, o, v)", native)
        self.assertNotIn("markDiagnosticRingTouched", native)
        self.assertIn("w1RpmSessionEnsure()", native)

        header = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionArbiter.h").read_text(
            encoding="utf-8")
        for token in (
            "ProductionBackendDisabled", "OwnerEvidenceMissing",
            "W1DiagnosticSelected", "W1RingTouched", "OtherReaderOrWriter",
            "owner_baseline_verified", "acquireDiagnostic", "acquireProduction",
            "markDiagnosticRingTouched", "advanceFlushEpoch",
        ):
            self.assertIn(token, header)

        slot = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionSlot.h").read_text(
            encoding="utf-8")
        for token in (
            "class RpmSessionSlot",
            "constexpr explicit RpmSessionSlot(RpmSessionArbiter *arbiter)",
            "ensure(RpmSessionRole requested",
            "validFor(RpmSessionRole requested)", "releaseOwned(RpmSessionRole requested)",
            "attemptedRoles", "rpmSessionWrite(", "markDiagnosticRingTouched",
            "RpmSessionArbiter *arbiter_", "RpmTransportLease lease_",
        ):
            self.assertIn(token, slot)
        for forbidden in ("IODeviceMemory", "IOMemoryMap", "readMmio", "writeMmio",
                          "fastboot", "subprocess"):
            self.assertNotIn(forbidden, slot)


    def test_shared_entry_core_contract(self):
        entry = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h").read_text(
            encoding="utf-8")
        for token in (
            "class RpmSharedEntry", "acquireProduction",
            "bindAuthorizedProduction", "bindAuthorizedHandshake",
            "enableProductionHandshakeOnly", "RpmSessionRole::Production", "ensureExclusive",
            "validForGrant", "releaseGrant", "sendVersionRequest",
            "SlotRefused", "QueueNotEmpty", "QueueInvalid", "QueueUnstable",
            "UnknownChannelData", "UnknownControl", "UnmatchedReply",
            "UnroutableChannel", "StaleLease", "ConsumerMismatch",
            "ConsumerPending", "ReplyPending", "abandon()", "release()",
            "ownsSession()", "writeGranted", "exclusiveGrant",
            "sessionIdentityMatches()", "cleanupOwned(",
            "bound_generation_", "bound_binding_", "bound_claim_serial_",
            "invalidateBindingWithoutIo", "SessionFaulted", "readGranted",
            "NoFrame",
        ):
            self.assertIn(token, entry)
        # The facade never clears/resets an index, never silently swallows
        # another channel's data, and never maps real MMIO.
        for forbidden in ("commitRxTail", "0x778204", "0x778900",
                          "resetForNewOwner", "readMmio", "writeMmio",
                          "IODeviceMemory", "IOMemoryMap", "fastboot",
                          "subprocess"):
            self.assertNotIn(forbidden, entry)
        native = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
            encoding="utf-8")
        for token in (
            '#include "CheeseburgerRpmSharedEntryCore.h"',
            '#include "CheeseburgerRpmProductionPortCore.h"',
            "static rpmshared::RpmSharedEntry gRpmSharedEntry(&gRpmSessionSlot",
            "gRpmSharedEntry.authorizeProduction(", "w1RpmA2b24SessionEnsure()",
            "gRpmSharedEntry.bindAuthorizedHandshake(",
            "rpmsharedport::RpmProductionHandshakeRunner runner(",
            "rpmsharedport::RpmProductionPort",
            "gRpmSharedEntry.abandon()", "gRpmSharedEntry.lastBlocker()",
            "state.port.writeRefused()", "state.port.irqRefused()",
            "state.port.uncertain()", "w1RpmA2b24BackendWrite",
            "w1RpmA2b24BackendRead", "state->port.ops()",
            "bindAuthorizedHandshake(state.ops, state.layout)",
        ):
            self.assertIn(token, native)

        # Native ordering: authorize before opening/mapping the port; bind
        # only after the port exists; release/abandon before unmapping.
        start = native.index("static void w1RpmA2b24HandshakeOnce()")
        end = native.index("void inputThread(", start)
        fn = native[start:end]
        self.assertLess(fn.index("w1RpmA2b24SessionEnsure()"),
                        fn.index("w1RpmA2b24PortOpen(&state)"))
        self.assertLess(fn.index("w1RpmA2b24PortOpen(&state)"),
                        fn.index("gRpmSharedEntry.bindAuthorizedHandshake("))
        self.assertNotIn("bindAuthorizedProduction(", fn)
        self.assertLess(fn.index("const bool clean = runner.finish();"),
                        fn.rindex("w1RpmA2b24PortClose(&state);"))
        self.assertLess(fn.index("(void)runner.finish();"),
                        fn.index("w1RpmA2b24PortClose(&state);",
                                 fn.index("(void)runner.finish();")))
        # W1 keeps its legacy path; no second owner/heartbeat is introduced.
        self.assertEqual(native.count("static rpmshared::RpmSharedEntry gRpmSharedEntry"),
                         1)
        self.assertIn("w1RpmLeaseWrite(io->irq, 0, cb_smem::rpmIrqMask, io->role)",
                      native)
        self.assertIn("io->write_refused = true;", native)

    def test_bt_rpm_boundary_stops_at_format_gap(self):
        source = (ROOT / "tests/macos/cheeseburger_bt_rpm_boundary.cpp").read_text(
            encoding="utf-8")
        for token in (
            "test_v0_encode_and_mx_policy_boundary",
            "test_b3e_warm_30_v0_frames_and_correlation",
            "test_bt_submit_gate_no_false_success",
            "test_b3e_negative_delivery_semantics",
            "build_v0_bt_request", "rpmV0RequestWordCount",
            "buildRpmV0GlinkRequest", "parseRpmV0Reply",
            "correlateRpmV0Reply", "RpmV0WireIdAllocator",
            "kFirstWireMessageId", "WCN_BT_B3D_RTYPE_SMPA",
            "WCN_BT_B3D_RTYPE_CLKA", "WCN_BT_B3D_KEY_PCCB",
            "isValidOwnerMxRequest", "RpmSharedBlocker::RequestInvalid",
            "BT_RPM_GATE_BUFFERED_SLEEP", "BT_RPM_GATE_FAILED",
            "WCN_BT_B3E_CELL_BUFFERED_SLEEP",
            "WCN_BT_B3E_ERR_ACK_CORRELATION",
            "WCN_BT_B3E_ERR_DELIVERY_FAILED",
            "WCN_BT_B3E_ERR_DELIVERY_UNKNOWN", "expected_mx[14]",
            "0x00716572u", "Independent W1/X reference shape",
            "Reconstructed host frame", "synthetic NACK shape",
        ):
            self.assertIn(token, source)
        # The generic encoder/decoder lives in the shared core, not test-local.
        for migrated in ("build_v0_glink_message", "struct V0AckResult",
                         "parse_v0_ack"):
            self.assertNotIn(migrated, source)
        # The device v0 selection evidence must stay documented in the test.
        for token in ("no reg property", "RPM_MSG_V0_FMT",
                      "0x31726576", "rpm_message_header_v0"):
            self.assertIn(token, source)

        v0 = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmV0Core.h").read_text(
            encoding="utf-8")
        for token in ("kRequestOverheadBytes = 20u",
                      "kFifoAlignmentBytes = 8u",
                      "kFirstWireMessageId = 2u",
                      "kMaxKvpValueBytes = 8u",
                      "buildRpmV0GlinkRequest", "parseRpmV0Reply",
                      "RpmV0WireIdAllocator", "reserveFresh",
                      "RpmV0WireLedger", "correlateRpmV0Reply"):
            self.assertIn(token, v0)
        for forbidden in ("0x61706d73u", "0x616f646cu", "0x62626f62u",
                          "0x616b6c63u", "WCN_BT_B3D", "isValidOwnerMxRequest"):
            self.assertNotIn(forbidden, v0)

        # The MX allowlist must stay rwmx/id0/single-KVP; no BT resource type
        # may be widened into it without a validated wire format.
        mx = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmMxCore.h").read_text(
            encoding="utf-8")
        for token in ("kMxResourceType = 0x786d7772u", "kMxResourceId = 0u",
                      "kRpmRequestWordCount = 14u", "kMxLevelKey", "kMxEnableKey",
                      "v0::buildRpmV0GlinkRequest", "v0::parseRpmV0Reply",
                      "v0::RpmV0WireIdAllocator"):
            self.assertIn(token, mx)
        for forbidden in ("0x61706d73u", "0x616f646cu", "0x62626f62u",
                          "0x616b6c63u", "WCN_BT_B3D"):
            self.assertNotIn(forbidden, mx)

        dispatch = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmOwnerDispatchCore.h").read_text(
            encoding="utf-8")
        shared = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h").read_text(
            encoding="utf-8")
        self.assertIn("isValidOwnerMxRequest(words, word_count)", dispatch)
        self.assertIn("!cheeseburger_rpm_v0::isValidWireMessageId(words[6])",
                      dispatch)
        self.assertIn("isValidOwnerMxRequest(", shared)
        self.assertIn("!cheeseburger_rpm_v0::isValidWireMessageId(message_id)",
                      shared)
        for token in ("claimWireMessageId(message_id)",
                      "correlateRpmV0Reply(", "pending_transaction_",
                      "next_local_request_id_", "nextWireMessageId()",
                      "submitV0WithPolicy", "submitWithValidator",
                      "isValidMxClientRequest", "NoWaitReplyIgnored",
                      "StaleNoWaitReplyIgnored", "NoWaitNackObserved",
                      "DuplicateReply", "StaleReply", "noWaitSubmits",
                      "lateNoWaitReplies", "staleNoWaitReplies",
                      "noWaitNacks", "RpmV0WireLedgerEntry",
                      "reserveWireGroup", "releaseWireGroup",
                      "activeWireTransactions", "reservedWireSlots",
                      "availableWireSlots", "WireLedgerFull",
                      "ReservationInvalid", "RpmV0ReservationBinding",
                      "currentReservationBinding"):
            self.assertIn(token, shared)
        session = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h").read_text(
            encoding="utf-8")
        for token in ("claimWireMessageId", "wire_ids_", "reserveFresh",
                      "nextWireMessageId()", "wire_ledger_",
                      "recordWireTransaction", "markWireReplySeen",
                      "reserveWireTransactions", "releaseWireReservation",
                      "releaseWireReservationsForOwner",
                      "releaseReservationsFromOlderClaims",
                      "no_wait_unanswered_current_"):
            self.assertIn(token, session)
        for forbidden in ("WCN_BT_B3D", "0x61706d73u", "0x616f646cu",
                          "0x62626f62u", "0x616b6c63u"):
            self.assertNotIn(forbidden, dispatch)
            self.assertNotIn(forbidden, shared)

        da = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmOwnerDispatchCore.h").read_text(
            encoding="utf-8")
        for token in ("submitWithValidator", "RpmOwnerFrameValidator",
                      "isValidOwnerMxRequest(words, word_count)"):
            self.assertIn(token, da)
        adapter_h = (ROOT / "tests/macos/WcnBtRpmSharedAdapter.h").read_text(
            encoding="utf-8")
        for token in ("validateB3eRequest", "encodeB3eRequest",
                      "submitV0WithPolicy", "plannedPeakExtraSlots",
                      "reserveSequence", "releaseSequence",
                      "wcn_shared_rail_model", "wcn_shared_check_bt_txn",
                      "wcn_shared_apply_bt_txn",
                      "WCN_SHARED_BLOCK_MODEL_MISSING", "SharedRailPolicy",
                      "TestControlUnprotected", "sharedSequenceAllowed",
                      "lastSharedBlocker",
                      "WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK",
                      "WCN_BT_B3E_DELIVERY_BUFFERED_SLEEP",
                      "WCN_BT_B3E_DELIVERY_ACKED",
                      "WCN_BT_B3E_DELIVERY_UNKNOWN",
                      "BtReadbackSource", "OwnerRuntimeCell",
                      "OtherConsumerAggregate", "LateReply",
                      "syncConfirmedBtActiveRail", "applyBtReadback"):
            self.assertIn(token, adapter_h)
        rails_h = (ROOT / "drivers/Bluetooth/wcn_bt_shared_rails.h").read_text(
            encoding="utf-8")
        for token in ("wcn_shared_validate_bt_txn", "wcn_shared_check_bt_txn",
                      "wcn_shared_apply_bt_txn", "wcn_shared_other_summary",
                      "WCN_SHARED_BLOCK_MODEL_MISSING",
                      "WCN_SHARED_BLOCK_KVP_COUNT",
                      "WCN_SHARED_BLOCK_DUPLICATE_FIELD",
                      "wcn_shared_check_bt_release"):
            self.assertIn(token, rails_h)
        adapter_test = (ROOT / "tests/macos/cheeseburger_bt_rpm_shared_adapter.cpp").read_text(
            encoding="utf-8")
        for token in ("test_bob_nowait_then_wait_and_late_ack",
                      "test_no_wait_normal_reply_before_next_operation",
                      "test_wait_nack_is_failed_not_delivered_to_other_consumer",
                      "test_no_wait_nack_while_wait_pending",
                      "test_irq_failure_is_unknown_and_no_wait_not_queued",
                      "test_full_30_active_plus_3_buffered_sleep_replay",
                      "test_capacity_admission_boundary_interleaving_and_retry",
                      "test_capacity_admission_survives_rebuild",
                      "test_shared_off_preserves_historical_b3e_frames",
                      "test_shared_held_or_unknown_blocks_release_zero_io",
                      "test_shared_bob_exclusive_and_nowait_not_off",
                      "test_shared_state_change_blocks_later_conflicting_frame",
                      "test_shared_state_change_blocks_acquire_rollback",
                      "test_shared_txn_validation_cross_field_count_and_roles",
                      "test_shared_ack_identity_verification",
                      "test_no_wait_release_readback_sync_and_reacquire",
                      "test_no_wait_readback_preserves_other_consumer_and_rejects_aggregate",
                      "test_late_no_wait_replies_never_auto_confirm_or_sync",
                      "WCN_BT_B3E_ERR_CONFIRMATION_SOURCE",
                      "WCN_BT_B3E_ERR_CONFIRMATION_STALE",
                      "NoWaitReplyIgnored", "NoWaitNackObserved",
                      "WCN_BT_B3E_ERR_DELIVERY_UNKNOWN",
                      "transactions == 33u", "buffered_sleep == 3u"):
            self.assertIn(token, adapter_test)
        shared_test = (ROOT / "tests/macos/cheeseburger_rpm_shared_entry_core.cpp").read_text(
            encoding="utf-8")
        for token in ("NoWaitReplyIgnored", "NoWaitNackObserved",
                      "DuplicateReply", "StaleNoWaitReplyIgnored"):
            self.assertIn(token, shared_test)

    def test_production_port_core_contract(self):
        port = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmProductionPortCore.h").read_text(
            encoding="utf-8")
        for token in (
            "class RpmProductionPort", "RpmProductionBackend",
            "class RpmProductionHandshakeRunner", "writeGranted",
            "write_refused_", "irq_refused_", "read_refused_", "uncertain_",
            "wrote_", "readGranted", "readRefused", "0xffffffffu",
            "sendVersionRequest", "release()", "abandon()",
            "rpmProductionHandshakeStageName",
            "RpmProductionHandshakeStage::PortRefused",
        ):
            self.assertIn(token, port)
        for forbidden in (
            "IODeviceMemory", "IOMemoryMap", "readMmio", "writeMmio",
            "rpmRamBase", "fastboot", "subprocess", "buildMxRequest",
            "submit(", "resetForNewOwner", "commitRxTail",
        ):
            self.assertNotIn(forbidden, port)
        slot = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionSlot.h").read_text(
            encoding="utf-8")
        for token in ("ensureExclusive", "validForGrant", "releaseGrant",
                      "grant_token_", "grant_counter_", "holdsRole",
                      "rpmSessionWriteGranted", "grant_token_ == 0u"):
            self.assertIn(token, slot)
        session = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h").read_text(
            encoding="utf-8")
        for token in ("invalidateBindingWithoutIo", "accessClaimSerial",
                      "access_claim_serial_", "expected_claim_serial"):
            self.assertIn(token, session)
        # A token grant must never be operable through the legacy gates.
        self.assertIn("bool validFor(RpmSessionRole requested) const\n    {\n        return holdsRole(requested) && grant_token_ == 0u;", slot)
        self.assertIn("if (lease_.role() == requested && grant_token_ == 0u)\n                return true;", slot)
        self.assertIn("if (!slot.validFor(requested))\n        return false;", slot)
        self.assertIn("if (!slot.validForGrant(requested, grant))\n        return false;", slot)


if __name__ == "__main__":
    unittest.main()
