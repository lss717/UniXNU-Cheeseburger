from pathlib import Path
import importlib.util
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_uefi_glink_replay.py"
SPEC = importlib.util.spec_from_file_location("uefi_glink_replay", MODULE)
replay = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = replay
SPEC.loader.exec_module(replay)


class UefiGlinkReplayTests(unittest.TestCase):
    def test_set_version_declares_intentless_and_signals(self):
        self.assertEqual(replay.UEFI_XPORT_SET_VERSION_RESULT, 3)
        self.assertEqual(replay.GCAP_SIGNALS | replay.GCAP_INTENTLESS, 3)
        self.assertEqual(replay.summarize_actual_uefi_cleanup()["intentless_capability_result"], 3)

    def test_cleanup_wait_uses_all_four_indices_not_poll(self):
        # wait_link_down returns 1 only when all four indices are zero.
        for field in ("tx_read_index", "tx_write_index", "rx_read_index", "rx_write_index"):
            state = replay.XportState()
            setattr(state, field, 8)
            self.assertEqual(state.wait_link_down(), 0, field)
            self.assertTrue(state.cleanup_wait_continues(), field)
        state = replay.XportState()
        self.assertEqual(state.wait_link_down(), 1)
        self.assertFalse(state.cleanup_wait_continues())
        result = replay.bounded_cleanup_wait(state, ticks=10)
        self.assertEqual(result["result"], "returned_on_nonzero_low_byte")
        self.assertTrue(result["all_indices_zero"])
        self.assertFalse(result["poll_called"])
        self.assertFalse(result["cleanup_response_parsed"])
        self.assertFalse(result["handoff_proven"])

    def test_pending_rx_does_not_move_without_poll_and_times_out_unknown(self):
        state = replay.XportState(rx_read_index=0, rx_write_index=40)
        ring = replay.RingReplay(state)
        result = replay.bounded_cleanup_wait(state, ticks=5)
        self.assertEqual(result["result"], "timeout")
        self.assertFalse(result["poll_called"])
        self.assertEqual(ring.state.rx_read_index, 0)
        self.assertFalse(result["handoff_proven"])

    def test_poll_empty_and_drained_both_return_zero(self):
        ring = replay.RingReplay()
        empty = ring.poll()
        self.assertEqual(empty.return_code, 0)
        self.assertTrue(empty.no_work)
        self.assertEqual(empty.events, [])

        ring.write_frame(replay.encode_control(replay.VERSION_ACK, 5, 1))
        drained = ring.poll()
        self.assertEqual(drained.return_code, 0)
        self.assertFalse(drained.no_work)
        self.assertEqual([event.frame_kind for event in drained.events], ["version_ack"])
        self.assertEqual(ring.state.rx_read_index, 8)

    def test_data_delivered_without_rx_intent_and_tail_advances(self):
        state = replay.XportState()
        ring = replay.RingReplay(state)
        payload = b"\x01\x02\x03\x04\x05"
        frame = replay.encode_tx_data(4, payload, riid=0x11223344)
        ring.write_frame(frame)
        result = ring.poll()
        self.assertEqual(result.return_code, 0)
        self.assertEqual(len(result.events), 1)
        event = result.events[0]
        self.assertEqual(event.cmd, replay.TX_DATA)
        self.assertEqual(event.rcid, 4)
        self.assertEqual(event.payload, payload)
        self.assertTrue(event.complete)
        self.assertFalse(event.intent_required)
        self.assertEqual(event.delivered_to, "core_if+0x58")
        self.assertEqual(state.rx_read_index, 16 + replay.align8(len(payload)))
        # No cleanup_done is implied by an ordinary DATA packet.
        verdict = replay.classify_cleanup_response(event, expected_rcid=4)
        self.assertEqual(verdict.status, "malformed")

    def test_cleanup_done_requires_expected_channel_and_freshness(self):
        payload = replay.encode_cleanup_done(version=0, response=1, seq_num=0)
        event = replay.PollEvent(cmd=replay.TX_DATA, rcid=4, payload=payload,
                                 start=0, end=24, frame_kind="tx_data")
        wrong = replay.classify_cleanup_response(event, expected_rcid=3)
        self.assertEqual(wrong.status, "wrong_channel")

        fresh = replay.CleanupFreshness(
            captured_boot_id="boot-A", expected_boot_id="boot-A",
            captured_session="session-A", expected_session="session-A",
            request_cursor=10, response_cursor=11,
        )
        matched = replay.classify_cleanup_response(
            event, expected_rcid=4, expected_seq=0, freshness=fresh)
        self.assertEqual(matched.status, "matched_cleanup_done")
        self.assertFalse(matched.global_exclusion_proven)

    def test_fixed_seq_zero_cannot_reject_old_packet_without_cursor(self):
        # The wire fields alone match for both a fresh and stale packet.
        payload = replay.encode_cleanup_done(version=0, response=1, seq_num=0)
        event = replay.PollEvent(cmd=replay.TX_DATA, rcid=4, payload=payload,
                                 start=0, end=24)
        no_freshness = replay.classify_cleanup_response(event, expected_rcid=4, expected_seq=0)
        self.assertEqual(no_freshness.status, "stale_or_unbound")
        self.assertFalse(no_freshness.global_exclusion_proven)

        stale = replay.CleanupFreshness(
            captured_boot_id="boot-A", expected_boot_id="boot-A",
            captured_session="session-A", expected_session="session-A",
            request_cursor=10, response_cursor=10,
        )
        self.assertEqual(replay.classify_cleanup_response(
            event, expected_rcid=4, expected_seq=0, freshness=stale).status,
            "stale_or_unbound")
        cross_boot = replay.CleanupFreshness(
            captured_boot_id="boot-A", expected_boot_id="boot-B",
            captured_session="session-A", expected_session="session-A",
            request_cursor=10, response_cursor=11,
        )
        self.assertEqual(replay.classify_cleanup_response(
            event, expected_rcid=4, expected_seq=0, freshness=cross_boot).status,
            "stale_or_unbound")

    def test_malformed_and_control_frames_do_not_become_cleanup_done(self):
        payload = replay.encode_cleanup_done()
        malformed = replay.PollEvent(cmd=replay.TX_DATA, rcid=4, payload=payload[:8],
                                     start=0, end=24)
        self.assertEqual(replay.classify_cleanup_response(
            malformed, expected_rcid=4).status, "malformed")
        control = replay.PollEvent(cmd=replay.OPEN, rcid=4, payload=b"apss",
                                   start=0, end=16)
        self.assertEqual(replay.classify_cleanup_response(
            control, expected_rcid=4).status, "not_data")
        wrong_response = replay.PollEvent(
            cmd=replay.TX_DATA, rcid=4,
            payload=replay.encode_cleanup_done(version=0, response=0, seq_num=0),
            start=0, end=24)
        self.assertEqual(replay.classify_cleanup_response(
            wrong_response, expected_rcid=4).status, "mismatch")

    def test_wrap_crosses_ring_boundary_and_advances_modulo(self):
        state = replay.XportState(rx_read_index=0x40, rx_write_index=0x40,
                                  rx_ring_size=0x80)
        ring = replay.RingReplay(state)
        frame = replay.encode_tx_data(7, b"ABCDEFGH")  # 24 bytes
        state.rx_write_index = 0x70
        start = state.rx_write_index
        for i, byte in enumerate(frame):
            ring.ring[(start + i) % state.rx_ring_size] = byte
        state.rx_write_index = (start + len(frame)) % state.rx_ring_size  # 0x08
        state.rx_read_index = 0x70
        result = ring.poll()
        self.assertEqual(result.events[0].payload, b"ABCDEFGH")
        self.assertEqual(state.rx_read_index, 0x08)
        self.assertEqual(state.rx_write_index, state.rx_read_index)

    def test_truncated_or_overwritten_frame_stops_without_tail_advance(self):
        state = replay.XportState(rx_read_index=0, rx_write_index=0,
                                  rx_ring_size=0x40)
        ring = replay.RingReplay(state)
        frame = replay.encode_tx_data(1, b"0123456789ABCDEF")  # 32 bytes
        # Publish only part of the frame: the modelled poll must fail closed.
        ring.ring[:16] = frame[:16]
        state.rx_write_index = 16
        with self.assertRaises(replay.ReplayStop):
            ring.poll()
        self.assertEqual(state.rx_read_index, 0)

    def test_unsupported_or_tx_completion_commands_are_not_silent_success(self):
        # The packaged poll dispatch has no case for RX_DONE (6), ZERO_COPY (10),
        # TX_DATA_CONT (12), READ_NOTIF (13), RX_DONE_W_REUSE (14), or TRACER (16).
        for cmd in (5, 6, 7, 8, 10, 12, 13, 14, 16, 17, 99):
            state = replay.XportState()
            ring = replay.RingReplay(state)
            ring.write_frame(replay.encode_control(0, 1, 0)[:4] + b"\0" * 4)
            ring.ring[0:4] = ((1 << 16) | cmd).to_bytes(4, "little")
            with self.subTest(cmd=cmd):
                with self.assertRaises(replay.ReplayStop):
                    ring.poll()
                self.assertEqual(state.rx_read_index, 0)

    def test_open_request_is_not_cleanup_confirmation(self):
        state = replay.XportState()
        ring = replay.RingReplay(state)
        ring.write_frame(replay.encode_open(4, b"glink_ssr"))
        result = ring.poll()
        self.assertEqual(result.return_code, 0)
        self.assertEqual(result.events[0].frame_kind, "open")
        self.assertEqual(result.events[0].payload, b"glink_ssr")
        self.assertEqual(replay.classify_cleanup_response(
            result.events[0], expected_rcid=4).status, "not_data")

class DynamicCleanupReplayTests(unittest.TestCase):
    @staticmethod
    def _reset_events() -> list[replay.IndexEvent]:
        return [
            replay.IndexEvent(0.0, "tx_write_index", 64),
            replay.IndexEvent(0.0, "tx_read_index", 64),
            replay.IndexEvent(0.0, "rx_write_index", 64),
            replay.IndexEvent(0.0, "rx_read_index", 64),
            replay.IndexEvent(8.0, "tx_write_index", 0),
            replay.IndexEvent(8.0, "tx_read_index", 0),
            replay.IndexEvent(8.0, "rx_write_index", 0),
            replay.IndexEvent(8.0, "rx_read_index", 0),
        ]

    def _positive(self) -> replay.DynamicCleanupTrace:
        return replay.DynamicCleanupTrace(events=self._reset_events())

    def test_positive_stable_reset_is_consistent_not_authorization(self):
        result = replay.replay_dynamic_cleanup(self._positive())
        self.assertEqual(result["result"], "consistent_with_stable_reset")
        self.assertTrue(result["scan_all_zero"])
        self.assertTrue(result["stable_zero"])
        self.assertTrue(result["model_only"])
        self.assertFalse(result["predecessor_handoff_proven"])
        self.assertFalse(result["global_exclusion_proven"])
        self.assertFalse(result["reset_wait_consumed_rx"])
        self.assertEqual(result["scan_values"], [0, 0, 0, 0])

    def test_uefi_request_bytes_are_48_and_differ_from_uboot_reference_seq(self):
        uefi = replay.UEFI_CLEANUP_REQUEST_BYTES
        ref = replay.UBOOT_REFERENCE_CLEANUP_REQUEST_BYTES
        self.assertEqual(len(uefi), 48)
        self.assertEqual(len(ref), 48)
        self.assertEqual(uefi[8:12], (0).to_bytes(4, "little"))
        self.assertEqual(ref[8:12], (1).to_bytes(4, "little"))
        self.assertEqual(uefi[:8], ref[:8])
        self.assertEqual(uefi[12:], ref[12:])
        self.assertEqual(replay.UEFI_CLEANUP_FRAME_BYTES, 16 + replay.align8(48))
        bad = replay.DynamicCleanupTrace(
            events=self._reset_events(), request_bytes=ref)
        result = replay.replay_dynamic_cleanup(bad)
        self.assertEqual(result["result"], "request_mismatch")
        self.assertIn("reference U-Boot seq=1", result["reason"])

    def test_initial_all_zero_unpublished_and_early_open_return_are_not_success(self):
        initial = replay.DynamicCleanupTrace(tx_published=False, events=[])
        result = replay.replay_dynamic_cleanup(initial)
        self.assertEqual(result["result"], "unpublished_request")
        self.assertFalse(result["predecessor_handoff_proven"])

        unpublished = replay.DynamicCleanupTrace(
            events=self._reset_events(), tx_published=False)
        self.assertEqual(replay.replay_dynamic_cleanup(unpublished)["result"], "unpublished_request")

        early = replay.DynamicCleanupTrace(
            open_status=1, tx_published=False, wait_started=False,
            wait_finished=True, events=[])
        result = replay.replay_dynamic_cleanup(early)
        self.assertEqual(result["result"], "early_open_failure")
        self.assertIn("before cleanup TX", result["reason"])

    def test_single_index_wrap_and_empty_queue_with_nonzero_indices_do_not_pass(self):
        # A valid 64-byte publish may wrap the single TX-write index to zero.
        # The peer TX-read index remains 0x40, so this is not an all-four reset.
        wrap_only = replay.DynamicCleanupTrace(
            tx_write_before=0x6B8,
            tx_read_at_publish=0x40,
            tx_write_after=0,
            events=[
                replay.IndexEvent(0.0, "tx_write_index", 0x6B8),
                replay.IndexEvent(1.0, "tx_write_index", 0),
                replay.IndexEvent(0.0, "tx_read_index", 0x40),
                replay.IndexEvent(0.0, "rx_write_index", 0),
                replay.IndexEvent(0.0, "rx_read_index", 0),
            ])
        result = replay.replay_dynamic_cleanup(wrap_only)
        self.assertEqual(result["result"], "wait_not_quiescent")
        self.assertEqual(result["scan_values"], [0, 0x40, 0, 0])

        # A logically empty queue can still have equal nonzero indices; 0x5610
        # requires all four values to be zero and does not test head == tail.
        queue_empty_nonzero = replay.DynamicCleanupTrace(
            tx_write_before=0x40, tx_write_after=0x40 + replay.UEFI_CLEANUP_FRAME_BYTES,
            events=[replay.IndexEvent(0.0, f, 0x40) for f in replay.INDEX_FIELDS])
        result = replay.replay_dynamic_cleanup(queue_empty_nonzero)
        self.assertEqual(result["result"], "wait_not_quiescent")
        self.assertFalse(result["global_exclusion_proven"])

    def test_transient_zero_then_active_is_rejected_despite_single_scan_zero(self):
        events = self._reset_events() + [replay.IndexEvent(15.0, "rx_write_index", 0x20)]
        result = replay.replay_dynamic_cleanup(
            replay.DynamicCleanupTrace(events=events))
        self.assertEqual(result["result"], "transient_or_mixed_zero")
        self.assertTrue(result["scan_all_zero"])
        self.assertFalse(result["stable_zero"])

    def test_mixed_sampling_can_satisfy_one_scan_but_not_a_stable_window(self):
        # Each field is zero only when 0x5610 reads that field; at no time are
        # all four fields zero together.  The short-circuit reader still sees
        # four zeros and would exit its loop.
        events = [
            replay.IndexEvent(0.0, "tx_write_index", 64),
            replay.IndexEvent(0.0, "tx_read_index", 64),
            replay.IndexEvent(0.0, "rx_write_index", 64),
            replay.IndexEvent(0.0, "rx_read_index", 64),
            replay.IndexEvent(9.5, "tx_write_index", 0),
            replay.IndexEvent(10.25, "tx_write_index", 64),
            replay.IndexEvent(10.5, "tx_read_index", 0),
            replay.IndexEvent(11.25, "tx_read_index", 64),
            replay.IndexEvent(11.5, "rx_write_index", 0),
            replay.IndexEvent(12.25, "rx_write_index", 64),
            replay.IndexEvent(12.5, "rx_read_index", 0),
            replay.IndexEvent(13.25, "rx_read_index", 64),
        ]
        result = replay.replay_dynamic_cleanup(
            replay.DynamicCleanupTrace(events=events))
        self.assertEqual(result["result"], "transient_or_mixed_zero")
        self.assertEqual(result["scan_values"], [0, 0, 0, 0])
        self.assertFalse(result["stable_zero"])

    def test_wrong_fifo_boot_retry_missing_record_and_timeout_are_rejected(self):
        wrong_fifo = replay.DynamicCleanupTrace(
            events=self._reset_events(), wait_fifo_base=0x779000)
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_fifo)["result"], "wrong_fifo")

        expected_image = replay.DynamicCleanupTrace().image_sha256
        wrong_image = replay.DynamicCleanupTrace(
            events=self._reset_events(), image_sha256="0" * 64)
        self.assertEqual(replay.replay_dynamic_cleanup(
            wrong_image, expected_image_sha256=expected_image)["result"],
            "wrong_image_or_boot")

        wrong_boot = replay.DynamicCleanupTrace(
            events=self._reset_events(), wait_boot_id="boot-B")
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_boot)["result"], "cross_boot_or_retry")

        wrong_retry = replay.DynamicCleanupTrace(
            events=self._reset_events(), wait_ebs_attempt=2)
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_retry)["result"], "cross_boot_or_retry")

        missing = replay.DynamicCleanupTrace(
            events=self._reset_events(), wait_finished=True, read_ticks=())
        self.assertEqual(replay.replay_dynamic_cleanup(missing)["result"], "missing_wait_observation")

        timed_out = replay.DynamicCleanupTrace(
            events=[replay.IndexEvent(0.0, f, 0x40) for f in replay.INDEX_FIELDS],
            wait_finished=False)
        self.assertEqual(replay.replay_dynamic_cleanup(timed_out)["result"], "timeout")

        no_ebs = replay.DynamicCleanupTrace(events=self._reset_events(), ebs_success=False)
        self.assertEqual(replay.replay_dynamic_cleanup(no_ebs)["result"], "ebs_not_success")

    def test_verified_callback_return_only_implies_one_all_zero_scan(self):
        inferred = replay.infer_callback_return(
            image_identity_verified=True,
            callback_rva=0x4C18,
            open_status=0,
            wait_path_entered=True,
            wait_callback_rva=0x5610,
            wait_exit_low_byte=1,
        )
        self.assertEqual(inferred["result"], "single_scan_all_zero_implied")
        self.assertTrue(inferred["implies_single_scan_all_zero"])
        self.assertFalse(inferred["implies_stable_zero"])
        self.assertFalse(inferred["predecessor_handoff_proven"])
        self.assertFalse(inferred["global_exclusion_proven"])

        early = replay.infer_callback_return(
            image_identity_verified=True, open_status=1,
            wait_path_entered=False, wait_exit_low_byte=1)
        self.assertEqual(early["result"], "returned_before_cleanup_tx")

        no_wait = replay.infer_callback_return(
            image_identity_verified=True, open_status=0,
            wait_path_entered=False, wait_exit_low_byte=1)
        self.assertEqual(no_wait["result"], "unknown")

        unverified = replay.infer_callback_return(
            image_identity_verified=False, open_status=0,
            wait_path_entered=True, wait_exit_low_byte=1)
        self.assertEqual(unverified["result"], "unknown")

        wait_zero = replay.infer_callback_return(
            image_identity_verified=True, open_status=0,
            wait_path_entered=True, wait_exit_low_byte=0)
        self.assertEqual(wait_zero["result"], "not_returned")

        wrong_callback = replay.infer_callback_return(
            image_identity_verified=True, open_status=0,
            wait_path_entered=True, wait_callback_rva=0x5614,
            wait_exit_low_byte=1)
        self.assertEqual(wrong_callback["result"], "unknown")

if __name__ == "__main__":
    unittest.main()
