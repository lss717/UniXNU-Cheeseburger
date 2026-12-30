from pathlib import Path
import dataclasses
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
    SOURCE = "synthetic-remote-reset"
    BOOT = "boot-A"
    ATTEMPT = 1
    BASE = 0x778000
    SIZE = 0x7000
    IMAGE = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"

    def _baseline(self, *, tick=0.0, tx_read=0x40, tx_write=0x40,
                  rx_read=0x40, rx_write=0x40, source=None, boot=None,
                  attempt=None, fifo_base=None, fifo_size=None):
        return replay.IndexBaseline(
            tick, tx_read, tx_write, rx_read, rx_write,
            source or self.SOURCE, boot or self.BOOT, attempt or self.ATTEMPT,
            self.BASE if fifo_base is None else fifo_base,
            self.SIZE if fifo_size is None else fifo_size)

    def _publish(self, *, tick_before=1.0, tick_after=2.0,
                 before=0x40, after=0x80, tx_read=0x40, ring=0x6F8,
                 frame=64, source=None, boot=None, attempt=None,
                 fifo_base=None, fifo_size=None):
        return replay.TxPublishRecord(
            tick_before, tick_after, before, after, tx_read, ring, frame,
            source or self.SOURCE, boot or self.BOOT, attempt or self.ATTEMPT,
            self.BASE if fifo_base is None else fifo_base,
            self.SIZE if fifo_size is None else fifo_size)

    def _scan(self, values=(0, 0, 0, 0), ticks=(10.0, 11.0, 12.0, 13.0),
              *, source=None, boot=None, attempt=None, fifo_base=None,
              fifo_size=None):
        return tuple(
            replay.IndexRead(
                ticks[i], replay.WAIT_LINK_DOWN_FIELD_ORDER[i], values[i],
                source or self.SOURCE, boot or self.BOOT, attempt or self.ATTEMPT,
                self.BASE if fifo_base is None else fifo_base,
                self.SIZE if fifo_size is None else fifo_size)
            for i in range(4)
        )

    def _snapshot(self, tick, values=(0, 0, 0, 0), *, source=None, boot=None,
                  attempt=None, fifo_base=None, fifo_size=None):
        return replay.IndexSnapshot(
            tick, values[0], values[1], values[2], values[3],
            source or self.SOURCE, boot or self.BOOT, attempt or self.ATTEMPT,
            self.BASE if fifo_base is None else fifo_base,
            self.SIZE if fifo_size is None else fifo_size)

    def _stability(self, *, mode="continuous", start=10.0, end=20.0,
                   snapshots=None, source=None, boot=None, attempt=None,
                   fifo_base=None, fifo_size=None):
        if snapshots is None:
            snapshots = (self._snapshot(start), self._snapshot(end))
        return replay.StabilityEvidence(
            mode, start, end, source or self.SOURCE, boot or self.BOOT,
            attempt or self.ATTEMPT,
            self.BASE if fifo_base is None else fifo_base,
            self.SIZE if fifo_size is None else fifo_size,
            tuple(snapshots))

    def _positive(self, *, source=None, boot=None, attempt=None,
                  baseline=None, publish=None, scan_values=(0, 0, 0, 0),
                  scan_ticks=(10.0, 11.0, 12.0, 13.0), stability=None):
        source = source or self.SOURCE
        boot = boot or self.BOOT
        attempt = attempt or self.ATTEMPT
        baseline = baseline or self._baseline(source=source, boot=boot, attempt=attempt)
        publish = publish or self._publish(source=source, boot=boot, attempt=attempt)
        scan = self._scan(scan_values, scan_ticks, source=source, boot=boot, attempt=attempt)
        stability = stability or self._stability(source=source, boot=boot, attempt=attempt)
        return replay.DynamicCleanupTrace(
            boot_id=self.BOOT,
            ebs_attempt=self.ATTEMPT,
            fifo_base=self.BASE,
            fifo_size=self.SIZE,
            image_sha256=self.IMAGE,
            open_status=0,
            request_bytes=replay.UEFI_CLEANUP_REQUEST_BYTES,
            baseline=baseline,
            publish=publish,
            scan_reads=scan,
            stability=stability,
            wait_started=True,
            wait_finished=True,
            wait_exit_low_byte=1,
            ebs_success=True,
            ebs_end_tick=20.0,
            selected_channel="glink_ssr",
            registered_target=True,
            reset_writer="rpm-cleanup-handler-0x46ce",
        )

    def test_r2_17_empty_default_and_reversed_scan_are_rejected(self):
        default = replay.replay_dynamic_cleanup(replay.DynamicCleanupTrace())
        self.assertEqual(default["result"], "missing_record_fields")
        self.assertFalse(default["predecessor_handoff_proven"])

        positive = self._positive()
        reversed_ticks = dataclasses.replace(
            positive,
            scan_reads=tuple(dataclasses.replace(read, tick=tick)
                             for read, tick in zip(positive.scan_reads, (13.0, 12.0, 11.0, 10.0))))
        self.assertEqual(replay.replay_dynamic_cleanup(reversed_ticks)["result"],
                         "scan_not_ordered")
        reversed_fields = dataclasses.replace(
            positive, scan_reads=tuple(reversed(positive.scan_reads)))
        self.assertEqual(replay.replay_dynamic_cleanup(reversed_fields)["result"],
                         "scan_field_order_invalid")

    def test_explicit_remote_reset_positive_is_only_a_model_claim(self):
        result = replay.replay_dynamic_cleanup(self._positive())
        self.assertEqual(result["result"], "consistent_with_apss_link_reset_model")
        self.assertTrue(result["model_only"])
        self.assertFalse(result["predecessor_handoff_proven"])
        self.assertFalse(result["global_exclusion_proven"])
        self.assertFalse(result["reset_wait_consumed_rx"])
        self.assertFalse(result["self_target_reply_expected"])
        self.assertFalse(result["cleanup_done_required"])
        self.assertFalse(result["npa_drain_proven"])
        self.assertFalse(result["production_allowed"])
        self.assertTrue(result["scan_all_zero"])
        self.assertTrue(result["stable_zero"])
        self.assertEqual(result["reset_origin"], "rpm-cleanup-handler-0x46ce")
        self.assertEqual(result["reset_writer_identity"], "rpm-cleanup-handler-0x46ce")
        self.assertEqual(result["scan_values"], [0, 0, 0, 0])

    def test_missing_baseline_publish_scan_stability_and_fields_are_rejected(self):
        positive = self._positive()
        cases = [
            (dataclasses.replace(positive, baseline=None), "missing_baseline"),
            (dataclasses.replace(positive, publish=None), "missing_publish_record"),
            (dataclasses.replace(positive, scan_reads=()), "missing_scan_record"),
            (dataclasses.replace(positive, stability=None), "missing_stability_coverage"),
            (dataclasses.replace(
                positive,
                baseline=dataclasses.replace(positive.baseline, boot_id="")),
             "missing_record_fields"),
        ]
        for trace, expected in cases:
            with self.subTest(expected=expected):
                result = replay.replay_dynamic_cleanup(trace)
                self.assertEqual(result["result"], expected)
                self.assertFalse(result["predecessor_handoff_proven"])

    def test_sparse_snapshots_and_incomplete_stability_are_insufficient(self):
        positive = self._positive()
        sparse = dataclasses.replace(
            positive,
            stability=dataclasses.replace(positive.stability, coverage_mode="sparse"))
        self.assertEqual(replay.replay_dynamic_cleanup(sparse)["result"],
                         "sparse_stability_evidence")

        short = dataclasses.replace(
            positive,
            stability=dataclasses.replace(positive.stability, end_tick=15.0,
                                          snapshots=(self._snapshot(10.0),
                                                     self._snapshot(15.0))))
        self.assertEqual(replay.replay_dynamic_cleanup(short)["result"],
                         "stability_not_through_ebs")

        missing_endpoint = dataclasses.replace(
            positive,
            stability=dataclasses.replace(positive.stability,
                                          snapshots=(self._snapshot(10.0),)))
        self.assertEqual(replay.replay_dynamic_cleanup(missing_endpoint)["result"],
                         "missing_stability_coverage")

        all_zero_baseline = dataclasses.replace(
            positive,
            baseline=self._baseline(tx_read=0, tx_write=0, rx_read=0, rx_write=0),
            publish=self._publish(before=0, after=64, tx_read=0))
        self.assertEqual(replay.replay_dynamic_cleanup(all_zero_baseline)["result"],
                         "initial_all_zero_no_activity")

    def test_publish_must_match_baseline_ring_values_and_request_bytes(self):
        positive = self._positive()
        mismatch_before = dataclasses.replace(
            positive,
            publish=dataclasses.replace(positive.publish, tx_write_before=0x48))
        self.assertEqual(replay.replay_dynamic_cleanup(mismatch_before)["result"],
                         "tx_publish_mismatch")

        mismatch_after = dataclasses.replace(
            positive,
            publish=dataclasses.replace(positive.publish, tx_write_after=0x88))
        self.assertEqual(replay.replay_dynamic_cleanup(mismatch_after)["result"],
                         "tx_publish_mismatch")

        full_ring = dataclasses.replace(
            positive,
            publish=dataclasses.replace(positive.publish, tx_read_at_publish=0x80))
        self.assertEqual(replay.replay_dynamic_cleanup(full_ring)["result"],
                         "tx_publish_mismatch")

        bad_request = dataclasses.replace(
            positive, request_bytes=replay.UBOOT_REFERENCE_CLEANUP_REQUEST_BYTES)
        result = replay.replay_dynamic_cleanup(bad_request)
        self.assertEqual(result["result"], "request_mismatch")
        self.assertIn("reference U-Boot seq=1", result["reason"])

    def test_single_tx_wrap_alone_is_not_an_all_four_reset(self):
        baseline = self._baseline(tx_read=0x40, tx_write=0x6B8, rx_read=0x40, rx_write=0x40)
        publish = self._publish(before=0x6B8, after=0, tx_read=0x40)
        trace = self._positive(
            baseline=baseline, publish=publish,
            scan_values=(0, 0x40, 0, 0))  # tx_write wrapped, peers still nonzero
        result = replay.replay_dynamic_cleanup(trace)
        self.assertEqual(result["result"], "wait_not_quiescent")
        self.assertEqual(result["scan_values"], [0, 0x40, 0, 0])
        self.assertFalse(result.get("stable_zero", False))

    def test_same_tick_conflict_and_provenance_confusion_are_rejected(self):
        positive = self._positive()
        conflicting_snapshot = self._snapshot(10.0, (0, 0x11, 0, 0))
        conflict = dataclasses.replace(
            positive,
            stability=dataclasses.replace(
                positive.stability,
                snapshots=(conflicting_snapshot, self._snapshot(20.0))))
        self.assertEqual(replay.replay_dynamic_cleanup(conflict)["result"],
                         "same_tick_conflict")

        local = self._positive(source="synthetic-local-reset")
        self.assertEqual(replay.replay_dynamic_cleanup(local)["result"],
                         "local_reset_only")

        unknown_source = self._positive(source="unspecified")
        self.assertEqual(replay.replay_dynamic_cleanup(unknown_source)["result"],
                         "unknown_observation_source")

        mixed = dataclasses.replace(
            positive,
            scan_reads=(dataclasses.replace(positive.scan_reads[0],
                                            source="captured-remote-reset"),
                        *positive.scan_reads[1:]))
        self.assertEqual(replay.replay_dynamic_cleanup(mixed)["result"],
                         "mixed_observation_source")

    def test_wrong_fifo_boot_retry_image_and_callback_are_rejected(self):
        positive = self._positive()
        wrong_fifo = dataclasses.replace(
            positive,
            scan_reads=(dataclasses.replace(positive.scan_reads[0],
                                            fifo_base=0x779000),
                        *positive.scan_reads[1:]))
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_fifo)["result"], "wrong_fifo")

        wrong_boot = dataclasses.replace(
            positive,
            stability=dataclasses.replace(positive.stability, boot_id="boot-B"))
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_boot)["result"],
                         "cross_boot_or_retry")

        wrong_attempt = dataclasses.replace(
            positive,
            scan_reads=(dataclasses.replace(positive.scan_reads[0], ebs_attempt=2),
                        *positive.scan_reads[1:]))
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_attempt)["result"],
                         "cross_boot_or_retry")

        wrong_image = dataclasses.replace(positive, image_sha256="0" * 64)
        self.assertEqual(replay.replay_dynamic_cleanup(
            wrong_image, expected_image_sha256=self.IMAGE)["result"],
            "wrong_image_or_boot")

        wrong_callback = dataclasses.replace(positive, wait_callback_rva=0x5614)
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_callback)["result"],
                         "wrong_callback")

    def test_early_return_timeout_and_ebs_failure_never_pass(self):
        positive = self._positive()
        early = dataclasses.replace(positive, open_status=1)
        self.assertEqual(replay.replay_dynamic_cleanup(early)["result"], "early_open_failure")

        skipped = dataclasses.replace(positive, wait_started=False)
        self.assertEqual(replay.replay_dynamic_cleanup(skipped)["result"], "wait_skipped")

        timed_out = dataclasses.replace(positive, wait_finished=False)
        self.assertEqual(replay.replay_dynamic_cleanup(timed_out)["result"], "timeout")

        bad_exit = dataclasses.replace(positive, wait_exit_low_byte=0)
        self.assertEqual(replay.replay_dynamic_cleanup(bad_exit)["result"],
                         "inconsistent_wait_record")

        no_ebs_boundary = dataclasses.replace(positive, ebs_end_tick=None)
        self.assertEqual(replay.replay_dynamic_cleanup(no_ebs_boundary)["result"],
                         "missing_ebs_boundary")

        no_ebs = dataclasses.replace(positive, ebs_success=False)
        self.assertEqual(replay.replay_dynamic_cleanup(no_ebs)["result"], "ebs_not_success")

    def test_nonzero_scan_or_nonzero_stability_endpoint_is_unknown(self):
        positive = self._positive()
        nonzero_scan = dataclasses.replace(
            positive,
            scan_reads=self._scan((0, 0x20, 0, 0)))
        self.assertEqual(replay.replay_dynamic_cleanup(nonzero_scan)["result"],
                         "wait_not_quiescent")

        nonzero_stability = dataclasses.replace(
            positive,
            stability=self._stability(
                snapshots=(self._snapshot(10.0),
                           self._snapshot(20.0, (0, 0x20, 0, 0)))))
        self.assertEqual(replay.replay_dynamic_cleanup(nonzero_stability)["result"],
                         "transient_or_mixed_zero")

    def test_r2_34_requires_registration_writer_and_no_later_write(self):
        positive = self._positive()
        cases = [
            (dataclasses.replace(positive, registered_target=None),
             "missing_registration_evidence"),
            (dataclasses.replace(positive, registered_target=False),
             "target_not_registered"),
            (dataclasses.replace(positive, selected_channel=""),
             "missing_channel_identity"),
            (dataclasses.replace(positive, selected_channel="glink"),
             "wrong_channel"),
            (dataclasses.replace(positive, reset_writer=""),
             "missing_writer_identity"),
            (dataclasses.replace(positive, reset_writer="local-0x55ec"),
             "wrong_writer_identity"),
            (dataclasses.replace(
                positive,
                post_zero_writes=(replay.IndexWriteRecord(
                    14.0, "tx_write_index", 0x20, self.SOURCE,
                    self.BOOT, self.ATTEMPT, self.BASE, self.SIZE),)),
             "post_zero_write"),
        ]
        for trace, expected in cases:
            with self.subTest(expected=expected):
                result = replay.replay_dynamic_cleanup(trace)
                self.assertEqual(result["result"], expected)
                self.assertFalse(result["production_allowed"])
                self.assertFalse(result["predecessor_handoff_proven"])
                self.assertFalse(result["global_exclusion_proven"])

    def test_no_reply_or_single_zero_scan_is_not_success(self):
        positive = self._positive()
        self.assertFalse(replay.summarize_actual_uefi_cleanup()
                         ["apss_self_cleanup_reply_expected"])
        sparse = dataclasses.replace(
            positive,
            stability=dataclasses.replace(positive.stability,
                                          coverage_mode="sparse"))
        self.assertEqual(replay.replay_dynamic_cleanup(sparse)["result"],
                         "sparse_stability_evidence")
        one_scan = dataclasses.replace(positive, stability=None)
        self.assertEqual(replay.replay_dynamic_cleanup(one_scan)["result"],
                         "missing_stability_coverage")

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
