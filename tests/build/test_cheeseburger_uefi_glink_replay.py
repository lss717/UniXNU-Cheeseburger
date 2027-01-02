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
    SESSION = "session-A"
    REQUEST = "request-A"
    TARGET_OBJECT = "target-object-0"
    TX_DESCRIPTOR = 0xAA5000
    RX_DESCRIPTOR = 0xAA5100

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
            snapshots = (
                self._snapshot(start, source=source or self.SOURCE,
                               boot=boot or self.BOOT, attempt=attempt or self.ATTEMPT,
                               fifo_base=fifo_base, fifo_size=fifo_size),
                self._snapshot(end, source=source or self.SOURCE,
                               boot=boot or self.BOOT, attempt=attempt or self.ATTEMPT,
                               fifo_base=fifo_base, fifo_size=fifo_size),
            )
        return replay.StabilityEvidence(
            mode, start, end, source or self.SOURCE, boot or self.BOOT,
            attempt or self.ATTEMPT,
            self.BASE if fifo_base is None else fifo_base,
            self.SIZE if fifo_size is None else fifo_size,
            tuple(snapshots))

    def _descriptor_layout(self, *, model_only=True, tx_base=None, rx_base=None,
                           address_domain=None, mapping_source=None,
                           mapping_verified=False, mapped_fifo_base=None,
                           mapped_fifo_size=None):
        tx_base = self.TX_DESCRIPTOR if tx_base is None else tx_base
        rx_base = self.RX_DESCRIPTOR if rx_base is None else rx_base
        return replay.IndexDescriptorLayout(
            "apss", self.TARGET_OBJECT, tx_base, rx_base,
            model_only=model_only,
            address_domain=address_domain or ("host-mock" if model_only else "ap-fifo"),
            mapping_source=mapping_source or (
                "synthetic-fixture" if model_only else "captured-xport-layout-verified"),
            mapping_verified=mapping_verified,
            mapped_fifo_base=mapped_fifo_base,
            mapped_fifo_size=mapped_fifo_size)

    def _reset_writes(self, *, source=None, boot=None, attempt=None,
                      session_id=None, request_id=None, target_name="apss",
                      target_object=None, writer="rpm-cleanup-handler-0x46ce",
                      tx_base=None, rx_base=None, start_tick=3.0, tick_step=1.0,
                      model_only=True):
        source = source or self.SOURCE
        boot = boot or self.BOOT
        attempt = attempt or self.ATTEMPT
        session_id = session_id if session_id is not None else self.SESSION
        request_id = request_id if request_id is not None else self.REQUEST
        target_object = target_object or self.TARGET_OBJECT
        tx_base = self.TX_DESCRIPTOR if tx_base is None else tx_base
        rx_base = self.RX_DESCRIPTOR if rx_base is None else rx_base
        specs = (
            ("tx_write_index", "tx", tx_base, 4),
            ("tx_read_index", "tx", tx_base, 0),
            ("rx_write_index", "rx", rx_base, 4),
            ("rx_read_index", "rx", rx_base, 0),
        )
        return tuple(
            replay.IndexWriteRecord(
                start_tick + index * tick_step,
                field,
                0,
                source,
                boot,
                attempt,
                self.BASE,
                self.SIZE,
                writer=writer,
                session_id=session_id,
                request_id=request_id,
                target_name=target_name,
                target_object=target_object,
                descriptor_role=role,
                descriptor_base=base,
                relative_offset=offset,
                address=base + offset,
                sequence=index,
                model_only=model_only,
            )
            for index, (field, role, base, offset) in enumerate(specs)
        )

    def _positive(self, *, source=None, boot=None, attempt=None,
                  baseline=None, publish=None, scan_values=(0, 0, 0, 0),
                  scan_ticks=(10.0, 11.0, 12.0, 13.0), stability=None,
                  descriptor_layout=None, reset_writes=None,
                  callback_start_tick=0.0, callback_end_tick=14.0,
                  ebs_end_tick=20.0, order_evidence=()):
        source = source or self.SOURCE
        boot = boot or self.BOOT
        attempt = attempt or self.ATTEMPT
        baseline = baseline or self._baseline(source=source, boot=boot, attempt=attempt)
        publish = publish or self._publish(source=source, boot=boot, attempt=attempt)
        scan = self._scan(scan_values, scan_ticks, source=source, boot=boot, attempt=attempt)
        stability = stability or self._stability(source=source, boot=boot, attempt=attempt)
        descriptor_layout = descriptor_layout or self._descriptor_layout()
        reset_writes = reset_writes or self._reset_writes(
            source=source, boot=boot, attempt=attempt)
        return replay.DynamicCleanupTrace(
            boot_id=self.BOOT,
            ebs_attempt=self.ATTEMPT,
            fifo_base=self.BASE,
            fifo_size=self.SIZE,
            image_sha256=self.IMAGE,
            open_status=0,
            request_bytes=replay.UEFI_CLEANUP_REQUEST_BYTES,
            session_id=self.SESSION,
            request_id=self.REQUEST,
            target_name="apss",
            baseline=baseline,
            publish=publish,
            callback_start_tick=callback_start_tick,
            callback_end_tick=callback_end_tick,
            scan_reads=scan,
            stability=stability,
            wait_started=True,
            wait_finished=True,
            wait_exit_low_byte=1,
            ebs_success=True,
            ebs_end_tick=ebs_end_tick,
            selected_channel="glink_ssr",
            registered_target=True,
            reset_writer="rpm-cleanup-handler-0x46ce",
            descriptor_layout=descriptor_layout,
            reset_writes=reset_writes,
            order_evidence=tuple(order_evidence),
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

    def _order_edge(self, earlier, later, *, source=None):
        return replay.EventOrderEvidence(
            earlier, later, source or self.SOURCE, self.BOOT, self.ATTEMPT,
            self.SESSION, self.REQUEST)

    def _captured_positive(self, *, tx_base=0x778200, rx_base=0x778900,
                           tick_start=3.0, tick_step=1.0, order_evidence=()):
        source = "captured-remote-reset"
        layout = self._descriptor_layout(
            model_only=False, tx_base=tx_base, rx_base=rx_base,
            address_domain="ap-fifo", mapping_source="captured-xport-layout-verified",
            mapping_verified=True, mapped_fifo_base=self.BASE,
            mapped_fifo_size=self.SIZE)
        writes = self._reset_writes(
            source=source, model_only=False, tx_base=tx_base, rx_base=rx_base,
            start_tick=tick_start, tick_step=tick_step)
        return self._positive(
            source=source, descriptor_layout=layout, reset_writes=writes,
            order_evidence=order_evidence)

    def test_r2_35_ebs_end_must_cover_reset_scan(self):
        positive = self._positive()
        for tick in (0.5, 1.5, 5.0, 11.0):
            with self.subTest(tick=tick):
                result = replay.replay_dynamic_cleanup(
                    dataclasses.replace(positive, ebs_end_tick=tick))
                self.assertEqual(result["result"], "ebs_before_reset_scan_complete")
        self.assertEqual(
            replay.replay_dynamic_cleanup(
                dataclasses.replace(positive, ebs_end_tick=20.0))["result"],
            "consistent_with_apss_link_reset_model")
        self.assertEqual(
            replay.replay_dynamic_cleanup(
                dataclasses.replace(positive, ebs_end_tick=21.0))["result"],
            "stability_not_through_ebs")

    def test_r2_35_timestamps_must_be_finite_and_ordered(self):
        positive = self._positive()
        bad_times = [
            dataclasses.replace(positive, ebs_end_tick=float("nan")),
            dataclasses.replace(positive, callback_start_tick=float("inf")),
            dataclasses.replace(
                positive,
                baseline=dataclasses.replace(positive.baseline, tick=-1.0)),
            dataclasses.replace(
                positive,
                publish=dataclasses.replace(positive.publish,
                                            tick_after=float("inf"))),
            dataclasses.replace(
                positive,
                scan_reads=(dataclasses.replace(positive.scan_reads[0],
                                                tick=float("nan")),
                            *positive.scan_reads[1:])),
            dataclasses.replace(
                positive,
                stability=dataclasses.replace(positive.stability,
                                              start_tick=float("-inf"))),
        ]
        for trace in bad_times:
            with self.subTest(trace=trace):
                self.assertEqual(replay.replay_dynamic_cleanup(trace)["result"],
                                 "invalid_timestamp")

        self.assertEqual(replay.replay_dynamic_cleanup(
            dataclasses.replace(positive, callback_end_tick=None))["result"],
            "missing_callback_boundary")
        self.assertEqual(replay.replay_dynamic_cleanup(
            dataclasses.replace(positive, callback_end_tick=15.0,
                                ebs_end_tick=14.0))["result"],
            "event_order_invalid")

    def test_r2_35_same_tick_requires_explicit_order_evidence(self):
        positive = self._positive()
        same_scan_tick = dataclasses.replace(
            positive,
            scan_reads=(positive.scan_reads[0],
                        dataclasses.replace(positive.scan_reads[1], tick=10.0),
                        *positive.scan_reads[2:]))
        self.assertEqual(replay.replay_dynamic_cleanup(same_scan_tick)["result"],
                         "same_tick_ambiguous")
        with_edge = dataclasses.replace(
            same_scan_tick,
            order_evidence=(self._order_edge("scan_0", "scan_1"),))
        self.assertEqual(replay.replay_dynamic_cleanup(with_edge)["result"],
                         "consistent_with_apss_link_reset_model")

        same_return_tick = dataclasses.replace(positive, callback_end_tick=13.0)
        self.assertEqual(replay.replay_dynamic_cleanup(same_return_tick)["result"],
                         "same_tick_ambiguous")
        with_return_edge = dataclasses.replace(
            same_return_tick,
            order_evidence=(self._order_edge("scan_3", "callback_end"),))
        self.assertEqual(replay.replay_dynamic_cleanup(with_return_edge)["result"],
                         "consistent_with_apss_link_reset_model")
        wrong_identity_edge = dataclasses.replace(
            same_scan_tick,
            order_evidence=(dataclasses.replace(
                self._order_edge("scan_0", "scan_1"), request_id="other-request"),))
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_identity_edge)["result"],
                         "order_evidence_identity_mismatch")

    def test_r2_35_reset_writes_must_be_bound_to_request_and_layout(self):
        positive = self._positive()
        self.assertEqual(replay.replay_dynamic_cleanup(
            dataclasses.replace(positive, reset_writes=()))["result"],
            "missing_reset_writes")
        self.assertEqual(replay.replay_dynamic_cleanup(
            dataclasses.replace(positive, reset_writes=positive.reset_writes[:3]))["result"],
            "reset_writes_invalid")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive,
            reset_writes=(dataclasses.replace(positive.reset_writes[0], value=1),
                          *positive.reset_writes[1:])))["result"],
            "reset_value_nonzero")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive,
            reset_writes=(positive.reset_writes[0],
                          dataclasses.replace(positive.reset_writes[1],
                                              writer="local-other"),
                          *positive.reset_writes[2:])))["result"],
            "reset_writer_mismatch")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive,
            reset_writes=(dataclasses.replace(positive.reset_writes[0],
                                              request_id="other-request"),
                          *positive.reset_writes[1:])))["result"],
            "reset_binding_mismatch")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive,
            reset_writes=(dataclasses.replace(positive.reset_writes[0],
                                              target_object="other-object"),
                          *positive.reset_writes[1:])))["result"],
            "reset_binding_mismatch")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive,
            reset_writes=(dataclasses.replace(positive.reset_writes[0],
                                              target_name="mpss"),
                          *positive.reset_writes[1:])))["result"],
            "reset_binding_mismatch")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive,
            reset_writes=(dataclasses.replace(positive.reset_writes[0],
                                              address=positive.reset_writes[0].address + 0x100),
                          *positive.reset_writes[1:])))["result"],
            "reset_descriptor_mismatch")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive, reset_writes=tuple(reversed(positive.reset_writes))))["result"],
            "reset_writes_out_of_order")
        reverse_time = (positive.reset_writes[0],
                        dataclasses.replace(positive.reset_writes[1], tick=2.5),
                        *positive.reset_writes[2:])
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive, reset_writes=reverse_time))["result"],
            "reset_writes_out_of_order")
        mixed_source = (
            dataclasses.replace(positive.reset_writes[0], source="captured-remote-reset"),
            *positive.reset_writes[1:])
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive, reset_writes=mixed_source))["result"],
            "mixed_observation_source")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive,
            reset_writes=(dataclasses.replace(positive.reset_writes[0],
                                              boot_id="boot-B"),
                          *positive.reset_writes[1:])))["result"],
            "cross_boot_or_retry")
        self.assertEqual(replay.replay_dynamic_cleanup(dataclasses.replace(
            positive,
            reset_writes=tuple(dataclasses.replace(w, model_only=False)
                               for w in positive.reset_writes)))["result"],
            "mixed_record_origin")

        result = replay.replay_dynamic_cleanup(positive)
        self.assertTrue(result["reset_write_model_only"])
        self.assertEqual(result["reset_write_addresses"],
                         [0xAA5004, 0xAA5000, 0xAA5104, 0xAA5100])
        self.assertFalse(result["production_allowed"])

    def test_r2_36_captured_layout_requires_mapping_and_nonoverlapping_ranges(self):
        valid = self._captured_positive(tx_base=0x778200, rx_base=0x778900)
        result = replay.replay_dynamic_cleanup(valid)
        self.assertEqual(result["result"], "consistent_with_apss_link_reset_model")
        self.assertEqual(result["record_origin"], "captured-remote")
        self.assertEqual(result["descriptor_address_domain"], "ap-fifo")
        self.assertTrue(result["descriptor_mapping_verified"])
        self.assertEqual(result["reset_write_addresses"],
                         [0x778204, 0x778200, 0x778904, 0x778900])

        # No hard-coded +0x100 relationship is required for a verified layout.
        spaced = self._captured_positive(tx_base=0x778200, rx_base=0x778a00)
        self.assertEqual(replay.replay_dynamic_cleanup(spaced)["result"],
                         "consistent_with_apss_link_reset_model")

        overlap = self._captured_positive(tx_base=0x778200, rx_base=0x778204)
        self.assertEqual(replay.replay_dynamic_cleanup(overlap)["result"],
                         "reset_descriptor_overlap")
        misaligned = self._captured_positive(tx_base=0x778201, rx_base=0x778901)
        self.assertEqual(replay.replay_dynamic_cleanup(misaligned)["result"],
                         "reset_descriptor_misaligned")
        outside = self._captured_positive(tx_base=0xAA5000, rx_base=0xAA5100)
        self.assertEqual(replay.replay_dynamic_cleanup(outside)["result"],
                         "reset_descriptor_out_of_fifo")

        unverified = dataclasses.replace(
            valid,
            descriptor_layout=dataclasses.replace(valid.descriptor_layout,
                                                  mapping_verified=False))
        self.assertEqual(replay.replay_dynamic_cleanup(unverified)["result"],
                         "real_layout_unverified")
        bad_domain = dataclasses.replace(
            valid,
            descriptor_layout=dataclasses.replace(valid.descriptor_layout,
                                                  address_domain="host-mock"))
        self.assertEqual(replay.replay_dynamic_cleanup(bad_domain)["result"],
                         "real_layout_domain_invalid")
        wrong_map = dataclasses.replace(
            valid,
            descriptor_layout=dataclasses.replace(valid.descriptor_layout,
                                                  mapped_fifo_base=0x779000))
        self.assertEqual(replay.replay_dynamic_cleanup(wrong_map)["result"],
                         "real_layout_mapping_mismatch")

    def test_r2_36_synthetic_and_captured_origin_must_match_model_marker(self):
        synthetic = self._positive()
        fake_capture = dataclasses.replace(
            synthetic,
            descriptor_layout=dataclasses.replace(
                synthetic.descriptor_layout, model_only=False,
                address_domain="ap-fifo", mapping_source="claimed-capture",
                mapping_verified=True, mapped_fifo_base=self.BASE,
                mapped_fifo_size=self.SIZE),
            reset_writes=tuple(dataclasses.replace(w, model_only=False)
                               for w in synthetic.reset_writes))
        self.assertEqual(replay.replay_dynamic_cleanup(fake_capture)["result"],
                         "record_origin_mismatch")

        captured = self._captured_positive()
        synthetic_marked_capture = dataclasses.replace(
            captured,
            baseline=dataclasses.replace(captured.baseline, source=self.SOURCE),
            publish=dataclasses.replace(captured.publish, source=self.SOURCE),
            scan_reads=tuple(dataclasses.replace(r, source=self.SOURCE)
                             for r in captured.scan_reads),
            stability=dataclasses.replace(
                captured.stability, source=self.SOURCE,
                snapshots=tuple(dataclasses.replace(x, source=self.SOURCE)
                                for x in captured.stability.snapshots)),
            reset_writes=tuple(dataclasses.replace(w, source=self.SOURCE)
                               for w in captured.reset_writes))
        self.assertEqual(replay.replay_dynamic_cleanup(synthetic_marked_capture)["result"],
                         "record_origin_mismatch")

    def test_r2_36_equal_reset_write_ticks_need_order_edges_and_reject_contradictions(self):
        captured = self._captured_positive(tick_start=4.0, tick_step=0.0)
        self.assertEqual(replay.replay_dynamic_cleanup(captured)["result"],
                         "same_tick_ambiguous")
        edges = tuple(
            self._order_edge(f"reset_write_{index}", f"reset_write_{index + 1}",
                             source="captured-remote-reset")
            for index in range(3))
        ordered = dataclasses.replace(captured, order_evidence=edges)
        result = replay.replay_dynamic_cleanup(ordered)
        self.assertEqual(result["result"], "consistent_with_apss_link_reset_model")
        self.assertEqual(result["record_origin"], "captured-remote")
        contradictory = dataclasses.replace(
            ordered,
            order_evidence=edges + (
                self._order_edge("reset_write_1", "reset_write_0",
                                 source="captured-remote-reset"),))
        self.assertEqual(replay.replay_dynamic_cleanup(contradictory)["result"],
                         "contradictory_order_evidence")

        synthetic_equal = dataclasses.replace(
            self._positive(), reset_writes=tuple(
                dataclasses.replace(w, tick=4.0) for w in self._positive().reset_writes))
        self.assertEqual(replay.replay_dynamic_cleanup(synthetic_equal)["result"],
                         "same_tick_ambiguous")

    def test_r2_35_post_zero_write_through_ebs_is_rejected(self):
        positive = self._positive()
        write = dataclasses.replace(
            positive.reset_writes[0], tick=14.0, value=0x20)
        result = replay.replay_dynamic_cleanup(
            dataclasses.replace(positive, post_zero_writes=(write,)))
        self.assertEqual(result["result"], "post_zero_write")
        self.assertFalse(result["stable_zero"])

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
