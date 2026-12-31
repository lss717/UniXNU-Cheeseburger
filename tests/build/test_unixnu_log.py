"""Tests for USB-only UniXNULog configuration, framing and host tooling."""
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import tomllib
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from unixnu import log as unixnu_log
from unixnu import logconfig
from unixnu import payload as payload_step


class ConfigurationTests(unittest.TestCase):
    def test_cheeseburger_logging_is_usb_only_and_regular_is_explicitly_off(self):
        board = tomllib.loads(
            (ROOT / "devices/cheeseburger/board.toml").read_text(encoding="utf-8"))
        self.assertNotIn("log_tail_mib", board["userdata"])
        self.assertEqual(board["logging"],
                         {"debug": False, "serial": False, "sinks": ["usb"]})
        settings = logconfig.settings(board)
        self.assertFalse(settings["debug"])
        self.assertFalse(settings["serial"])
        self.assertEqual(settings["sinks"], ["usb"])
        self.assertEqual(settings["sink_mask"], 0)
        self.assertEqual(settings["cdc"], 0)
        self.assertEqual(logconfig.adt_node(board),
                         {"u32": {"debug": 0, "sinks": 0, "serial": 0}})

    def test_debug_enable_requires_explicit_usb_selection(self):
        settings = logconfig.settings(
            {"logging": {"debug": True, "serial": False, "sinks": ["usb"]}})
        self.assertTrue(settings["debug"])
        self.assertFalse(settings["serial"])
        self.assertEqual(settings["sink_mask"], 2)
        self.assertEqual(settings["cdc"], 0)
        self.assertEqual(
            logconfig.adt_node({"logging": {"debug": True, "serial": False, "sinks": ["usb"]}}),
            {"u32": {"debug": 1, "sinks": 2, "serial": 0}})

    def test_serial_true_and_debug_true_selects_cdc(self):
        spec = {"logging": {"debug": True, "serial": True, "sinks": ["usb"]}}
        settings = logconfig.settings(spec)
        self.assertTrue(settings["debug"])
        self.assertTrue(settings["serial"])
        self.assertEqual(settings["sink_mask"], 2)
        self.assertEqual(settings["cdc"], 1)
        self.assertEqual(logconfig.adt_node(spec),
                         {"u32": {"debug": 1, "sinks": 2, "serial": 1}})

    def test_all_four_boolean_combinations(self):
        # debug && serial is the only CDC combination; the others are Apple-only.
        for debug in (False, True):
            for serial in (False, True):
                spec = {"logging": {"debug": debug, "serial": serial, "sinks": ["usb"]}}
                settings = logconfig.settings(spec)
                expected = 1 if (debug and serial) else 0
                self.assertEqual(settings["cdc"], expected, (debug, serial))
                self.assertEqual(logconfig.adt_node(spec),
                                 {"u32": {"debug": int(debug),
                                          "sinks": 2 if debug else 0,
                                          "serial": int(serial)}})

    def test_serial_without_usb_sink_is_rejected(self):
        for sinks in ([], ["usb", "usb"]):
            with self.subTest(sinks=sinks), self.assertRaises(ValueError):
                logconfig.settings({"logging": {"debug": True, "serial": True,
                                                "sinks": sinks}})

    def test_absent_or_partial_logging_never_enables_cdc(self):
        self.assertIsNone(logconfig.settings({}))
        self.assertIsNone(logconfig.adt_node({}))
        for spec in ({}, {"debug": True}, {"serial": True}, {"sinks": ["usb"]},
                     {"debug": True, "serial": True}):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                logconfig.settings({"logging": spec})

    def test_debug_false_disables_usb_capture(self):
        settings = logconfig.settings(
            {"logging": {"debug": False, "serial": False, "sinks": ["usb"]}})
        self.assertFalse(settings["debug"])
        self.assertEqual(settings["sink_mask"], 0)
        self.assertEqual(settings["cdc"], 0)
        node = logconfig.adt_node(
            {"logging": {"debug": False, "serial": False, "sinks": ["usb"]}})
        self.assertEqual(node, {"u32": {"debug": 0, "sinks": 0, "serial": 0}})
        self.assertEqual(
            logconfig.settings({"logging": {"debug": True, "serial": False, "sinks": []}})["sink_mask"], 0)

    def test_persistent_or_unknown_settings_are_rejected(self):
        for spec in (
            {"debug": "yes", "serial": False},
            {"debug": False, "serial": "yes"},
            {"sinks": ["disk"]},
            {"sinks": ["disk", "usb"]},
            {"ring_mib": 32},
            {"slot_kib": 128},
            {"panic_flush": True},
            {"unknown": 1},
        ):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                logconfig.settings({"logging": spec})

    def test_userdata_and_flash_paths_do_not_reserve_log_space(self):
        userdata = (ROOT / "scripts/unixnu/userdata.py").read_text(encoding="utf-8")
        flash = (ROOT / "scripts/flash-userdata.py").read_text(encoding="utf-8")
        self.assertNotIn("log_tail", userdata)
        self.assertNotIn("logging_window", userdata)
        self.assertNotIn("log_tail", flash)
        self.assertNotIn("logging_window", flash)
        self.assertFalse((ROOT / "scripts/cheeseburger-logs.py").exists())

    def test_persistent_log_ring_and_guards_are_removed(self):
        self.assertFalse((ROOT / "kits/BootLog/SinkPolicy.h").exists())
        self.assertFalse((ROOT / "kits/BootLog/ScreenStatus.h").exists())
        for name in ("cheeseburger-persistent-log.patch",
                     "cheeseburger-uioclient-uaf-guard.patch",
                     "cheeseburger-ioreg-uaf-guard.patch"):
            self.assertFalse((ROOT / "devices/cheeseburger/patches/xnu" / name).exists())
        format_header = (ROOT / "kits/UniXNULog/UniXNULogFormat.h").read_text(encoding="utf-8")
        self.assertIn("UXNL", format_header)
        self.assertNotIn("UNXNLG1", format_header)
        self.assertNotIn("UNXLSLOT", format_header)
        self.assertNotIn("UNIXNU_LOG_SINK_DISK", format_header)
        self.assertNotIn("MetaHeader", format_header)
        self.assertNotIn("SlotHeader", format_header)


class HostCaptureTests(unittest.TestCase):
    def test_json_row_records_host_receive_time_without_dropping_frame_fields(self):
        record = {"boot_id": 7, "sequence": 4, "flags": 1, "type": 3,
                  "dropped_bytes": 0, "source": "usb", "payload": b"ok"}
        row = unixnu_log.json_row(record, received_at=123.5, host_ms=900)
        self.assertEqual(row["sequence"], 4)
        self.assertEqual(row["received_at"], 123.5)
        self.assertEqual(row["host_ms"], 900)
        self.assertEqual(row["payload_b64"], "b2s=")

    def test_reconnect_match_requires_unique_identity_and_optional_serial(self):
        old = unixnu_log._windows_ports
        try:
            unixnu_log._windows_ports = lambda: [
                {"id": r"USB\VID_1209&PID_0001\AAA", "status": "OK", "port": "COM11", "service": "usbser"},
                {"id": r"USB\VID_1209&PID_0001\BBB", "status": "OK", "port": "COM12", "service": "usbser"},
            ]
            self.assertEqual(unixnu_log.resolve_target_port("1209:0001")[0], None)
            self.assertEqual(unixnu_log.resolve_target_port("1209:0001", "AAA"), ("COM11", None))
            unixnu_log._windows_ports = lambda: [
                {"id": r"USB\VID_1209&PID_0001\AAA", "status": "OK", "port": "COM13", "service": "usbser"},
            ]
            self.assertEqual(unixnu_log.resolve_target_port("1209:0001", "AAA"), ("COM13", None))
        finally:
            unixnu_log._windows_ports = old

    def test_cli_parser_accepts_reconnect_identity_serial(self):
        from unixnu.cli import parser
        args = parser().parse_args(["log", "com", "COM11", "--seconds", "120",
                                    "--output", "live.log", "--reconnect",
                                    "--identity", "1209:0001", "--serial", "AAA"])
        self.assertTrue(args.reconnect)
        self.assertEqual(args.identity, "1209:0001")
        self.assertEqual(args.serial, "AAA")


class UsbFrameTests(unittest.TestCase):
    def test_crc16_ccitt_false_vector_matches_header_contract(self):
        self.assertEqual(unixnu_log.crc16(b"123456789"), 0x29B1)
        header = (ROOT / "kits/UniXNULog/UniXNULogFormat.h").read_text(encoding="utf-8")
        self.assertIn("#define UNIXNU_LOG_USB_HEADER_BYTES 32u", header)
        self.assertIn("#define UNIXNU_LOG_USB_MAX_PAYLOAD 1984u", header)

    def test_usb_frame_round_trip(self):
        frame = unixnu_log.pack_usb_frame({
            "boot_id": 0x1234, "sequence": 9, "dropped_bytes": 0,
            "type": 1, "flags": 0, "payload": b"hello UXNL1\n"})
        self.assertEqual(len(frame), 32 + len(b"hello UXNL1\n"))
        parsed, end = unixnu_log.parse_usb_frame(frame + b"junk")
        self.assertEqual(end, len(frame))
        self.assertEqual(parsed["boot_id"], 0x1234)
        self.assertEqual(parsed["sequence"], 9)
        self.assertEqual(parsed["payload"], b"hello UXNL1\n")

    def test_fragmented_and_coalesced_stream(self):
        first = unixnu_log.pack_usb_frame({
            "boot_id": 7, "sequence": 1, "payload": b"one\n"})
        second = unixnu_log.pack_usb_frame({
            "boot_id": 7, "sequence": 2, "payload": b"two\n"})
        decoder = unixnu_log.UsbStreamDecoder()
        self.assertEqual(list(decoder.feed(first[:7])), [])
        records = list(decoder.feed(first[7:] + second))
        self.assertEqual([record["sequence"] for record in records], [1, 2])
        self.assertEqual(unixnu_log.decode_records(records), b"one\ntwo\n")
        self.assertEqual(unixnu_log.stream_gaps(records), [])

    def test_crc_error_resynchronizes_and_reports_gap(self):
        first = unixnu_log.pack_usb_frame({
            "boot_id": 7, "sequence": 1, "payload": b"one\n"})
        bad = bytearray(unixnu_log.pack_usb_frame({
            "boot_id": 7, "sequence": 2, "payload": b"bad\n"}))
        bad[-1] ^= 0xFF
        third = unixnu_log.pack_usb_frame({
            "boot_id": 7, "sequence": 3, "payload": b"three\n"})
        records = list(unixnu_log.UsbStreamDecoder().feed(first + bad + third))
        self.assertEqual([record["sequence"] for record in records], [1, 3])
        gaps = unixnu_log.stream_gaps(records)
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["expected_sequence"], 2)
        self.assertEqual(gaps[0]["sequence"], 3)

    def test_boot_id_change_resets_gap_detection(self):
        records = list(unixnu_log.UsbStreamDecoder().feed(
            unixnu_log.pack_usb_frame({"boot_id": 1, "sequence": 4, "payload": b"a"}) +
            unixnu_log.pack_usb_frame({"boot_id": 2, "sequence": 1, "payload": b"b"})))
        self.assertEqual(len(records), 2)
        self.assertEqual(unixnu_log.stream_gaps(records), [])

    def test_decode_command_writes_text_and_sidecar(self):
        frame = unixnu_log.pack_usb_frame({
            "boot_id": 9, "sequence": 1, "payload": b"decoded\n"})
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "live.bin"
            output = base / "decoded.log"
            source.write_bytes(frame)
            args = type("Args", (), {
                "input": source, "output": output, "boot_id": None})()
            unixnu_log.cmd_decode(args)
            self.assertEqual(output.read_bytes(), b"decoded\n")
            sidecar = base / "decoded.log.jsonl"
            rows = [json.loads(line) for line in sidecar.read_text().splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["boot_id"], 9)
            self.assertEqual(rows[0]["sequence"], 1)

    def test_cli_parser_accepts_com_and_decode(self):
        from unixnu.cli import parser
        com = parser().parse_args([
            "log", "com", "COM7", "--seconds", "120",
            "--output", "live.log", "--raw-output", "live.bin"])
        self.assertEqual(com.command, "log")
        self.assertEqual(com.log_mode, "com")
        self.assertEqual(com.port, "COM7")
        self.assertEqual(com.finish_frame_ms, 0)
        bounded = parser().parse_args([
            "log", "com", "COM7", "--output", "live.log", "--finish-frame-ms", "250"])
        self.assertEqual(bounded.finish_frame_ms, 250)
        for value in ("-1", "5001", "abc"):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                parser().parse_args([
                    "log", "com", "COM7", "--output", "live.log",
                    "--finish-frame-ms", value])
        decode = parser().parse_args([
            "log", "decode", "--input", "live.bin", "--output", "decoded.log"])
        self.assertEqual(decode.command, "log")
        self.assertEqual(decode.log_mode, "decode")
        self.assertEqual(decode.input, Path("live.bin"))

    def test_partial_frame_candidate_is_not_confused_with_noise(self):
        decoder = unixnu_log.UsbStreamDecoder()
        self.assertFalse(decoder.has_partial_frame())
        list(decoder.feed(b"noise"))
        self.assertFalse(decoder.has_partial_frame())
        decoder = unixnu_log.UsbStreamDecoder()
        frame = unixnu_log.pack_usb_frame({
            "boot_id": 1, "sequence": 1, "payload": b"payload"})
        list(decoder.feed(frame[:12]))
        self.assertTrue(decoder.has_partial_frame())
        list(decoder.feed(frame[12:]))
        self.assertFalse(decoder.has_partial_frame())

    def _run_fake_capture(self, chunks, finish_ms, seconds=0.05):
        class FakeSerialException(Exception):
            pass

        class FakeSerial:
            def __init__(self, *args, **kwargs):
                self.dtr = False
                self.rts = False
                self.index = 0

            def read(self, size):
                time.sleep(0.04)
                if self.index >= len(chunks):
                    return b""
                chunk = chunks[self.index]
                self.index += 1
                return chunk

            def close(self):
                pass

        fake_serial = types.SimpleNamespace(
            Serial=FakeSerial, SerialException=FakeSerialException)
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            output = base / "live.log"
            raw = base / "live.bin"
            args = types.SimpleNamespace(
                port="COMFAKE", seconds=seconds, output=output, raw_output=raw,
                identity=None, serial=None, reconnect=False, frame_timeout=0,
                finish_frame_ms=finish_ms)
            stderr = io.StringIO()
            with mock.patch.dict(sys.modules, {"serial": fake_serial}), \
                    mock.patch("sys.stderr", stderr):
                unixnu_log.cmd_com(args)
            return (output.read_bytes(), raw.read_bytes(),
                    output.with_name(output.name + ".jsonl").read_text(),
                    stderr.getvalue())

    def test_bounded_finish_completes_partial_frame_at_frame_boundary(self):
        frame = unixnu_log.pack_usb_frame({
            "boot_id": 0x1234, "sequence": 7, "payload": b"complete"})
        output, raw, sidecar, stderr = self._run_fake_capture(
            [frame[:13], b"", frame[13:]], finish_ms=500, seconds=0.05)
        self.assertEqual(raw, frame)
        self.assertEqual(output, b"complete")
        rows = [json.loads(line) for line in sidecar.splitlines()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["sequence"], 7)
        self.assertIn("bounded frame finish: completed", stderr)

    def test_bounded_finish_timeout_preserves_partial_raw_bytes(self):
        frame = unixnu_log.pack_usb_frame({
            "boot_id": 0x1234, "sequence": 8, "payload": b"late"})
        partial = frame[:17]
        output, raw, sidecar, stderr = self._run_fake_capture(
            [partial, b"", b"", b"", b"", b"", b""],
            finish_ms=100, seconds=0.05)
        self.assertEqual(raw, partial)
        self.assertEqual(output, b"")
        self.assertEqual(sidecar, "")
        self.assertIn("bounded frame finish: timeout", stderr)


class DebugDisplayControlTests(unittest.TestCase):
    def test_debug_probe_is_automatic_no_reset_only_when_debug_is_on(self):
        off = {}
        self.assertIs(payload_step.configure_debug_probe(off, False), off)
        self.assertEqual(off, {})

        on = {}
        payload_step.configure_debug_probe(on, True)
        self.assertEqual(on, {"entry_probe_no_reset": True})

        explicit = {"entry_probe_reset_delay": 6}
        payload_step.configure_debug_probe(explicit, True)
        self.assertEqual(explicit, {"entry_probe_reset_delay": 6})

        explicit_off = {"entry_probe_no_reset": True}
        payload_step.configure_debug_probe(explicit_off, False)
        self.assertEqual(explicit_off, {"entry_probe_no_reset": True})

    def test_payload_menu_logging_block_carries_debug_without_serial(self):
        for debug in (False, True):
            text = payload_step.config_logging_block(
                {"logging": {"debug": debug, "serial": not debug,
                             "sinks": ["usb"]}})
            parsed = tomllib.loads(text)
            self.assertEqual(parsed, {"logging": {"debug": debug}})
            self.assertNotIn("serial", parsed["logging"])

    def test_debug_controls_are_not_serial_gated(self):
        payload = (ROOT / "scripts/unixnu/payload.py").read_text(encoding="utf-8")
        self.assertIn("logging = logconfig.settings(ctx.board)", payload)
        self.assertIn('debug_enabled = bool(logging and logging["debug"])', payload)
        self.assertIn("\n    configure_debug_probe(probe_spec, debug_enabled)\n", payload)
        self.assertIn("logging_block = config_logging_block(ctx.board)", payload)
        self.assertNotIn('logging["serial"]', payload)

        entry = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/Entry.S").read_text(encoding="utf-8")
        self.assertIn("x6=debug display enabled", entry)
        self.assertIn("cbz x6, 2f", entry)

        darwin = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c").read_text(encoding="utf-8")
        self.assertIn('CompareMem (Name, "unixnu-log", 11)', darwin)
        self.assertIn('AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "debug")', darwin)
        self.assertIn("DebugEnabled ? 1 : 0", darwin)

        patch = (ROOT / "devices/cheeseburger/patches/xnu/cheeseburger-desktop-observe.patch").read_text(encoding="utf-8")
        self.assertIn('SecureDTLookupEntry(NULL, "/chosen/unixnu-log", &log)', patch)
        self.assertIn("cb_obs_debug_enabled = (value == 1U)", patch)
        self.assertIn("__atomic_load_n(&cb_obs_debug_enabled, __ATOMIC_ACQUIRE) == 0", patch)

    def test_serial_hides_only_after_successful_surface_copy(self):
        patch = (ROOT / "devices/cheeseburger/patches/xnu/cheeseburger-desktop-observe.patch").read_text(encoding="utf-8")
        gop = (ROOT / "drivers/GopFramebuffer/NativeLegacyDisplayCheeseburger.cpp").read_text(encoding="utf-8")
        self.assertIn("if (ok) cb_obs_compact_redraw(surface != nullptr && dstNonblack != 0);", gop)
        self.assertIn("if (presented) __atomic_store_n(&cb_first_frame, true", patch)
        self.assertIn("cb_obs_serial_mode = (value == 2U)", patch)
        self.assertIn("cb_obs_serial_mode && __atomic_load_n(&cb_first_frame", patch)
        self.assertIn("if (!cb_background_valid)", patch)
        self.assertIn("((pixel & 0x00fefefeu) >> 1)", patch)
        self.assertIn('snprintf(line1, sizeof(line1), "HB%06uS", seconds)', patch)
        self.assertIn("if (!cb_background) {", patch)

    def test_boot_console_uses_debug_policy(self):
        loader = (ROOT / "package/UniXNUPkg/Library/UniXNULib/Main.c").read_text(encoding="utf-8")
        darwin = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c").read_text(encoding="utf-8")
        self.assertIn("mBootLogEnabled = Config.Debug;", loader)
        self.assertLess(loader.index("if (!mBootLogEnabled)"), loader.index("AsciiVSPrint"))
        self.assertIn('if (DebugEnabled) Print (L"DARWINBOOT: command line', darwin)
        self.assertIn('if (DebugEnabled) {\n    DEBUG ((DEBUG_ERROR,', darwin)

    def test_boot_menu_diag_requires_debug_and_nonempty_retained_value(self):
        config = (ROOT / "package/UniXNUPkg/Library/UniXNULib/Config.c").read_text(encoding="utf-8")
        self.assertIn('Logging         = TomlGet (Root, "logging");', config)
        self.assertIn('Config->Debug   = TomlGetBoolean (Logging, "debug", FALSE);', config)
        self.assertIn("if (!Config->Debug) {", config)
        self.assertIn(r"if (!EFI_ERROR (Status) && (Text[0] != L'\0')) {", config)
        self.assertIn("ApplyBootDiagnostic (Config, Label, ARRAY_SIZE (Label));", config)
        # The residual variable is deliberately not cleared: only its visibility is gated.
        self.assertNotIn("SetVariable (\n    (CHAR16 *)mBootDiagName", config.split("ApplyBootDiagnostic", 1)[1])


if __name__ == "__main__":
    unittest.main()
