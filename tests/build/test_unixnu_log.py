"""Tests for the UniXNULog configuration, wire format and host tooling."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))

from unixnu import log as unixnu_log
from unixnu import logconfig, userdata
from unixnu.util import Error


def make_ring(slot_count=255, boot_id=0x1122334455667788, records=()):
    blocks = logconfig.METADATA_BLOCKS + slot_count * logconfig.FIXED_SLOT_KIB * 1024 // logconfig.BLOCK
    window = bytearray(blocks * logconfig.BLOCK)
    meta = unixnu_log.pack_meta_block(
        total_blocks=blocks, slot_count=slot_count, boot_id=boot_id,
        write_sequence=1, newest_slot=max(0, len(records) - 1),
        last_committed_seq=max((item['sequence'] for item in records), default=0))
    window[0:logconfig.BLOCK] = meta
    window[logconfig.BLOCK:2 * logconfig.BLOCK] = meta
    for index, record in enumerate(records):
        start = (logconfig.METADATA_BLOCKS + index * (logconfig.FIXED_SLOT_KIB * 1024 // logconfig.BLOCK)) * logconfig.BLOCK
        slot = unixnu_log.pack_slot(payload=record.get('payload', b''), **{
            key: value for key, value in record.items() if key != 'payload'})
        window[start:start + len(slot)] = slot
    return bytes(window)


class ConfigurationTests(unittest.TestCase):
    def test_cheeseburger_logging_is_single_and_consistent(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertNotIn('log_tail_mib', board['userdata'])
        settings = logconfig.settings(board)
        self.assertTrue(settings['debug'])
        self.assertEqual(settings['ring_bytes'], 32 * 1024 * 1024)
        self.assertEqual(settings['slot_count'], 255)
        self.assertEqual(settings['sink_mask'], 3)
        adt = logconfig.adt_node(board)
        self.assertEqual(adt['u32']['debug'], 1)
        self.assertEqual(adt['u32']['sinks'], 3)
        self.assertEqual(adt['u32']['interval-ms'], 60000)
        self.assertEqual(adt['u32']['usb-stable-ms'], 2000)
        self.assertEqual(adt['u32']['usb-stall-ms'], 1500)
        self.assertEqual(adt['u32']['usb-min-completions'], 8)
        self.assertEqual(adt['u64']['ring-bytes'], 32 * 1024 * 1024)
        for name in adt['u32']:
            self.assertLessEqual(len(name.encode()), 31)

    def test_debug_false_has_no_window_and_zero_sinks(self):
        settings = logconfig.settings({'logging': {'debug': False, 'sinks': ['disk', 'usb']}})
        self.assertFalse(settings['debug'])
        self.assertIsNone(logconfig.window(settings, 52840607744))
        node = logconfig.adt_node({'logging': {'debug': False, 'sinks': ['disk', 'usb']}})
        self.assertEqual(node['u32']['debug'], 0)
        self.assertEqual(node['u32']['sinks'], 0)
        self.assertEqual(node['u64']['ring-bytes'], 0)

    def test_invalid_settings_are_rejected(self):
        for spec in (
            {'debug': 'yes'}, {'debug': True, 'ring_mib': 0},
            {'debug': True, 'slot_kib': 64}, {'debug': True, 'sinks': ['serial']},
            {'debug': True, 'interval_ms': 0}, {'debug': True, 'unknown': 1},
        ):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                logconfig.settings({'logging': spec})

    def test_window_geometry_uses_packed_partition_end(self):
        board = {'logging': {'debug': True, 'ring_mib': 32}}
        window = userdata.logging_window(board, 52840607744)
        self.assertEqual(window['offset'], 52840607744 - 32 * 1024 * 1024)
        self.assertEqual(window['geometry'], {
            'magic': 'UNXNLG1', 'version': 1, 'metadata_blocks': 32,
            'slot_blocks': 32, 'slot_count': 255})
        with self.assertRaises(Error):
            userdata.logging_window({'userdata': {'log_tail_mib': 32}}, 52840607744)


class RingFormatTests(unittest.TestCase):
    def test_full_snapshot_replaces_and_crc_damage_is_skipped(self):
        ring = make_ring(records=[
            {'boot_id': 0x1122334455667788, 'sequence': 1, 'payload': b'old\n', 'flags': 1},
            {'boot_id': 0x1122334455667788, 'sequence': 2, 'payload': b'new\n', 'flags': 2},
            {'boot_id': 0x1122334455667788, 'sequence': 3, 'payload': b'more\n', 'flags': 1},
        ])
        parsed = unixnu_log.parse_ring(ring, 0x1122334455667788)
        text, gaps = unixnu_log.decode_records(parsed['records'], parsed['selected_boot'])
        self.assertEqual(text, b'new\nmore\n')
        self.assertEqual(gaps, [])
        damaged = bytearray(ring)
        damaged[(logconfig.METADATA_BLOCKS + 32) * logconfig.BLOCK + unixnu_log.SLOT_HEADER + 1] ^= 1
        parsed = unixnu_log.parse_ring(bytes(damaged))
        self.assertEqual(parsed['corrupt_slots'], 1)
        text, gaps = unixnu_log.decode_records(parsed['records'])
        self.assertEqual(gaps, [{'after': 1, 'before': 3}])

    def test_dual_header_falls_back_to_one_valid_copy(self):
        ring = bytearray(make_ring(records=[
            {'boot_id': 7, 'sequence': 1, 'payload': b'log\n', 'flags': 2}]))
        ring[12] ^= 0xFF
        parsed = unixnu_log.parse_ring(bytes(ring), 7)
        self.assertEqual(parsed['header']['copy'], 'B')
        self.assertEqual(parsed['header_errors'], ['header A: UNXNLG1 metadata CRC mismatch'])

    def test_multiple_boots_do_not_mix(self):
        ring = make_ring(records=[
            {'boot_id': 1, 'sequence': 1, 'payload': b'one\n', 'flags': 2},
            {'boot_id': 2, 'sequence': 1, 'payload': b'two\n', 'flags': 2},
        ])
        one = unixnu_log.parse_ring(ring, 1)
        two = unixnu_log.parse_ring(ring, 2)
        self.assertEqual(unixnu_log.decode_records(one['records'], 1)[0], b'one\n')
        self.assertEqual(unixnu_log.decode_records(two['records'], 2)[0], b'two\n')

    def test_usb_frame_round_trip_and_stream_fragmentation(self):
        frame = unixnu_log.pack_usb_frame({'boot_id': 0x1234, 'sequence': 9,
                                           'payload': b'hello UXNL1\n'})
        self.assertEqual(len(frame), 32 + len(b'hello UXNL1\n'))
        parsed, end = unixnu_log.parse_usb_frame(frame + b'junk')
        self.assertEqual(end, len(frame))
        self.assertEqual(parsed['payload'], b'hello UXNL1\n')
        decoder = unixnu_log.UsbStreamDecoder()
        self.assertEqual(list(decoder.feed(frame[:7])), [])
        records = list(decoder.feed(frame[7:] + frame))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]['sequence'], 9)

    def test_merge_deduplicates_and_prefers_usb_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            ring_path = base / 'ring.bin'
            ring_path.write_bytes(make_ring(boot_id=7, records=[
                {'boot_id': 7, 'sequence': 1, 'payload': b'a', 'source': 'disk'},
                {'boot_id': 7, 'sequence': 2, 'payload': b'b', 'source': 'disk'}]))
            live_path = base / 'live.bin'
            live_path.write_bytes(unixnu_log.pack_usb_frame(
                {'boot_id': 7, 'sequence': 2, 'payload': b'B'}) +
                unixnu_log.pack_usb_frame({'boot_id': 7, 'sequence': 3, 'payload': b'c'}))
            output = base / 'merged.log'
            args = type('Args', (), {'inputs': [str(live_path), str(ring_path)],
                                     'output': output, 'boot_id': 7})()
            unixnu_log.cmd_merge(args)
            self.assertEqual(output.read_bytes(), b'aBc')

    def test_cli_parser_accepts_log_subcommands(self):
        from unixnu.cli import parser
        args = parser().parse_args(['log', 'decode', '--input', 'ring.bin', '--output', 'out.log'])
        self.assertEqual(args.command, 'log')
        self.assertEqual(args.log_mode, 'decode')


if __name__ == '__main__':
    unittest.main()