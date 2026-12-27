"""A2b.7 ADT resource derivation, injection and gate replay tests."""
from pathlib import Path
import copy
import importlib.util
import json
import struct
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'scripts' / 'unixnu'))
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))

_spec = importlib.util.spec_from_file_location(
    'a2b7_adt_resource', ROOT / 'scripts' / 'a2b7-adt-resource.py')
resource_tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(resource_tool)
import unixnu.a2b7_adt as gate  # noqa: E402


def adt_node(name: str, properties: dict[str, bytes] | None = None,
             children: list[bytes] | None = None) -> bytes:
    props = [('name', name.encode('ascii') + b'\0')]
    props.extend((properties or {}).items())
    children = children or []
    out = bytearray(struct.pack('<II', len(props), len(children)))
    for key, value in props:
        key_bytes = key.encode('ascii')
        assert len(key_bytes) <= 31 and b'\0' not in key_bytes
        out += struct.pack('<32sI', key_bytes, len(value))
        out += value + bytes(-len(value) % 4)
    out += b''.join(children)
    return bytes(out)


def resource_props() -> dict[str, bytes]:
    return {
        'unixnu,schema': struct.pack('<I', 1),
        'unixnu,board-id': b'oneplus,cheeseburger\0',
        'unixnu,source-path': b'/soc/cpr4-ctrl@5061000\0',
        'unixnu,source-compatible': b'qcom,cpr4-msm8998-v2-mmss-regulator\0',
        'unixnu,fuse-base': struct.pack('<I', 0x00784000),
        'unixnu,fuse-size': struct.pack('<I', 0x00001000),
        'unixnu,fuse-rows': b''.join(struct.pack('<I', row) for row in gate.FUSE_ROWS),
        'unixnu,dtb-sha256': bytes.fromhex(gate.VENDOR_DTB_SHA256),
    }


def make_adt(*, resource_override: dict[str, bytes] | None = None,
             include_resource: bool = True,
             log_values: tuple[int, int, int] = (1, 2, 1),
             root_board: bytes = b'oneplus,cheeseburger\0',
             root_compatible: bytes = b'D21AP\0oneplus,cheeseburger\0qcom,msm8998\0') -> bytes:
    resource_children = []
    if include_resource:
        props = resource_props()
        if resource_override:
            props.update(resource_override)
        resource_children.append(adt_node('unixnu-gpu-qfprom-a2b7', props))
    log = adt_node('unixnu-log', {
        'debug': struct.pack('<I', log_values[0]),
        'sinks': struct.pack('<I', log_values[1]),
        'serial': struct.pack('<I', log_values[2]),
    })
    chosen = adt_node('chosen', children=[log, *resource_children])
    return adt_node('', {
        'compatible': root_compatible,
        'unixnu,board-id': root_board,
    }, [chosen])


class CheeseburgerGpuA2B7AdtTests(unittest.TestCase):
    def setUp(self):
        self.spec = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-a2b7-adt-resource.json').read_text(
                encoding='utf-8'))

    def test_derived_resource_matches_committed_evidence(self):
        dtb = ROOT.parent / 'img' / 'vendor-kernel.dtb'
        if not dtb.is_file():
            self.skipTest('workspace vendor DTB not present')
        self.assertEqual(resource_tool.derive_from_dtb(dtb), self.spec)
        self.assertEqual(self.spec['fuse_base'], 0x00784000)
        self.assertEqual(self.spec['fuse_size'], 0x1000)
        self.assertEqual(self.spec['source_path'], '/soc/cpr4-ctrl@5061000')
        self.assertEqual(self.spec['source_compatible'],
                         'qcom,cpr4-msm8998-v2-mmss-regulator')
        self.assertEqual(self.spec['rows'], [39, 41, 65, 66, 100])
        self.assertEqual(self.spec['dtb_sha256'], gate.VENDOR_DTB_SHA256)

    def test_temporary_board_injection_is_parseable_and_has_no_driver_match(self):
        with tempfile.TemporaryDirectory() as directory:
            board = Path(directory) / 'board.toml'
            board.write_text('schema = 1\n', encoding='utf-8')
            resource_tool.inject_into_board(board, self.spec)
            parsed = tomllib.loads(board.read_text(encoding='utf-8'))
            node = parsed['adt']['chosen']['unixnu-gpu-qfprom-a2b7']
            self.assertEqual(node['u32']['unixnu,schema'], 1)
            self.assertEqual(node['u32']['unixnu,fuse-base'], 0x00784000)
            self.assertEqual(node['u32']['unixnu,fuse-size'], 0x1000)
            self.assertEqual(node['string']['unixnu,source-path'],
                             '/soc/cpr4-ctrl@5061000')
            self.assertNotIn('compatible', node.get('string', {}))
            self.assertNotIn('compatible', node.get('bytes', {}))
            with self.assertRaisesRegex(gate.GateError, 'already contains'):
                resource_tool.inject_into_board(board, self.spec)

    def test_valid_adt_passes_gate_replay(self):
        result = gate.verify_adt_gate(make_adt(), self.spec)
        self.assertTrue(result['ok'])
        self.assertEqual(result['blockers'], [])
        self.assertTrue(result['node_present'])
        self.assertEqual(result['driver_match_properties_present'], [])

    def test_old_package_missing_node_is_rejected(self):
        old = (ROOT.parent / 'img/ab-runs/gpu-a2b7-qfprom-c9820de4-20261227-1640/'
               'payload-adt.bin')
        if not old.is_file():
            self.skipTest('old A2b.7 package ADT not present')
        result = gate.verify_adt_gate(old.read_bytes(), self.spec)
        self.assertFalse(result['ok'])
        self.assertIn('missing-resource-node', result['blockers'])

    def test_mutated_adt_properties_are_rejected(self):
        cases = [
            ({'include_resource': False}, 'missing-resource-node'),
            ({'root_board': b'other-board\0'}, 'root-board-id-mismatch'),
            ({'root_compatible': b'oneplus,cheeseburger\0'}, 'root-compatible-mismatch'),
            ({'log_values': (1, 0, 1)}, 'log-policy-mismatch'),
            ({'resource_override': {'compatible': b'qcom,qfprom\0'}},
             'driver-match-property-compatible'),
            ({'resource_override': {'unixnu,schema': struct.pack('<I', 2)}},
             'resource-schema-mismatch'),
            ({'resource_override': {'unixnu,board-id': b'other\0'}},
             'resource-board-id-mismatch'),
            ({'resource_override': {'unixnu,source-path': b'/soc/x\0'}},
             'resource-source-path-mismatch'),
            ({'resource_override': {'unixnu,source-compatible': b'qcom,x\0'}},
             'resource-source-compatible-mismatch'),
            ({'resource_override': {'unixnu,fuse-base': struct.pack('<I', 0x00780000)}},
             'resource-fuse-base-mismatch'),
            ({'resource_override': {'unixnu,fuse-size': struct.pack('<I', 0x2000)}},
             'resource-fuse-size-mismatch'),
            ({'resource_override': {'unixnu,fuse-rows': struct.pack('<I', 39)}},
             'resource-rows-mismatch'),
            ({'resource_override': {'unixnu,dtb-sha256': bytes(32)}},
             'resource-dtb-digest-mismatch'),
        ]
        for kwargs, blocker in cases:
            result = gate.verify_adt_gate(make_adt(**kwargs), self.spec)
            self.assertFalse(result['ok'], kwargs)
            self.assertIn(blocker, result['blockers'], kwargs)

    def test_committed_pack_replay_records_old_failure_and_new_pass(self):
        replay = json.loads((ROOT / 'tools/a540/evidence/20g81-a2b7-adt-replay.json')
                            .read_text(encoding='utf-8'))
        self.assertFalse(replay['old_package']['gate_replay']['ok'])
        self.assertIn('missing-resource-node',
                      replay['old_package']['gate_replay']['blockers'])
        self.assertEqual(replay['old_package']['boot_gate_replay_error'],
                         'missing-resource-node')
        self.assertTrue(replay['new_package']['gate_replay']['ok'])
        self.assertEqual(replay['new_package']['gate_replay']['blockers'], [])
        self.assertEqual(replay['new_package']['gate_replay']
                         ['driver_match_properties_present'], [])
        self.assertTrue(replay['new_package']['command_line']['ok'])
        self.assertFalse(replay['boundary']['hardware_execution'])
        self.assertFalse(replay['boundary']['hardware_access_proven'])
        self.assertEqual(replay['boundary']['writes'], 0)
        self.assertFalse(replay['boundary']['raw_fuse_rows_committed'])

    def test_command_line_gate_requires_clean_a2b7_args(self):
        base = {'entry': [{'id': 'xnu', 'args': (
            'cufsroot=1 offline-scaler-cpu=1 cb-gpu-a2b7=1 '
            'sheng-data-persist=2')}]}
        self.assertTrue(gate.verify_command_line(base)['ok'])
        for args, blocker in (
                (base['entry'][0]['args'].replace('cb-gpu-a2b7=1', ''), 'a2b7-arg-count'),
                (base['entry'][0]['args'] + ' w1=19', 'w1-present'),
                (base['entry'][0]['args'] + ' cb-gpu-a2b4=1',
                 'conflicting-probe-cb-gpu-a2b4=1')):
            config = copy.deepcopy(base)
            config['entry'][0]['args'] = args
            result = gate.verify_command_line(config)
            self.assertFalse(result['ok'])
            self.assertIn(blocker, result['blockers'])


if __name__ == '__main__':
    unittest.main()
