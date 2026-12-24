"""Private identity handling and the ADT root contract."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))

from unixnu import cli, devicetree, identity
from unixnu.util import Error


class DeviceIdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.values = identity.create(self.root, 'phone1', 'MCB05', 'CH/A')
        self.path = identity.location(self.root, 'phone1')

    def test_default_model(self):
        import device_identity
        with patch.object(device_identity.identity, 'create', return_value=self.values) as create, \
                patch.object(sys, 'argv', ['device_identity.py', 'create', 'phone1']), \
                patch('builtins.print'):
            device_identity.main()
        create.assert_called_once_with(ROOT, 'phone1', 'MCB05', 'CH/A')

    def test_reuse_and_no_overwrite(self):
        with self.assertRaises(Error):
            identity.create(self.root, 'phone1', 'OTHER', '')
        self.assertEqual(identity.load(self.root, 'phone1'), self.values)
        self.assertRegex(self.values['device_serial'], r'^CB5[A-Z2-7]{16}$')
        second = identity.create(self.root, 'phone2', 'MCB05', '')
        self.assertNotEqual(second['device_serial'], self.values['device_serial'])
        self.assertNotIn('region-info', identity.properties(second))

    def test_bad_files_and_aliases(self):
        for alias in ('../phone1', '', 'x/y', 'absent'):
            with self.assertRaises(Error):
                identity.load(self.root, alias)
        self.path.write_text('invalid')
        with self.assertRaises(Error):
            identity.load(self.root, 'phone1')
        self.assertEqual(self.path.read_text(), 'invalid')

    def test_duplicates_and_field_validation(self):
        identity.location(self.root, 'phone2').write_bytes(self.path.read_bytes())
        with self.assertRaises(Error):
            identity.load(self.root, 'phone1')
        for key, value in [('model_number', 'A/B'), ('region_info', 'ch'), ('device_serial', '')]:
            with self.assertRaises(Error):
                identity.properties({**self.values, key: value})

    def test_root_only_and_exact_bytes(self):
        props = list(identity.properties(self.values).items())
        self.assertEqual(dict(props)['model-number'], b'MCB05\0')
        self.assertEqual(dict(props)['region-info'], b'CH/A\0')
        node = devicetree.node
        blob = node('device-tree', props)
        identity.verify(blob, self.values)
        for invalid in (blob[:-5], node('device-tree', props + props),
                        node('device-tree', [], [node('chosen', props)])):
            with self.assertRaises(Error):
                identity.verify(invalid, self.values)

    def test_cli_opt_in(self):
        for command in (['build', 'payload'], ['payload']):
            self.assertIsNone(cli.parser().parse_args(command).device_identity)
            args = cli.parser().parse_args(command + ['--device-identity', 'phone1'])
            self.assertEqual(args.device_identity, 'phone1')
