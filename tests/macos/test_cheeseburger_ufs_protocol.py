import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

class CheeseburgerUfsProtocolTests(unittest.TestCase):
    def test_host_cpp_and_python_formats_cross_check(self):
        compiler = os.environ.get('CXX') or shutil.which('clang++')
        self.assertIsNotNone(compiler, 'clang++ is required for the protocol host test')
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary)
            binary = out / 'protocol-host'
            subprocess.run([
                compiler, '-std=c++17', '-Wall', '-Wextra', '-Werror',
                '-I', str(ROOT / 'drivers/CheeseburgerUfs'),
                str(ROOT / 'tests/macos/cheeseburger_ufs_protocol_host.cpp'),
                '-o', str(binary),
            ], check=True, timeout=60)
            result = subprocess.run([str(binary), str(out)], check=True, capture_output=True, text=True, timeout=30)
            self.assertIn('PASS:', result.stdout)

            nonce = '0123456789abcdef0123456789abcdef'
            generated = out / 'python-challenge.bin'
            subprocess.run([
                os.environ.get('PYTHON', 'python3'), str(ROOT / 'scripts/cheeseburger-ufs-challenge.py'), 'make',
                '--output', str(generated), '--sequence', '0x123456789abcdef0', '--nonce', nonce,
            ], check=True, capture_output=True, text=True, timeout=30)
            self.assertEqual(generated.read_bytes(), (out / 'challenge.bin').read_bytes())

            response = out / 'response-topology.bin'
            inspected = subprocess.run([
                os.environ.get('PYTHON', 'python3'), str(ROOT / 'scripts/cheeseburger-ufs-challenge.py'), 'inspect',
                str(response), '--expected-nonce', nonce, '--challenge', str(out / 'challenge.bin'),
                '--require-valid', '--require-topology-stage',
            ], check=True, capture_output=True, text=True, timeout=30)
            parsed = json.loads(inspected.stdout)
            self.assertEqual(parsed['source'], 'XNU')
            self.assertEqual(parsed['build_id'], 'host-test-build')
            self.assertEqual(parsed['writer_executed'], 1)
            self.assertEqual(parsed['topology_stage'], '4f504f54')
            self.assertTrue(parsed['record_valid'])

            zero_response = out / 'response-stage-zero.bin'
            inspected_zero = subprocess.run([
                os.environ.get('PYTHON', 'python3'), str(ROOT / 'scripts/cheeseburger-ufs-challenge.py'), 'inspect',
                str(zero_response), '--expected-nonce', nonce, '--require-valid',
            ], check=True, capture_output=True, text=True, timeout=30)
            parsed_zero = json.loads(inspected_zero.stdout)
            self.assertEqual(parsed_zero['writer_executed'], 1)
            self.assertEqual(parsed_zero['topology_stage'], '00000000')

if __name__ == '__main__':
    unittest.main()
