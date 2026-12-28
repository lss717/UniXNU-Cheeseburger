"""Reject incomplete EDK II toolchains before kernel work starts."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
from unixnu import firmware, util


class FirmwareToolchainTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve() / 'LLVM tools'
        self.directory.mkdir()
        for name in util.CLANGPDB_TOOLS:
            binary = self.directory / name
            binary.write_text('#!/bin/sh\nexit 0\n')
            binary.chmod(0o755)

    def versions(self, command, **kwargs):
        return 'clang version 23.1.3' if Path(command[0]).name == 'clang' else 'LLD 23.1.3'

    def test_prefix_is_normalized_with_or_without_trailing_slash(self):
        with patch.object(util, 'run', side_effect=self.versions):
            for value in (str(self.directory), str(self.directory) + '/'):
                self.assertEqual(util.validate_clang_bin(value), str(self.directory) + '/')

    def test_missing_compiler_is_rejected_before_invoking_tools(self):
        (self.directory / 'clang').unlink()
        with patch.object(util, 'run') as run, self.assertRaisesRegex(util.Error, 'tool missing'):
            util.validate_clang_bin(self.directory)
        run.assert_not_called()

    def test_nonexecutable_auxiliary_tool_is_rejected(self):
        (self.directory / 'llvm-rc').chmod(0o644)
        with self.assertRaisesRegex(util.Error, 'not executable'):
            util.validate_clang_bin(self.directory)

    def test_mixed_releases_are_rejected(self):
        with patch.object(util, 'run', side_effect=['clang version 21.0.0', 'LLD 23.1.3']):
            with self.assertRaisesRegex(util.Error, 'matching LLVM and LLD'):
                util.validate_clang_bin(self.directory)

    def test_unknown_version_is_rejected(self):
        with patch.object(util, 'run', side_effect=['unknown compiler', 'LLD 23.1.3']):
            with self.assertRaisesRegex(util.Error, 'matching LLVM and LLD'):
                util.validate_clang_bin(self.directory)

    def test_explicit_environment_prefix_is_validated(self):
        ctx = SimpleNamespace(work=self.directory.parent, option=lambda *args: os.environ.get('CLANG_BIN'))
        with patch.dict(os.environ, {'CLANG_BIN': str(self.directory)}):
            with patch.object(util, 'run', side_effect=self.versions):
                firmware.preflight_toolchain(ctx)
        self.assertEqual(ctx.firmware_clang_bin, str(self.directory) + '/')
        (self.directory / 'clang').unlink()
        with patch.dict(os.environ, {'CLANG_BIN': str(self.directory)}):
            with self.assertRaisesRegex(util.Error, 'tool missing'):
                firmware.preflight_toolchain(ctx)

    def test_configured_prefix_is_validated(self):
        ctx = SimpleNamespace(work=self.directory.parent, option=lambda *args: str(self.directory))
        with patch.object(util, 'run', side_effect=self.versions):
            firmware.preflight_toolchain(ctx)
        self.assertEqual(ctx.firmware_clang_bin, str(self.directory) + '/')


class LegacyExceptionPatchCompatibilityTests(unittest.TestCase):
    PATCH = b'--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n'

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.uefi = Path(temporary.name)
        self.patch = self.uefi / firmware._LEGACY_EXCEPTION_PATCH
        self.target = self.uefi / firmware._LEGACY_EXCEPTION_TARGET
        self.patch.parent.mkdir(parents=True)
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(b'line one\r\nline two\r\n')
        self.patch.write_bytes(self.PATCH)
        self.hash = hashlib.sha256(self.PATCH).hexdigest()

    def normalize(self):
        with patch.object(firmware, '_LEGACY_EXCEPTION_PATCH_SHA256', self.hash):
            return firmware._normalize_legacy_exception_patch_source(self.uefi)

    def test_clean_crlf_source_is_normalized_for_the_reviewed_patch(self):
        original = b'line one\r\nline two\r\n'
        self.target.write_bytes(original)
        self.assertTrue(self.normalize())
        self.assertEqual(self.target.read_bytes(), b'line one\nline two\n')

    def test_lf_source_is_left_byte_for_byte_unchanged(self):
        original = b'line one\nline two\n'
        self.target.write_bytes(original)
        self.assertFalse(self.normalize())
        self.assertEqual(self.target.read_bytes(), original)

    def test_mismatched_patch_fails_closed_without_rewriting_source(self):
        original = b'line one\r\nline two\r\n'
        self.target.write_bytes(original)
        with patch.object(firmware, '_LEGACY_EXCEPTION_PATCH_SHA256', '0' * 64):
            with self.assertRaisesRegex(util.Error, 'not the reviewed h237 patch'):
                firmware._normalize_legacy_exception_patch_source(self.uefi)
        self.assertEqual(self.target.read_bytes(), original)

    def test_mixed_line_endings_fail_closed(self):
        original = b'line one\r\nline two\n'
        self.target.write_bytes(original)
        with self.assertRaisesRegex(util.Error, 'mixed line endings'):
            self.normalize()
        self.assertEqual(self.target.read_bytes(), original)

    def test_missing_patch_or_target_is_a_noop(self):
        self.target.unlink()
        self.assertFalse(self.normalize())
        self.patch.unlink()
        self.target.write_bytes(b'text\r\n')
        self.assertFalse(self.normalize())

    def test_edk2_build_runs_compatibility_before_upstream_script(self):
        ctx = SimpleNamespace(
            name='cheeseburger',
            work=self.uefi / 'work',
            tree=self.uefi / 'tree',
            logs=self.uefi / 'logs',
            firmware_clang_bin=str(self.uefi / 'clang-bin') + '/',
            board={'firmware': {
                'backend': 'edk2-msm8998',
                'name': 'edk2-msm8998',
                'script': 'build.sh',
                'device': 'cheeseburger',
                'fd': 'workspace/Build/cheeseburger/{mode}_CLANG38/FV/MSM8998PKG_UEFI.fd',
                'size': 1,
            }},
        )
        fd = self.uefi / ('workspace/Build/cheeseburger/DEBUG_CLANG38/FV/'
                          'MSM8998PKG_UEFI.fd')
        fd.parent.mkdir(parents=True)
        fd.write_bytes(b'F')
        order = []
        run_environments = []
        def fake_run(*args, **kwargs):
            order.append('run')
            run_environments.append(kwargs['env'])

        with patch.object(firmware, 'tool'), \
             patch.object(firmware, 'git', return_value='1700000000'), \
             patch.object(firmware, '_normalize_legacy_exception_patch_source',
                          side_effect=lambda _uefi: order.append('normalize')), \
             patch.object(firmware, 'run', side_effect=fake_run):
            firmware.build_edk2_msm8998(ctx, self.uefi)
        self.assertEqual(order, ['normalize', 'run'])
        prefix = str(self.uefi / 'clang-bin')
        self.assertTrue(run_environments[0]['PATH'].startswith(prefix + os.pathsep))
        self.assertEqual(run_environments[0]['CLANG38_BIN'], prefix + '/')


if __name__ == '__main__':
    unittest.main()
