from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheeseburgerGpuA2B20Tests(unittest.TestCase):
    def test_reassembler_is_bounded_pure_and_fail_closed(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmReplyReassemblyCore.h').read_text(
            encoding='utf-8')
        for forbidden in ('writeMmio(', 'readMmio(', 'IOMemoryMap', 'IODeviceMemory',
                          'rpmRamBase', '0x778000'):
            self.assertNotIn(forbidden, core)
        for token in ('kRpmReassemblyMaxBytes', 'RpmReassemblyAction::NeedMore',
                      'RpmReassemblyAction::Complete', 'RpmReassemblyReject::Overflow',
                      'RpmReassemblyReject::SizeMismatch',
                      'RpmReassemblyReject::FinalMalformed',
                      'frame.cmd != 9u', 'frame.cmd != 12u',
                      'frame.left != remaining_bytes_ - frame.chunk',
                      'parseRpmReply(words_, words)', 'quarantined_ = true'):
            self.assertIn(token, core)

    def test_owner_transport_integration_is_explicit_opt_in(self):
        owner = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmOwnerDispatchCore.h').read_text(
            encoding='utf-8')
        for token in ('bool enable_reassembly = false',
                      'reassembly_enabled_', 'RpmOwnerDispatchAction::ChunkAccepted',
                      'reassembler_.ingestFrame(', 'reassembler_.active()',
                      'RpmReassemblyAction::Complete', 'queueReplyPayload('):
            self.assertIn(token, owner)
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        self.assertNotIn('CheeseburgerRpmReplyReassemblyCore.h', native)
        self.assertNotIn('RpmReplyReassembler', native)

    def test_host_regression_covers_chunk_boundaries_and_owner_flow(self):
        test = (ROOT / 'tests/macos/cheeseburger_rpm_reply_reassembly_core.cpp').read_text(
            encoding='utf-8')
        for token in ('innerReply', 'chunkFrame', 'UnexpectedContinuation',
                      'MissingContinuation', 'IdentityMismatch', 'ZeroChunk',
                      'Overflow', 'SizeInvalid', 'SizeMismatch', 'FinalMalformed',
                      'AlreadyQuarantined', 'ChunkAccepted',
                      'DroppedPendingReply', 'RpmOwnerDispatchTransport d(',
                      '&RawOwner::submit, &raw, true', 'SharedRpmOwner owner(&d)',
                      'MxVoteManager mx(*channel, 1u, 1000u)',
                      'PASS: GPU-A2b.20 RPM reply chunk reassembly regressions'):
            self.assertIn(token, test)

    def test_wiring_and_design_state_no_hardware_claim(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerRpmReplyReassemblyCore.h"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_rpm_reply_reassembly_core', "
                      "'CheeseburgerRpmReplyReassemblyCore.h')", build)
        doc = ' '.join((ROOT / 'tools/a540/A540-GPU-A2B20-REPLY-REASSEMBLY.md').read_text(
            encoding='utf-8').split())
        for token in ('not wired into `NativeCheeseburgerInput.cpp`',
                      'glink_smem_native_xprt.c:1931-2023',
                      'glink_smem_native_xprt.c:679-771',
                      '2b979ca9db4e61a4d126fecb7f2c2b2cffc5773b960f5facadc72c0e3782d70c',
                      '256 bytes (64 words)', 'enable_reassembly=false',
                      'No mainline integration or device traffic was performed',
                      'not evidence that an on- device RPM reply or GPU vote was observed'):
            self.assertIn(token, doc)


if __name__ == '__main__':
    unittest.main()