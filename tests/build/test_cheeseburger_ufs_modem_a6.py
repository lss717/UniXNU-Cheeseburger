from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / 'drivers/CheeseburgerUfs/NativeCheeseburgerUfs.cpp'
CORE = ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssRehearsalCore.h'
PLAN = ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssPlanCore.h'
MANIFEST = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h'


class CheeseburgerUfsModemA6Tests(unittest.TestCase):
    def test_rehearsal_is_default_off_and_isolated_from_strict_modes(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('PE_parse_boot_argn("cufsmodemrehearse"', source)
        self.assertIn('setProperty("ufs-modem-rehearse-requested", modemRehearseEnabled_);', source)
        self.assertIn('kModemRehearseWindowBytes = rehearsal::kWindowBytes', source)
        self.assertIn('kModemRehearseAllocationBytes = rehearsal::kAllocationBytes', source)
        self.assertIn('kModemRehearsePeakBufferBytes == 31236160ULL', source)
        self.assertIn('kModemRehearseWindowBytes == 31154176U', source)

        start_at = source.index('void CheeseburgerUfs::startModemRehearsalIfRequested()')
        start_end = source.index('void CheeseburgerUfs::modemRehearsalThread', start_at)
        start = source[start_at:start_end]
        self.assertIn('if (modemVerifyEnabled_ || modemInspectEnabled_)', start)
        self.assertIn('!rootStorageEnabled_ || !modemCheckEnabled_ || !modemCheckPassed_', start)
        self.assertIn('__atomic_exchange_n(&modemRehearseStarted_', start)
        self.assertIn('kernel_thread_start(&CheeseburgerUfs::modemRehearsalThread', start)

        publish_at = source.index('void CheeseburgerUfs::publishRootWindowsThread')
        publish_end = source.index('\n}\n', publish_at) + 3
        publish = source[publish_at:publish_end]
        self.assertLess(publish.index('owner->publishRootWindows()'),
                        publish.index('owner->startModemRehearsalIfRequested()'))

    def test_rehearsal_reuses_a3_reader_and_a5_plan_without_target_access(self):
        source = DRIVER.read_text(encoding='utf-8')
        run_at = source.index('bool CheeseburgerUfs::runModemRehearsal()')
        run_end = source.index('void CheeseburgerUfs::startModemRehearsalIfRequested()', run_at)
        body = source[run_at:run_end]
        for token in (
            'readModemVerifyBlocks(', 'readModemRehearsalFile(',
            'compileLoadPlan(', 'machine.init(', 'machine.beginSegment()',
            'machine.zeroTail()', 'machine.finishCopy(',
            'machine.finishZero()', 'machine.finish()', 'CUFSMODRHY',
            r'CUFSMODRHY seg=%02u ph=%02u copy file=%s off=%llx fs=%u ms=%u tz=%u gp=%u ok=1\n',
            r'CUFSMODRHY seg=%02u ph=%02u sha256=%s hash=1 dst=1 zero=1 clusters=%u us=%llu ok=1\n',
            r'CUFSMODRHY seg=%02u ph=%02u zero file=- off=%llx fs=0 ms=%u tz=%u gp=%u ok=1\n',
            r'CUFSMODRHY seg=%02u ph=%02u sha256=zero hash=1 dst=1 zero=1 clusters=0 us=0 ok=1\n',
            r'CUFSMODRHY done ok=%u stage=%u reason=%s cleanup=%u segs=%u files=%u zero=%u failed-ph=%u name=%s\n',
            r'CUFSMODRHY bytes file=%llu mem=%llu tail=%llu gaps=%llu span=%llu\n',
            r'CUFSMODRHY res peak=%u win=%u reads=%u blocks=%llu us=%llu\n',
            'ufs-modem-rehearse-cleanup-ok',
        ):
            self.assertIn(token, body)
        self.assertIn('machine->writeSourceChunk(clusterBuffer, take)', source)
        for forbidden in ('issueWrite(', 'issueWriteBlocks(', 'cbScm', 'ScmMemProt',
                          'mapPhysical(', 'IOMemoryDescriptor::withPhysicalAddress',
                          '8d000000ULL', '0x8d000000'):
            self.assertNotIn(forbidden, body)
        self.assertNotIn('modem_region', body)
        self.assertIn('memcmp(b00b01Buffer, mdtBuffer, mdtSize) != 0', body)
        self.assertNotIn('memcmp(b00b01Buffer, b00b01Buffer + b00Size, mdtSize)', body)

    def test_a6c_log_formats_fit_252_character_line_cap_with_margin(self):
        prefix = 'CheeseburgerUfs: '
        timestamp = 't=18446744073709551615 '
        lines = (
            'CUFSMODRHY seg=99 ph=99 copy file=MODEM.B99 off=ffffffffffffffff '
            'fs=4294967295 ms=4294967295 tz=4294967295 gp=4294967295 ok=1',
            'CUFSMODRHY seg=99 ph=99 sha256=' + 'f' * 64 +
            ' hash=1 dst=1 zero=1 clusters=4294967295 us=18446744073709551615 ok=1',
            'CUFSMODRHY seg=99 ph=99 zero file=- off=ffffffffffffffff '
            'fs=0 ms=4294967295 tz=4294967295 gp=4294967295 ok=1',
            'CUFSMODRHY seg=99 ph=99 sha256=zero hash=1 dst=1 zero=1 clusters=0 us=0 ok=1',
            'CUFSMODRHY done ok=0 stage=99 reason=ownership-mismatch cleanup=1 '
            'segs=28 files=25 zero=3 failed-ph=29 name=MODEM.B00+MODEM.B01',
            'CUFSMODRHY bytes file=18446744073709551615 mem=18446744073709551615 '
            'tail=18446744073709551615 gaps=18446744073709551615 span=18446744073709551615',
            'CUFSMODRHY res peak=4294967295 win=4294967295 reads=4294967295 '
            'blocks=18446744073709551615 us=18446744073709551615',
        )
        worst = max(len(timestamp + prefix + line) for line in lines)
        self.assertLessEqual(worst, 220, 'worst log line must retain >=32 bytes under 252')

    def test_bounded_window_and_guard_are_largest_segment_not_112mib(self):
        core = CORE.read_text(encoding='utf-8')
        for token in (
            'constexpr uint32_t kWindowBytes = maxManifestMemSize();',
            'constexpr uint32_t kGuardBytes = 64U;',
            'constexpr uint32_t kAllocationBytes = kWindowBytes + kGuardBytes;',
            'static_assert(kWindowBytes == 31154176U',
            'static_assert(kAllocationBytes < 0x02000000U',
            'RehearsalError::SourceShort', 'RehearsalError::SourceLong',
            'RehearsalError::TailZero', 'RehearsalError::ZeroBytes',
            'RehearsalError::GuardCorrupt', 'RehearsalError::DigestMismatch',
            'RehearsalError::GapMismatch', 'RehearsalError::SegmentOverlap',
            'assignedBytes_', 'gapBytes_',
        ):
            self.assertIn(token, core)
        self.assertNotIn('kTargetBytes *', core)
        self.assertNotIn('IOMalloc(kTargetBytes', core)
        self.assertNotIn('memset(static_cast', core)

    def test_manifest_and_plan_totals_remain_the_audited_200908_contract(self):
        header = MANIFEST.read_text(encoding='ascii')
        self.assertIn('kFileCount == 25', header)
        self.assertIn('kTotalBytes == 56674141ULL', header)
        self.assertIn('kMaxFileBytes == 18860848U', header)
        self.assertIn('17U, 31154176U', header)  # MODEM.B17 mem_size
        plan = PLAN.read_text(encoding='utf-8')
        for token in ('kTargetBase = 0x8d000000ULL', 'kTargetBytes = 0x07000000ULL',
                      'kProgramHeaders = 30U', 'kLoadableSegments = 28U',
                      'kFileSegments = 25U', 'kZeroSegments = 3U'):
            self.assertIn(token, plan)


if __name__ == '__main__':
    unittest.main()
