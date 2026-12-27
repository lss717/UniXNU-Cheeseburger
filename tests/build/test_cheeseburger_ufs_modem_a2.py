from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / 'drivers/CheeseburgerUfs/NativeCheeseburgerUfs.cpp'
PROTOCOL = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerUfsProtocol.h'
HOST_TEST = ROOT / 'tests/macos/cheeseburger_ufs_protocol_host.cpp'


class CheeseburgerUfsModemA2Tests(unittest.TestCase):
    def test_protocol_binds_verified_a0_a1_geometry_without_unique_guid(self):
        source = PROTOCOL.read_text(encoding='utf-8')
        for text in (
            'constexpr uint32_t kModemLun = 4;',
            'constexpr uint64_t kModemDiskBlocks = 1048576ULL;',
            'constexpr uint64_t kModemPartitionFirstLba = 1802ULL;',
            'constexpr uint64_t kModemPartitionLastLba = 29961ULL;',
            'constexpr uint64_t kModemPartitionBlocks = 28160ULL;',
            'constexpr uint64_t kModemPartitionBytes = 115343360ULL;',
            'constexpr uint32_t kModemGptEntryIndex = 10U;',
            'constexpr uint32_t kModemGptEntryCount = 64U;',
            'constexpr uint32_t kModemGptEntrySize = 128U;',
            'constexpr uint16_t kModemFatSectorBytes = 4096U;',
            'constexpr uint8_t kModemFatSectorsPerCluster = 4U;',
            'constexpr uint16_t kModemFatReservedSectors = 1U;',
            'constexpr uint8_t kModemFatCount = 2U;',
            'constexpr uint16_t kModemFatRootEntries = 512U;',
            'constexpr uint16_t kModemFatSizeSectors = 4U;',
            'constexpr uint32_t kModemFatTotalSectors = 28160U;',
            'MPSS.AT.2.0.c4.7-00070-8998_GEN_PACK-2.271073.1.277412.1',
            'MSM8998.LA.1.1.c6-00017-STD.PROD-1.271073.1.277412.1',
        ):
            self.assertIn(text, source)
        self.assertNotIn('92a45736-55b4-fcfd-27d0-2f7a29fa1036', source)
        self.assertIn('gpt_headers_form_verified_pair', source)
        self.assertIn('gpt_entries_verify_and_find_modem', source)
        self.assertIn('fat16_parse_modem_bpb', source)
        self.assertIn('fat16_find_unique_short_entry', source)
        self.assertIn('modem_version_text_valid', source)

    def test_driver_a2_is_default_off_bounded_and_read_only(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('PE_parse_boot_argn("cufsmodem"', source)
        self.assertIn('setProperty("ufs-modem-check-requested", modemCheckEnabled_);', source)
        self.assertIn('kModemMaxDiagnosticReads = 12U', source)
        self.assertIn('kModemMaxDiagnosticBlocks = 24ULL', source)
        self.assertIn('kModemDiagnosticScratchBytes = ufs::kModemFatClusterBytes', source)
        self.assertIn('issueReadCapacity(uint32_t lun, uint64_t *lastLba, uint32_t *blockBytes)', source)
        self.assertIn('issueReadCapacity(ufs::kModemLun, &lastLba, &blockBytes)', source)
        self.assertIn('issueReadCapacity(ufs::kTargetLun, &lastLba, &blockBytes)', source)
        self.assertIn('issueReadBlocks(lba, blocks, ufs::kModemLun)', source)

        start_at = source.index('bool CheeseburgerUfs::start(IOService *provider)')
        stop_at = source.index('void CheeseburgerUfs::stop(IOService *provider)', start_at)
        start_body = source[start_at:stop_at]
        self.assertLess(start_body.index('configureRootStorage()'),
                        start_body.index('runModemPartitionCheck('))
        self.assertLess(start_body.index('runModemPartitionCheck('),
                        start_body.index('registerService();'))
        self.assertIn('if (!rootStorageEnabled_) {\n                        restoreQueue();\n                    }',
                      start_body)
        self.assertIn('if (!transportReady) {\n                    transportReady = bringUpTransport();\n                }',
                      start_body)

        check_at = source.index('bool CheeseburgerUfs::runModemPartitionCheck(')
        check_end = source.index('\nstatic CheeseburgerUfs *gRootStorage', check_at)
        check_body = source[check_at:check_end]
        self.assertIn('issueReadCapacity(ufs::kModemLun', check_body)
        self.assertIn('readModemBlocks(', check_body)
        for forbidden in ('issueWrite(', 'issueWriteBlocks(', 'issueSynchronizeCache(',
                          'SYNCHRONIZE CACHE', 'kmem', 'SCM', 'scm', 'modem_power'):
            self.assertNotIn(forbidden, check_body)
        self.assertIn('IOLockLock(lock_);', source[source.index('bool CheeseburgerUfs::readModemBlocks('):
                                                       source.index('bool CheeseburgerUfs::runModemPartitionCheck(')])
        self.assertIn('IOLockUnlock(lock_);', source[source.index('bool CheeseburgerUfs::readModemBlocks('):
                                                        source.index('bool CheeseburgerUfs::runModemPartitionCheck(')])
        self.assertNotIn('SCM', source)

    def test_a2_is_not_enabled_by_default_or_added_to_kernel_args(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertFalse(any(arg.startswith('cufsmodem=') for arg in board['payload']['kernel_args']))
        for arg in board['payload']['kernel_args']:
            self.assertNotIn('cufsmodem', arg)

    def test_host_tests_cover_valid_and_rejected_a2_inputs(self):
        source = HOST_TEST.read_text(encoding='utf-8')
        for text in (
            'gpt_headers_form_verified_pair',
            'gpt_entries_verify_and_find_modem',
            'duplicate_entries',
            'shifted_entries',
            'fat16_parse_modem_bpb',
            'fat16_cluster_lba',
            'fat16_find_unique_short_entry',
            'modem_version_text_valid',
            'altered_version',
        ):
            self.assertIn(text, source)


if __name__ == '__main__':
    unittest.main()
