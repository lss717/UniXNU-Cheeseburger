from pathlib import Path
import json
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
import sys
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_boot_handoff_audit as boot
import cheeseburger_mss_ownership_audit as ownership


def make_settings(rows):
    body = ''.join(
        f'<program filename="{fn}" label="{label}" FileOffsetInSrc="{sector}" '
        f'SizeInByteInSrc="{len(blob)}" Sha256="{boot.sha256_padded(blob)}" />'
        for label, fn, sector, blob in rows)
    return f'<Setting><Program0>{body}</Program0></Setting>\n'


def artifact_rows(*, tz_commands=(0x02000C03, 0x02000C16), tz_version='TZ.TEST',
                  include_abl=True):
    xbl = (b'prefix\0QC_IMAGE_VERSION_STRING=BOOT.XF.TEST\0'
           b'0x80000000, 0x05800000, "Kernel", AddMem, SYS_MEM\n'
           b'0x86000000, 0x00200000, "SMEM", AddMem, MEM_RES\n'
           b'0x94000000, 0x09400000, "DXE Heap", AddMem, SYS_MEM\n'
           b'TzAppsRegnAddr = 0x86D00000\nTzAppsRegnSize = 0x02200000\n')
    tz = (b'prefix\0QC_IMAGE_VERSION_STRING=' + tz_version.encode() +
          b'\0MSS_MPU\0MSS_Q6_MPU\0')
    tz += b'\0' * ((-len(tz)) % 4)
    for index, command in enumerate(tz_commands):
        tz += struct.pack('<IIIIII', command, 1, 1, 0x1C000100 + index * 0x100, 0, 0)
    hyp = b'prefix\0QC_IMAGE_VERSION_STRING=HYP.TEST\0hyp_pil_init_image\0'
    abl = b'prefix\0ABL.TEST\0'
    rows = [
        ('xbl', 'xbl.elf', 1, xbl),
        ('tz', 'tz.mbn', 3, tz),
        ('hyp', 'hyp.mbn', 5, hyp),
    ]
    if include_abl:
        rows.append(('abl', 'abl.elf', 7, abl))
    return rows


def write_fixture(tempdir, rows, dmesg_text=None):
    t = Path(tempdir)
    ops = bytearray(10 * 0x200)
    for _, _, sector, blob in rows:
        ops[sector * 0x200:sector * 0x200 + len(blob)] = blob
    (t / 'image.ops').write_bytes(ops)
    (t / 'settings.xml').write_text(make_settings(rows), encoding='utf-8')
    dmesg_path = None
    if dmesg_text is not None:
        dmesg_path = t / 'dmesg.txt'
        dmesg_path.write_text(dmesg_text, encoding='utf-8')
    return t / 'image.ops', t / 'settings.xml', dmesg_path


DMESG = (
    'Kernel command line: androidboot.serialno=16149951 androidboot.mode=fastboot\n'
    "[0] Reserved memory: reserved region for node 'modem_region@8cc00000': "
    "base 0x000000008d000000, size 112 MiB\n"
    '[0] Removed memory: created DMA memory pool at 0x000000008d000000, size 112 MiB\n'
    '[0] platform 4080000.qcom,mss: assigned reserved memory node modem_region@8cc00000\n'
    '[0] platform 4080000.qcom,mss:qcom,mba-mem@0: assigned reserved memory node '
    'pil_mba_region@94100000\n'
    'pil-q6v5-mss 4080000.qcom,mss: No pas_id found.\n')


class CheeseburgerBootHandoffAuditTests(unittest.TestCase):
    def test_complete_fixture_is_supporting_evidence_only(self):
        rows = artifact_rows()
        with tempfile.TemporaryDirectory() as temp:
            ops, settings, dmesg = write_fixture(temp, rows, DMESG)
            report = boot.audit_boot_artifacts(
                ops, settings, dmesg, '16149951',
                expected_versions={'xbl': 'BOOT.XF.TEST', 'tz': 'TZ.TEST'},
                expected_mp_commands={0x03, 0x16})
            self.assertTrue(report['artifact_set_complete'])
            self.assertTrue(report['artifact_hashes_ok'])
            self.assertTrue(report['version_checks_ok'])
            self.assertTrue(report['xbl_memory_map_parsed'])
            self.assertEqual(report['static_audit_status'], 'complete')
            self.assertEqual(report['xbl']['versions'], ['BOOT.XF.TEST'])
            mmap = report['xbl']['memory_map']
            self.assertFalse(mmap['target_covered_by_named_entry'])
            self.assertEqual(mmap['nearest_lower_entry']['label'], 'SMEM')
            self.assertEqual(mmap['nearest_upper_entry']['label'], 'DXE Heap')
            self.assertEqual(mmap['tz_apps_region']['base'], '0x86d00000')
            dispatch = report['tz']['scm_memory_protection_dispatch']
            self.assertEqual(dispatch['mp_command_count'], 2)
            names = [item['name'] for item in dispatch['mp_commands']]
            self.assertIn('TZ_MEM_PROTECT_GET_PTBL_MEM_SIZE', names)
            self.assertIn('HYP_MEM_PROTECT_ASSIGN', names)
            self.assertFalse(dispatch['ownership_query_command_present'])
            self.assertEqual(dispatch['unknown_mp_commands'], [])
            scm = report['scm_ownership_query_audit']
            self.assertEqual(scm['ownership_query_classification'], 'none')
            self.assertFalse(scm['ownership_query_command_present'])
            self.assertTrue(scm['conclusion_valid'])
            d = report['prior_android_dmesg']
            self.assertTrue(d['serial_match'])
            self.assertEqual(d['androidboot_mode'], 'fastboot')
            self.assertTrue(d['facts']['removed_dma_pool']['present'])
            self.assertTrue(d['facts']['mss_device_assignment']['present'])
            self.assertFalse(d['source_boot_is_current_boot'])
            self.assertEqual(report['classification']['ownership'], 'unknown')
            self.assertFalse(report['classification']['share_reclaim_allowed'])
            self.assertFalse(report['classification']['load_flow_ready'])

            boot_path = Path(temp) / 'boot-audit.json'
            boot_path.write_text(json.dumps(report), encoding='utf-8')
            integrated = ownership.collect(None, None, None, None, boot_path)
            self.assertEqual(integrated['ownership'], 'unknown')
            self.assertFalse(integrated['share_reclaim_allowed'])
            self.assertFalse(integrated['load_flow_ready'])
            summary = integrated['offline_boot_handoff_audit']
            self.assertEqual(summary['ownership_query_classification'], 'none')
            self.assertFalse(summary['mp_ownership_query_command_present'])
            self.assertTrue(summary['query_conclusion_valid'])
            self.assertIn('no per-range ownership-query command', ' '.join(integrated['acquisition_plan']))

    def test_incomplete_or_mismatched_static_evidence_stays_unknown(self):
        cases = [
            ('empty-dispatch', artifact_rows(tz_commands=()), {'xbl': 'BOOT.XF.TEST', 'tz': 'TZ.TEST'}, {0x03, 0x16}),
            ('missing-command', artifact_rows(tz_commands=(0x02000C03,)), {'xbl': 'BOOT.XF.TEST', 'tz': 'TZ.TEST'}, {0x03, 0x16}),
            ('missing-artifact', artifact_rows(include_abl=False), {'xbl': 'BOOT.XF.TEST', 'tz': 'TZ.TEST'}, {0x03, 0x16}),
            ('version-mismatch', artifact_rows(), {'xbl': 'BOOT.XF.OTHER', 'tz': 'TZ.TEST'}, {0x03, 0x16}),
        ]
        for name, rows, expected_versions, expected_commands in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                ops, settings, _ = write_fixture(temp, rows)
                report = boot.audit_boot_artifacts(
                    ops, settings, None,
                    expected_versions=expected_versions,
                    expected_mp_commands=expected_commands)
                self.assertEqual(report['static_audit_status'], 'unknown')
                scm = report['scm_ownership_query_audit']
                self.assertEqual(scm['ownership_query_classification'], 'unknown')
                self.assertIsNone(scm['ownership_query_command_present'])
                self.assertFalse(scm['conclusion_valid'])
                self.assertIn('unknown', scm['conclusion'])
                boot_path = Path(temp) / 'boot-audit.json'
                boot_path.write_text(json.dumps(report), encoding='utf-8')
                integrated = ownership.collect(None, None, None, None, boot_path)
                self.assertFalse(integrated['share_reclaim_allowed'])
                self.assertEqual(integrated['offline_boot_handoff_audit']['ownership_query_classification'], 'unknown')
                self.assertFalse(integrated['offline_boot_handoff_audit']['query_conclusion_valid'])
                self.assertNotIn('exposes no per-range ownership-query command', ' '.join(integrated['acquisition_plan']))

    def test_tampered_artifact_is_reported_not_accepted(self):
        rows = artifact_rows()
        xbl = rows[0][3]
        with tempfile.TemporaryDirectory() as temp:
            ops, settings, _ = write_fixture(temp, rows)
            settings.write_text(settings.read_text(encoding='utf-8').replace(
                boot.sha256_padded(xbl), '0' * 64), encoding='utf-8')
            report = boot.audit_boot_artifacts(
                ops, settings, None,
                expected_versions={'xbl': 'BOOT.XF.TEST', 'tz': 'TZ.TEST'},
                expected_mp_commands={0x03, 0x16})
        self.assertFalse(report['artifact_hashes_ok'])
        self.assertFalse(report['artifacts'][0]['hash_match'])
        self.assertEqual(report['static_audit_status'], 'unknown')
        self.assertFalse(report['classification']['share_reclaim_allowed'])
        self.assertIsNone(report['scm_ownership_query_audit']['ownership_query_command_present'])


if __name__ == '__main__':
    unittest.main()