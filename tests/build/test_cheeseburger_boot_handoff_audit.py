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


class CheeseburgerBootHandoffAuditTests(unittest.TestCase):
    def test_boot_artifacts_remain_supporting_evidence_only(self):
        xbl = (b'prefix\0QC_IMAGE_VERSION_STRING=BOOT.XF.TEST\0'
               b'0x80000000, 0x05800000, "Kernel", AddMem, SYS_MEM\n'
               b'0x86000000, 0x00200000, "SMEM", AddMem, MEM_RES\n'
               b'0x94000000, 0x09400000, "DXE Heap", AddMem, SYS_MEM\n'
               b'TzAppsRegnAddr = 0x86D00000\nTzAppsRegnSize = 0x02200000\n')
        tz = (b'prefix\0QC_IMAGE_VERSION_STRING=TZ.TEST\0'
              b'MSS_MPU\0MSS_Q6_MPU\0')
        tz += b'\0' * ((-len(tz)) % 4)
        tz += struct.pack('<IIIIII', 0x02000C03, 1, 1, 0x1C000100, 0, 0)
        tz += struct.pack('<IIIIII', 0x02000C16, 0x1117, 0x101, 0x1C000200, 0, 0)
        hyp = b'prefix\0QC_IMAGE_VERSION_STRING=HYP.TEST\0hyp_pil_init_image\0'
        rows = [
            ('xbl', 'xbl.elf', 1, xbl),
            ('tz', 'tz.mbn', 3, tz),
            ('hyp', 'hyp.mbn', 5, hyp),
        ]
        ops = bytearray(8 * 0x200)
        for _, _, sector, blob in rows:
            ops[sector * 0x200:sector * 0x200 + len(blob)] = blob
        dmesg = (
            'Kernel command line: androidboot.serialno=16149951 androidboot.mode=fastboot\n'
            "[0] Reserved memory: reserved region for node 'modem_region@8cc00000': "
            "base 0x000000008d000000, size 112 MiB\n"
            '[0] Removed memory: created DMA memory pool at 0x000000008d000000, size 112 MiB\n'
            '[0] platform 4080000.qcom,mss: assigned reserved memory node modem_region@8cc00000\n'
            '[0] platform 4080000.qcom,mss:qcom,mba-mem@0: assigned reserved memory node '
            'pil_mba_region@94100000\n'
            'pil-q6v5-mss 4080000.qcom,mss: No pas_id found.\n')
        with tempfile.TemporaryDirectory() as temp:
            t = Path(temp)
            (t / 'image.ops').write_bytes(ops)
            (t / 'settings.xml').write_text(make_settings(rows), encoding='utf-8')
            (t / 'dmesg.txt').write_text(dmesg, encoding='utf-8')
            report = boot.audit_boot_artifacts(
                t / 'image.ops', t / 'settings.xml', t / 'dmesg.txt', '16149951')
            self.assertTrue(report['artifact_hashes_ok'])
            self.assertEqual(report['xbl']['versions'], ['BOOT.XF.TEST'])
            mmap = report['xbl']['memory_map']
            self.assertFalse(mmap['target_covered_by_named_entry'])
            self.assertEqual(mmap['nearest_lower_entry']['label'], 'SMEM')
            self.assertEqual(mmap['nearest_upper_entry']['label'], 'DXE Heap')
            self.assertEqual(mmap['tz_apps_region']['base'], '0x86d00000')
            self.assertTrue(report['tz']['mss_xpu_blocks_named']['MSS_MPU'])
            dispatch = report['tz']['scm_memory_protection_dispatch']
            self.assertEqual(dispatch['mp_command_count'], 2)
            names = [item['name'] for item in dispatch['mp_commands']]
            self.assertIn('TZ_MEM_PROTECT_GET_PTBL_MEM_SIZE', names)
            self.assertIn('HYP_MEM_PROTECT_ASSIGN', names)
            self.assertFalse(dispatch['ownership_query_command_present'])
            self.assertEqual(dispatch['unknown_mp_commands'], [])
            d = report['prior_android_dmesg']
            self.assertTrue(d['serial_match'])
            self.assertEqual(d['androidboot_mode'], 'fastboot')
            self.assertTrue(d['facts']['removed_dma_pool']['present'])
            self.assertTrue(d['facts']['mss_device_assignment']['present'])
            self.assertFalse(d['source_boot_is_current_boot'])
            self.assertEqual(report['classification']['ownership'], 'unknown')
            self.assertFalse(report['classification']['share_reclaim_allowed'])
            self.assertFalse(report['classification']['load_flow_ready'])

            boot_path = t / 'boot-audit.json'
            boot_path.write_text(json.dumps(report), encoding='utf-8')
            integrated = ownership.collect(None, None, None, None, boot_path)
            self.assertEqual(integrated['ownership'], 'unknown')
            self.assertFalse(integrated['share_reclaim_allowed'])
            self.assertFalse(integrated['load_flow_ready'])
            self.assertIsNotNone(integrated['offline_boot_handoff_audit'])
            self.assertFalse(integrated['offline_boot_handoff_audit']['target_covered_by_named_xbl_memory_map'])
            self.assertFalse(integrated['offline_boot_handoff_audit']['mp_ownership_query_command_present'])

    def test_tampered_artifact_is_reported_not_accepted(self):
        blob = b'QC_IMAGE_VERSION_STRING=BOOT.BAD\0'
        rows = [('xbl', 'xbl.elf', 1, blob)]
        ops = bytearray(4 * 0x200)
        ops[0x200:0x200 + len(blob)] = blob
        settings = make_settings(rows).replace(boot.sha256_padded(blob), '0' * 64)
        with tempfile.TemporaryDirectory() as temp:
            t = Path(temp)
            (t / 'image.ops').write_bytes(ops)
            (t / 'settings.xml').write_text(settings, encoding='utf-8')
            report = boot.audit_boot_artifacts(t / 'image.ops', t / 'settings.xml', None)
        self.assertFalse(report['artifact_hashes_ok'])
        self.assertFalse(report['artifacts'][0]['hash_match'])
        self.assertFalse(report['classification']['share_reclaim_allowed'])


if __name__ == '__main__':
    unittest.main()