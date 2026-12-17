"""Keep the repository default aligned with the OnePlus 5 / iPhone 8 Plus target."""
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / 'profiles/os/ios-16.6.1-20G81/profile.toml'
sys.path.insert(0, str(ROOT / 'scripts'))


class CheeseburgerTargetTests(unittest.TestCase):
    def test_catalog_default_points_to_ios_16_6_1(self):
        catalog = tomllib.loads((ROOT / 'devices.toml').read_text(encoding='utf-8'))
        device = next(item for item in catalog['device'] if item['name'] == 'cheeseburger')
        self.assertEqual(device['soc'], 'MSM8998')
        self.assertEqual(device['os_profile'], 'ios-16.6.1-20G81')
        self.assertEqual(device['repository'], 'local:devices/cheeseburger')
        self.assertEqual(device['revision'], 'working-tree')
        self.assertIn('iPhone 8 Plus', device['title'])

    def test_embedded_board_uses_new_profile_and_external_soc(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertEqual(board['board']['os_profile'], 'ios-16.6.1-20G81')
        self.assertEqual(board['payload']['command_line_length'], 1024)
        self.assertFalse(board['board'].get('example', False))
        self.assertEqual(board['kernel']['config_fragments'][-1], 'os:configs/ios.config')
        feeds = tomllib.loads((ROOT / 'devices/cheeseburger/feeds.toml').read_text(encoding='utf-8'))
        self.assertEqual(feeds['source'][0]['kind'], 'soc')
        self.assertEqual(feeds['source'][0]['git'], 'https://github.com/lss717/UniXNU-msm8998-common.git')
        self.assertEqual(feeds['source'][0]['commit'], '8227828eb1706b51aea9762bd46006328d91db26')

    def test_compact_ufs_nonce_fits_the_final_command_line(self):
        from unixnu.command_line import CommandLineError, compact_ufs_nonce
        from unixnu.payload import check_args as payload_check_args
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        nonce = '668f2993f5c22c0535f8891978d7a01b'
        arguments = [value.replace('cpus=8', 'cpus=1') for value in board['payload']['kernel_args']]
        arguments.append('cufs=' + nonce)
        line = payload_check_args(arguments, board['payload']['command_line_length'])
        self.assertLessEqual(len(line.encode('ascii')) + 1, board['payload']['command_line_length'])
        self.assertIn('cufs=' + nonce, line)
        with self.assertRaises(CommandLineError):
            compact_ufs_nonce('cheeseburger-ufs-challenge=1 cheeseburger-ufs-nonce=' + nonce)

    def test_firmware_uses_pinned_edk2_msm8998_backend(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        firmware = board['firmware']
        self.assertEqual(firmware['backend'], 'edk2-msm8998')
        self.assertEqual(firmware['repository'], 'https://github.com/lss717/edk2-msm8998.git')
        self.assertEqual(firmware['branch'], 'unixnu-cheeseburger')
        self.assertEqual(firmware['commit'], 'f3ca800eaf67a0450ee3445560da463cc0eab05c')
        self.assertEqual(firmware['fd'], 'workspace/Build/cheeseburger/{mode}_CLANG38/FV/MSM8998PKG_UEFI.fd')
        self.assertEqual(firmware['size'], 0x600000)

    def test_watchdog_panic_demotion_uses_adt_without_growing_command_line(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertEqual(board['adt']['defaults']['bytes']['panic-on-crash-disabled'], '01')
        self.assertNotIn('panic_on_crash_disabled', ' '.join(board['payload']['kernel_args']))
        series = (ROOT / 'devices/cheeseburger/patches/xnu/series').read_text(encoding='utf-8').splitlines()
        self.assertIn('cheeseburger-panic-on-crash-disabled.patch', series)
        patch = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-panic-on-crash-disabled.patch').read_text(encoding='utf-8')
        self.assertIn('TUNABLE_DT(bool, panic_on_crash_disabled, "/defaults"', patch)
        self.assertIn('if (p == initproc)', patch)
        self.assertIn('panic_on_crash_disabled', patch)

    def test_desktop_observe_patch_contract(self):
        series = (ROOT / 'devices/cheeseburger/patches/xnu/series').read_text(encoding='utf-8').splitlines()
        self.assertIn('cheeseburger-desktop-observe.patch', series)
        self.assertIn('cheeseburger-cryptex-union.patch', series)
        self.assertLess(series.index('cheeseburger-cryptex-union.patch'), series.index('cheeseburger-desktop-observe.patch'))
        cryptex = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-cryptex-union.patch').read_text(encoding='utf-8')
        self.assertIn('native_bindfs_boot_mount', cryptex)
        self.assertIn('MNT_RDONLY | MNT_UNION', cryptex)
        self.assertIn('native_owner_view_prepare', cryptex)
        self.assertIn('native_owner_view_stage', cryptex)
        self.assertIn('/usr/lib/libobjc-trampolines.dylib', cryptex)
        self.assertIn('/System/Library/Frameworks/WebKit.framework/Info.plist', cryptex)
        self.assertNotIn('cheeseburger-panic-policy-probe.patch', series)
        self.assertFalse((ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-panic-policy-probe.patch').exists())
        patch = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-desktop-observe.patch').read_text(encoding='utf-8')
        self.assertIn('cb_obs_note_launchd', patch)
        self.assertIn('cb_obs_note_exec_attempt', patch)
        self.assertIn('cb_obs_note_exec_success', patch)
        self.assertIn('cb_obs_note_exit', patch)
        self.assertIn('CB-OBS %lluMS UP=%u XEC=%u DEM=%u TEST=%u%u STOP=%u MOG=%d', patch)
        self.assertIn('native_mobile_graphics_load_status', patch)
        self.assertIn('BB A=%u O=%u X=%u R=%u V=%u E=%u/%llX@%llu L=%u/%llX@%llu', patch)
        self.assertIn('SB A=%u O=%u X=%u R=%u V=%u E=%u/%llX@%llu L=%u/%llX@%llu', patch)
        self.assertIn('DEM LAST=%s[%d] R=%u/%llX AT=%lluMS', patch)
        self.assertIn('cheeseburger_fb_paint_pattern', patch)
        self.assertIn('cheeseburger_fb_status', patch)
        self.assertIn('DSP ST=%u M=%d I=%u P=%u S=%u RC=%u CL=%u PM=%d CS=%d', patch)
        self.assertIn('DSP V=%u/%u X=%u/%u R=%u BY=%llu VR=%u', patch)
        self.assertIn('DSP R7 S=%llu A=%llu L=%llu D=%u M=%u B=%u', patch)
        self.assertIn('native_legacy_swap_last_descriptor_metacast', patch)
        self.assertIn('native_legacy_swap_last_bounds_ok', patch)
        self.assertIn('cb_obs_redraw_status', patch)
        self.assertIn('CB-LIVE V=%u/%u X=%u/%u R=%u BY=%llu VR=%u', patch)
        self.assertIn('CB-LIVE SB A=%u O=%u X=%u R=%u V=%u', patch)
        self.assertIn('CB-LIVE R7 S=%llu A=%llu L=%llu D=%u M=%u B=%u', patch)
        self.assertIn('CB-LIVE SB A=%u O=%u X=%u R=%u V=%u E=%u/%llX@%llu', patch)
        self.assertIn('CB-LIVE SBT0=%016llX/%016llX/%016llX', patch)
        self.assertIn('CB-LIVE SBT3=%016llX/%016llX/%016llX', patch)
        self.assertIn('CB-LIVE SSR S=%08X B=%016llX', patch)
        self.assertIn('cb_vm_shared_region_get_slide_info(proc_task(p), &slide, &base)', patch)
        self.assertIn('cb_vm_shared_region_get_slide_info(struct task *task, uint32_t *slide', patch)
        self.assertIn('vm_shared_region_get(task)', patch)
        self.assertIn('cb_obs_sb_slide', patch)
        self.assertIn('CB-LIVE SE0=%.52s', patch)
        self.assertIn('cb_obs_capture_bt_for(t)', patch)
        self.assertIn('strcmp(p->p_name, "SpringBoard") == 0', patch)
        self.assertIn('cb_obs_sb_bt', patch)
        self.assertIn('cb_obs_sb_err_buf', patch)
        self.assertIn('DSP M=%08X/%08X/%08X D=%ux%u', patch)
        self.assertIn('DSP S=%ux%u F=%X P=%u', patch)
        self.assertIn('DSP EX=%u LS=%u', patch)
        self.assertIn('DSP EXS=%016llX/%016llX', patch)
        self.assertIn('DSP SP=%u/%d SW=%u/%d ID=%X', patch)
        self.assertIn('DSP W=%08X/%08X/%08X/%08X', patch)
        self.assertIn('DSP AS=%u ZD=%u ZP=%u', patch)
        self.assertIn('DSP AR=%u/%u/%u/%u/%u', patch)
        self.assertIn('DSP PS=%u/%u WH=%ux%u VT=%u VW=%d/%d BT=%u/%d', patch)
        self.assertIn('backtrace_user', patch)
        self.assertIn('BT0=%016llX/%016llX/%016llX', patch)
        self.assertIn('BT3=%016llX/%016llX/%016llX', patch)
        self.assertIn('cb_obs_note_write', patch)
        self.assertIn('CB_OBS_ERR_BYTES', patch)
        self.assertIn('ERR L=%u W=%u', patch)
        self.assertIn('ERR%u=%s', patch)
        self.assertIn('bsd/kern/sys_generic.c', patch)
        self.assertIn('native_owner_view_stage', patch)
        self.assertIn('native_owner_view_status', patch)
        self.assertIn('DSP AZ=%u/%u ASR=%d DP=%u/%d', patch)
        self.assertIn('DSP C0=%s[%u]/%u C1=%s[%u]/%u', patch)
        self.assertIn('DSP C2=%s[%u]/%u', patch)
        self.assertIn('DSP G0=%s[%u] S=%u', patch)
        self.assertIn('DSP G1=%s[%u] S=%u', patch)
        self.assertIn('#define CB_OBS_TARGET_COUNT 4', patch)
        self.assertIn('HP FDR A=%u O=%u X=%u R=%u V=%u E=%u/%llX@%llu', patch)
        self.assertIn('HP BICS A=%u O=%u X=%u R=%u V=%u E=%u/%llX@%llu', patch)
        self.assertIn('exit_reason_get_string_desc', patch)
        self.assertIn('cb_obs_copy_exit_desc', patch)
        self.assertIn('char text[2048]', patch)
        self.assertIn('native_legacy_client_status', patch)
        self.assertIn('native_legacy_external_selector_bits[2]', patch)
        self.assertIn('native_legacy_swap_prepare_calls', patch)
        self.assertIn('native_legacy_swap_submit_calls', patch)
        self.assertIn('native_legacy_state_request_last[5]', patch)
        self.assertIn('native_legacy_live_scheduling', patch)
        self.assertIn('native_legacy_live_width', patch)
        self.assertIn('native_legacy_client_names[4][9]', patch)
        self.assertIn('native_legacy_gate_first_name[9]', patch)
        self.assertIn('native_legacy_dot_pitch_status', patch)
        self.assertIn('native_legacy_swap_validation_reason', patch)
        self.assertIn('native_legacy_swap_last_masks[3]', patch)
        self.assertIn('native_legacy_swap_last_dims[2]', patch)
        self.assertIn('native_legacy_swap_last_surface[4]', patch)
        self.assertIn('native_legacy_transfer_ok', patch)
        self.assertIn('Once the display service has copied a real frame', patch)
        self.assertIn('ml_io_map_unmappable', patch)
        self.assertIn('VM_WIMG_IO', patch)
        self.assertIn('#define CB_FB_HANDOFF_BASE   0x9D400000ULL', patch)
        self.assertIn('#define CB_FB_HANDOFF_WIDTH  1080u', patch)
        self.assertIn('#define CB_FB_HANDOFF_HEIGHT 1920u', patch)
        self.assertIn('#define CB_FB_HANDOFF_ROW    4320u', patch)
        self.assertIn('#define CB_FB_PATTERN_Y      1640u', patch)
        self.assertIn('frame_delays[2] = { 5, 6 }', patch)
        self.assertIn('status_delays[] = { 10, 30, 60, 100, 150, 210, 270 }', patch)
        self.assertIn('cb_obs_note_demotion(p);', patch)
        self.assertIn('panic-on-crash disabled via board default or boot-arg', patch)
        self.assertNotIn('cb_policy_probe_panic', patch)
        self.assertNotIn('CB-POLICY-SNAP', patch)
        self.assertNotIn('thread_call_enter_delayed(reschedule', patch)

    def test_coreanalytics_diag_patch_contract(self):
        series = (ROOT / 'devices/cheeseburger/patches/xnu/series').read_text(encoding='utf-8').splitlines()
        self.assertIn('cheeseburger-ca-diag.patch', series)
        self.assertGreater(series.index('cheeseburger-ca-diag.patch'), series.index('cheeseburger-desktop-observe.patch'))
        patch = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-ca-diag.patch').read_text(encoding='utf-8')
        self.assertIn('com.apple.iokit.CoreAnalytics.user', patch)
        self.assertIn('copyClientEntitlement', patch)
        self.assertIn('is_io_service_open_extended', patch)
        self.assertIn('is_io_connect_method', patch)
        self.assertIn('panic_with_thread_kernel_state', patch)
        self.assertIn('CB-ENT seq=%u amfi=%llx cs=%x pcs=%llx', patch)
        self.assertIn('CB-CA svc=%s res=%x cli=%s', patch)
        self.assertIn('CB-CONN seq=%u cls=%s sel=%x', patch)
        self.assertIn('cb_diag_note_open(service, res, client, owningTask);', patch)
        self.assertIn('cb_diag_note_connect(client, selector);', patch)

    def test_owner_data_mount_uses_current_20g81_seed(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertTrue(board['payload']['adt']['packed_data_ramdisk'])
        self.assertFalse(board['payload']['adt']['persistent_data'])
        config = (ROOT / 'devices/cheeseburger/configs/cheeseburger_defconfig').read_text(encoding='utf-8')
        self.assertIn('CONFIG_XNU_NATIVE_RAM_BLOCK=y', config)
        self.assertIn('CONFIG_XNU_OWNER_DATA_MOUNT=y', config)
        self.assertIn('CONFIG_XNU_OWNER_DATA_VOLUME_UUID="070B0F49-A207-4F38-9742-4BE211E24AA7"', config)
        self.assertNotIn('H965', config)
        self.assertNotIn('F05F9365-CB0A-41FE-9D08-6D4D23635476', config)
        metadata = json.loads(
            (ROOT / 'devices/cheeseburger/data/20G81-firstinstall-seed.json').read_text(encoding='utf-8'))
        self.assertEqual(metadata['build'], '20G81')
        self.assertTrue(metadata['first_install'])
        self.assertFalse(metadata['skip_setup'])
        self.assertEqual(metadata['source']['os_raw_sha256'],
                         'e73ad63b0b782f5e80e8b5ef9384751e34467ff32765d635e0dc2609146a9178')
        self.assertEqual(metadata['source']['os_volume_uuid'], board['root']['os_volume_uuid'])
        self.assertEqual(metadata['final_seed']['volume_uuid'], '070B0F49-A207-4F38-9742-4BE211E24AA7')
        self.assertEqual(metadata['final_seed']['packed_bytes'], 1065152)
        self.assertEqual(metadata['final_seed']['packed_sha256'],
                         '1ac4d9d52cc99e061a4419e4fd87c465b2ef562c18964423f1b527e984653f46')
        self.assertEqual(metadata['final_seed']['container_uuid'], 'E4673FBC-D1C1-4CC6-AA76-B3E92DDC5E5A')
        self.assertEqual(metadata['final_seed']['seed_identity_sha256'],
                         '3ae574563b70d07ec792841f904c32789fcba246b0b8eaf1da9c6589e3df8784')

    def test_persistent_log_worker_and_crash_guards_are_removed(self):
        series = (ROOT / 'devices/cheeseburger/patches/xnu/series').read_text(encoding='utf-8').splitlines()
        for name in ('cheeseburger-persistent-log.patch',
                     'cheeseburger-uioclient-uaf-guard.patch',
                     'cheeseburger-ioreg-uaf-guard.patch'):
            self.assertNotIn(name, series)
            self.assertFalse((ROOT / 'devices/cheeseburger/patches/xnu' / name).exists())
        ufs = (ROOT / 'drivers/CheeseburgerUfs/NativeCheeseburgerUfs.cpp').read_text(encoding='utf-8')
        self.assertNotIn('logWorkerLoop', ufs)
        self.assertNotIn('writeLogWindowBlocks', ufs)
        self.assertNotIn('unixnu_log_panic_flush', ufs)
        self.assertNotIn('early_random', ufs)
        self.assertIn('native_ufs_store_mode', ufs)
        self.assertIn('ml_static_mfree_prepare', ufs)
        display = (ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplayCheeseburger.cpp').read_text(encoding='utf-8')
        self.assertNotIn('UniXNULog', display)

    def test_pure_cpu_legacy_display_build_is_wired(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertIn('GopFramebuffer', board['components']['include'])
        self.assertIn('build-cheeseburger-legacy-display.py', board['kernel']['archives'])
        config = (ROOT / 'devices/cheeseburger/configs/cheeseburger_defconfig').read_text(encoding='utf-8')
        self.assertIn('CONFIG_XNU_NATIVE_LEGACY_DISPLAY=y', config)
        catalog = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))
        framebuffer = next(item for item in catalog['component'] if item['id'] == 'GopFramebuffer')
        self.assertIn('ios-16.6.1-20G81', framebuffer['os_abi'])
        self.assertTrue((ROOT / 'scripts/audit-cheeseburger-legacy-display.py').is_file())
        self.assertTrue((ROOT / 'scripts/build-cheeseburger-legacy-display.py').is_file())
        display = ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplayCheeseburger.cpp'
        self.assertTrue(display.is_file())
        display_source = display.read_text(encoding='utf-8')
        self.assertIn('OriginalLegacyStateRequest request = {0, 1, 0, 1, 0, {0, 0, 0}};', display_source)
        self.assertIn('native_legacy_swap_validation_reason', display_source)
        self.assertIn('native_legacy_swap_last_masks[3]', display_source)
        self.assertIn('native_legacy_swap_last_dims[2]', display_source)
        self.assertIn('native_legacy_swap_last_surface[4]', display_source)
        self.assertIn('native_legacy_swap_last_descriptor_length', display_source)
        self.assertIn('native_legacy_swap_last_descriptor_metacast', display_source)
        self.assertIn('native_legacy_swap_last_bounds_ok', display_source)
        self.assertIn('descriptorLength = memory ? (uint64_t)memory->getLength() : 0;', display_source)
        self.assertIn('native_legacy_surface_bounds(width, height, stride, descriptorLength, descriptorLength)', display_source)
        self.assertNotIn('native_legacy_surface_bounds(width, height, stride, allocation, descriptorLength)', display_source)
        self.assertIn('extern "C" void cb_obs_redraw_status(void);', display_source)
        self.assertIn('bool transferred = false;', display_source)
        self.assertIn('if (transferred) cb_obs_redraw_status();', display_source)
        self.assertIn('source->getLength() >= descriptorLength', display_source)
        self.assertNotIn('source->getLength() >= allocation', display_source)
        self.assertIn('native_legacy_external_selector_bits', display_source)
        self.assertIn('externalMethodGate', display_source)
        self.assertIn('swap_prepare', display_source)
        self.assertIn('swap_submit', display_source)
        self.assertIn('native_legacy_original_apply_state_request', display_source)
        self.assertIn('native_legacy_original_swap_submit', display_source)
        self.assertIn('native_legacy_state_request_last', display_source)
        self.assertIn('native_legacy_client_names', display_source)
        self.assertIn('native_legacy_gate_first_name', display_source)
        self.assertIn('native_legacy_dot_pitch_status', display_source)
        self.assertIn('native_legacy_live_width', display_source)
        self.assertIn('proc_selfname', display_source)
        self.assertIn('hz > 60 && hz <= 240', display_source)
        self.assertIn('kLegacyScheduling', display_source)
        build_script = (ROOT / 'scripts/build-cheeseburger-legacy-display.py').read_text(encoding='utf-8')
        self.assertIn('virtual int swap_submit(void *,IOUserClient *)', build_script)
        self.assertIn('virtual int externalMethodGate(uint32_t)', build_script)
        self.assertIn('virtual IOReturn supportedFrameInfo(uint32_t,uint32_t *,char *)=0;', build_script)
        self.assertNotIn('supportedFrameInfo(uint32_t,uint32_t *,char *,uint32_t *)', build_script)
        self.assertIn('IOReturn NativeLegacyDisplay::supportedFrameInfo(uint32_t index, uint32_t *count, char *key) {', display_source)
        self.assertNotIn('supportedFrameInfo(uint32_t index, uint32_t *count, char *key, uint32_t *mask)', display_source)
        self.assertNotIn('*mask = 0;', display_source)
        self.assertIn('kLegacyScheduling', build_script)
        self.assertTrue((ROOT / 'devices/cheeseburger/package/LegacyDisplayProbe.cpp').is_file())
        keystore_probe = ROOT / 'devices/cheeseburger/package/KeyStoreProbe.cpp'
        self.assertTrue(keystore_probe.is_file())
        probe_source = (ROOT / 'devices/cheeseburger/package/LegacyDisplayProbe.cpp').read_text(encoding='utf-8')
        self.assertIn('native_keystore_probe();', probe_source)
        keystore_source = keystore_probe.read_text(encoding='utf-8')
        for symbol in ('native_aks_state_enabled', 'native_aks_lock_state', 'native_aks_device_id',
                       'native_aks_opened', 'native_aks_call', 'native_keyevents_open_refused',
                       'native_keyevents_allocate', 'OSMetaClass::preModLoad', 'OSMetaClass::postModLoad'):
            self.assertIn(symbol, keystore_source)
        self.assertIn('sheng-aks-publish', keystore_source)
        self.assertIn('/chosen', keystore_source)
        self.assertIn('unique-chip-id', keystore_source)
        self.assertIn('NativeKeyStoreEvents.late.o', build_script)
        self.assertIn('KeyStoreProbe.o', build_script)
        self.assertIn('__GLOBAL__sub_I_NativeKeyStoreEvents.cpp', build_script)
        self.assertIn('--remove-section=__DATA,__mod_init_func', build_script)
        self.assertIn('drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp', build_script)
        observe = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-desktop-observe.patch').read_text(encoding='utf-8')
        self.assertIn('CB-LIVE R7 S=%llu A=%llu L=%llu D=%u M=%u B=%u AKS=%u/%d/%u/%u', observe)

    def test_firmware_fd_template_uses_release_mode(self):
        from types import SimpleNamespace
        from unixnu import firmware
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        ctx = SimpleNamespace(board=board, work=ROOT / 'out/fixture')
        path = firmware.fd_path(ctx, ROOT / 'uefi-checkout', 'RELEASE')
        self.assertEqual(path, ROOT / 'uefi-checkout/workspace/Build/cheeseburger/RELEASE_CLANG38/FV/MSM8998PKG_UEFI.fd')

    def test_profile_uses_iphone_8_plus_global_identity(self):
        profile = tomllib.loads(PROFILE.read_text(encoding='utf-8'))
        self.assertEqual(profile['os']['xnu_version'], '8796.141.3')
        self.assertEqual(profile['os']['darwin'], '22.6.0')
        self.assertEqual(profile['ipsw']['version'], '16.6.1')
        self.assertEqual(profile['ipsw']['build'], '20G81')
        self.assertEqual(profile['ipsw']['product'], 'iPhone10,2')
        self.assertEqual(profile['ipsw']['device_class'], 'd21ap')
        self.assertEqual(profile['ipsw']['chip_id'], 32789)
        self.assertEqual(profile['ipsw']['board_id'], 4)
        self.assertTrue(profile['ipsw']['url'].endswith('iPhone_5.5_P3_16.6.1_20G81_Restore.ipsw'))
        self.assertEqual(profile['kernel']['prelink']['kernelcache_sha256'],
                         'c0235ada3c3e9f721b31a9aa2ca7c62c63cc088e325b79af6cf9c4b8c41831cf')
        self.assertEqual(profile['adt']['root']['string']['model'], 'iPhone10,2')
        self.assertEqual(profile['adt']['product']['string']['product-name'], 'iPhone 8 Plus')
        self.assertEqual(profile['adt']['product']['string']['artwork-device-idiom'], 'phone')

    def test_embedded_device_is_the_fallback(self):
        from unittest.mock import patch
        from unixnu.cli import parser
        from unixnu.config import Context
        from unixnu.feeds import Module
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            soc = root / 'msm8998'
            soc.mkdir()
            (soc / 'soc.toml').write_text('[soc]\nname = "MSM8998"\n', encoding='utf-8')
            module = Module('soc', 'msm8998', soc, 'test')
            with patch('unixnu.feeds.resolve_soc', return_value=module):
                ctx = Context(parser().parse_args(['status', '--out', str(root / 'out')]))
            self.assertEqual(ctx.device.resolve(), (ROOT / 'devices/cheeseburger').resolve())
            self.assertEqual(ctx.soc.path, soc)

    def test_ci_and_readme_name_the_new_default(self):
        workflow = (ROOT / '.github/workflows/macos.yml').read_text(encoding='utf-8')
        self.assertIn('UNIXNU_DEVICE: ${{ github.workspace }}/devices/cheeseburger', workflow)
        self.assertIn('default: cheeseburger_defconfig', workflow)
        self.assertIn('default: ios-16.6.1-20G81', workflow)
        self.assertNotIn('Check out the device repository', workflow)
        for name in ('README.md', 'README.zh-CN.md'):
            text = (ROOT / name).read_text(encoding='utf-8')
            with self.subTest(name=name):
                self.assertIn('iOS 16.6.1', text)
                self.assertTrue('OnePlus 5' in text or '一加 5' in text)


if __name__ == '__main__':
    unittest.main()
