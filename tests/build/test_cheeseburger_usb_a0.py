"""Static A0 USB wiring and Apple prelink closure checks."""
from pathlib import Path
import sys
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))

from unixnu import kernel, profiles


class CheeseburgerUsbA0Tests(unittest.TestCase):
    def test_board_selects_regular_apple_usb_and_component(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertIn('CheeseburgerUsb', board['components']['include'])
        self.assertIn('component:CheeseburgerUsb', board['kernel']['archives'])
        self.assertEqual(board['logging'], {'debug': False, 'serial': False, 'sinks': ['usb']})
        self.assertEqual(board['adt']['chosen']['bytes']['cheeseburger-usb-dma'], '00' * 16)
        args = board['payload']['kernel_args']
        self.assertFalse([arg for arg in args if arg.startswith('cheeseburger-usb')])
        self.assertEqual(args.count('cpus=8'), 1)
        self.assertIn('smp=1', args)
        self.assertEqual(board['payload']['adt']['owned_memory_size'], '0x100000000')
        config = (ROOT / 'devices/cheeseburger/configs/cheeseburger_defconfig').read_text(encoding='utf-8')
        self.assertIn('CONFIG_XNU_CHEESEBURGER_USB=y', config)

    def test_board_prelink_appends_wifi_and_usb_roots_without_replacing_profile(self):
        profile = tomllib.loads((ROOT / 'profiles/os/ios-16.6.1-20G81/profile.toml').read_text(encoding='utf-8'))
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        merged = profiles.merge(profile, board)
        base = profile['kernel']['prelink']['roots']
        self.assertEqual(len(base), 28)
        roots = kernel.prelink_roots(merged['kernel']['prelink'])
        self.assertEqual(roots[:len(base)], base)
        self.assertEqual(roots[len(base):], [
            'com.apple.iokit.IO80211Family',
            'com.apple.driver.AppleUSBDeviceMux',
            'com.apple.iokit.IOUSBDeviceFamily',
        ])
        self.assertEqual(len(roots), 31)
        self.assertEqual(len(kernel.prelink_roots({'roots': base, 'roots_append': [
            'com.apple.driver.AppleUSBDeviceMux', 'com.apple.iokit.IOUSBDeviceFamily']})), 30)
        with self.assertRaises(Exception):
            kernel.prelink_roots({'roots': base, 'roots_append': ['x', 'x']})

    def test_dts_describes_msm8998_usb2_resources_and_marks_only_adapter_nodes(self):
        dts = (ROOT / 'devices/cheeseburger/dts/cheeseburger.dts').read_text(encoding='utf-8')
        self.assertIn('compatible = "qcom,gcc-msm8998";', dts)
        self.assertIn('reg = <0x100000 0xb0000>;', dts)
        self.assertIn('compatible = "qcom,msm8998-qusb2-phy";', dts)
        self.assertIn('reg = <0xc012000 0x2a8>;', dts)
        self.assertIn('clocks = <&gcc 121>, <&gcc 170>;', dts)
        self.assertIn('resets = <&gcc 106>;', dts)
        self.assertIn('compatible = "qcom,msm8998-dwc3", "snps,dwc3";', dts)
        self.assertIn('reg = <0xa800000 0xcd00>, <0xa8f8800 0x400>;', dts)
        self.assertIn('reg-names = "core", "qscratch";', dts)
        self.assertIn('interrupts = <0 131 4>;', dts)
        self.assertIn('clocks = <&gcc 32>, <&gcc 116>, <&gcc 71>, <&gcc 118>, <&gcc 117>;', dts)
        self.assertIn('unixnu,adt-name = "qusb2phy";', dts)
        self.assertIn('unixnu,adt-name = "dwc3";', dts)
        # The parent glue stays unexported; only the two actual adapter nodes
        # may appear under /arm-io for the DWC3 probe to bind.
        self.assertNotIn('unixnu,adt-name = "usb3";', dts)

    def test_board_probe_checks_gcc_qusb_and_hands_off_to_native_controller(self):
        source = (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8')
        self.assertIn('kGccCfgNocUsb3Axi = 0x5018', source)
        self.assertIn('kGccUsb30Gdsc = 0xf004', source)
        self.assertIn('kGccUsb30Bcr = 0xf000', source)
        self.assertIn('kGccQusb2PhyPrimBcr = 0x12000', source)
        self.assertIn('kQusb2PllStatus = 0x1a0', source)
        self.assertIn('kDwc3Gsnpsid = 0xc120', source)
        self.assertIn('kDwc3SynopsysIp = 0x55330000U', source)
        self.assertIn('checkGcc()', source)
        self.assertIn('checkQusb()', source)
        self.assertIn('readController()', source)
        self.assertIn('bringUpNative(provider)', source)
        self.assertIn('getDeviceMemoryWithIndex(0)', source)
        self.assertIn('USBDevicePersonality", "Native"', source)
        self.assertIn('OSTypeAlloc(QcomUSBDevice)', source)
        self.assertIn('device->start(this)', source)
        self.assertIn('"cheeseburgerConsole" : "cheeseburgerMux"', source)
        # Private CDC-only diagnostic identity switch (pid.codes 1209:0001,
        # non-unique and not for redistribution).
        self.assertIn('kPrivateCdcTestIdentity', source)
        self.assertIn('{"vendor-id",       {0x09, 0x12, 0x00, 0x00}}', source)
        self.assertIn('{"product-id",      {0x01, 0x00, 0x00, 0x00}}', source)
        self.assertIn('{"device-class",    {0x02, 0x00, 0x00, 0x00}}', source)
        self.assertIn('{"device-subclass", {0x02, 0x00, 0x00, 0x00}}', source)
        self.assertIn('{"device-protocol", {0x00, 0x00, 0x00, 0x00}}', source)

    def test_com_is_standalone_in_debug_and_native_bus_quiesces_handoff(self):
        persona = (ROOT / 'patches/xnu/native-aes-personality.patch').read_text(encoding='utf-8')
        self.assertIn("'ConfigurationType' = cheeseburgerConsole;", persona)
        self.assertIn("'Interfaces' = (CheeseburgerCDCControl, CheeseburgerCDCData);", persona)
        self.assertIn("'ConfigurationType' = cheeseburgerMux;", persona)
        self.assertIn("'Interfaces' = (AppleUSBMux);", persona)
        # AMDS reads the Apple platform-capability descriptor's uniqueDeviceID
        # as the host UDID. Without it AMDS falls back to the 10-character USB
        # serial and looks up the wrong pairing record.
        udid = "'ffffffffffffffffffffffffffffffffffffffff'"
        self.assertEqual(persona.count("'uniqueDeviceID' = " + udid + ";"), 2)
        self.assertNotIn('cheeseburgerComposite', persona)
        console = (ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBConsole.cpp').read_text(encoding='utf-8')
        self.assertIn('isEqualTo("CheeseburgerCDCControl")', console)
        self.assertIn('self!=__atomic_load_n(&controlOwner', console)
        self.assertIn('nativeClearControlHandler(this)', console)
        self.assertIn('retireStale()', console)
        self.assertNotIn('peerSessionChanged', console)
        self.assertNotIn('Mi6CDCControl', console)
        log_source = (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsbLog.cpp').read_text(encoding='utf-8')
        self.assertIn('UniXNULogRing', log_source)
        self.assertIn('unixnu_log_capture_kprintf', log_source)
        self.assertIn('captureMuxLine', log_source)
        self.assertIn('handleMuxTCPInput', log_source)
        self.assertIn('cheeseburger_iolog_tail', log_source)
        self.assertIn('debug_requested', (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8'))
        self.assertIn('cheeseburger_usb_read_le32(', (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8'))
        self.assertIn('ml_usb_console_marker', log_source)
        self.assertIn('ml_usb_console_tx_complete', console)
        self.assertIn('cheeseburger_usb_panic_snapshot', log_source)
        self.assertIn('native_ui_com_telemetry', log_source)
        self.assertIn('appendTextLimited', log_source)
        self.assertIn('p=appendText(p," ui=");p=appendTextLimited(p,payloadEnd,uiSummary);', log_source)
        xnu_patch = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-unixnu-usb-log.patch').read_text(encoding='utf-8')
        self.assertIn('unixnu_log_capture_kprintf', xnu_patch)
        self.assertIn('unixnu_log_cpu_tick', xnu_patch)
        self.assertIn('unixnu_log_sample_processes', xnu_patch)
        self.assertIn('starts[3]', xnu_patch)
        self.assertIn('exits[3]', xnu_patch)
        self.assertIn('restarts[3]', xnu_patch)
        panic = (ROOT / 'scripts/xnu-panic-screen.c').read_text(encoding='utf-8')
        self.assertIn('USB_PANIC_SNAPSHOT', panic)
        self.assertIn('esr=', panic)
        self.assertIn('far=', panic)
        device = (ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBDevice.cpp').read_text(encoding='utf-8')
        self.assertIn('QuiesceHandoff', device)
        self.assertIn('const auto halt = core.halt();', device)
        self.assertIn('cheeseburger_usb_bus_status', device)
        boot = (ROOT / 'drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c').read_text(encoding='utf-8')
        self.assertIn('cheeseburger-usb-dma', boot)
        self.assertIn('AllocateMaxAddress', boot)
        self.assertIn('USB_DMA_POOL_BYTES', boot)
        self.assertIn('setProperty("ConfigurationType"', device)
        dma = (ROOT / 'drivers/CheeseburgerUsb/native/USBIODMA.h').read_text(encoding='utf-8')
        self.assertIn('uint64_t mask = (UINT64_C(1) << addressBits()) - 1;', dma)
        self.assertIn('static_cast<UInt8>(addressBits())', dma)
        self.assertIn('CheeseburgerDmaPool::allocate', dma)
        self.assertIn('CheeseburgerDmaPool::release', dma)
        self.assertNotIn('IOOptionBits options = kIODirectionInOut | kIOMemoryPhysicallyContiguous |', dma)
        self.assertIn('allocationStage', dma)
        self.assertIn('uint8_t staging[256];', dma)
        self.assertIn('copyToPool(', dma)
        self.assertIn('copyFromPool(', dma)
        self.assertIn('cheeseburger_usb_irq_count, diag', device)
        self.assertIn('configureDmaPool()', device)
        self.assertIn('kCheeseburgerUsbErrorDmaPool', device)
        provider = (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8')
        self.assertIn('OSKextLoadKextWithIdentifier', provider)
        self.assertIn('com.apple.iokit.IOUSBDeviceFamily', provider)
        self.assertIn('kCheeseburgerUsbErrorDeviceFamilyLoad', provider)
        # USB2-only QSCRATCH glue: UTMI as pipe clock, VBUS/session override
        # and the live DWC3 snapshot used by the U1 page.
        self.assertIn('selectUtmiAsPipeClock', provider)
        self.assertIn('enableVbusOverride', provider)
        self.assertIn('kQscratchPipeUtmiClkSel', provider)
        self.assertIn('kQscratchPipeUtmiClkDis', provider)
        self.assertIn('kQscratchSwSessvldSel', provider)
        self.assertIn('kQscratchUtmiOtgVbusValid', provider)
        self.assertIn('kQscratchLane0PwrPresent', provider)
        self.assertIn('kDwc3QscratchSsPhyCtrl', provider)
        self.assertIn('prepareDeviceHandoff', provider)
        self.assertIn('scratchRead', provider)
        self.assertIn('phyRead', provider)
        self.assertIn('reinitQusb2Phy', provider)
        self.assertIn('usbBlockReset', provider)
        self.assertIn('kGccUsb30Bcr, 1U', provider)
        self.assertIn('kCheeseburgerQusb2Init', provider)
        self.assertIn('kQusb2PortTune1', provider)
        self.assertIn('kQusb2PortTune2', provider)
        self.assertIn('kGccQusb2PhyPrimBcr', provider)
        self.assertIn('cheeseburger_usb_bus_regs', provider)
        self.assertIn('publishBusRegisters', device)
        self.assertIn('cheeseburger_usb_poll_count', device)
        self.assertIn('cheeseburger_usb_ctl_diag', device)
        self.assertIn('cheeseburger_usb_last_event', device)
        self.assertIn('cheeseburger_usb_event_count', device)
        self.assertIn('cheeseburger_usb_fault_code', device)
        self.assertIn('markFault', device)
        self.assertIn('prepareDeviceHandoff', device)
        self.assertIn('cheeseburger_usb_bus_regs', device)
        core = (ROOT / 'drivers/CheeseburgerUsb/native/DWC3Core.h').read_text(encoding='utf-8')
        self.assertIn('io.write(GCTL, ctl | CoreSoftReset);', core)
        self.assertIn('cfg |= 4;', core)
        self.assertIn('io.write(DEVTEN, 7u);', core)
        self.assertIn('eventBytes | EventMask', core)
        self.assertIn('io.delay(100000);', core)
        regs = (ROOT / 'drivers/CheeseburgerUsb/native/DWC3Registers.h').read_text(encoding='utf-8')
        self.assertIn('CoreSoftReset = 1u << 11', regs)

    def test_personality_and_link_paths_are_enabled(self):
        persona = (ROOT / 'patches/xnu/native-aes-personality.patch').read_text(encoding='utf-8')
        self.assertIn("'IOClass'         = CheeseburgerUsb;", persona)
        self.assertIn("'IONameMatch'     = 'qcom,msm8998-dwc3';", persona)
        self.assertIn('XNU_CHEESEBURGER_USB', persona)
        script = (ROOT / 'scripts/build-xnu-4k-baseline.sh').read_text(encoding='utf-8')
        self.assertIn('XNU_CHEESEBURGER_USB must be 0 or 1', script)
        self.assertIn('kern_exit.o_CFLAGS_ADD=-DXNU_CHEESEBURGER_USB=$CHEESEBURGER_USB', script)
        self.assertIn('libCheeseburgerUsb.a', script)
        self.assertIn('-force_load,$CHEESEBURGER_USB_ARCHIVE', script)
        self.assertIn('build/cheeseburger-usb/libCheeseburgerUsb.a', script)

    def test_usb_status_page_is_added_after_preserved_24_phases(self):
        observe = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-desktop-observe.patch').read_text(encoding='utf-8')
        self.assertIn('#define CB_OBS_COMPACT_PHASES 25', observe)
        self.assertIn('cb_obs_format_compact_usb', observe)
        self.assertIn('cheeseburger_usb_stage', observe)
        self.assertIn('U1 s%u e%u id%08X', observe)
        self.assertIn('G%08X Y%08X D%08X S%08X', observe)
        self.assertIn('F%08X X%08X N%08X P%08X', observe)
        for slot in (4, 5, 6, 7, 8, 10):
            self.assertIn('cheeseburger_usb_ctl_diag[%d]' % slot, observe)
        self.assertIn('cheeseburger_usb_last_event', observe)
        self.assertIn('cheeseburger_usb_event_count', observe)
        self.assertIn('cheeseburger_usb_fault_code', observe)
        self.assertIn('A%08X B%08X D%08X E%08X', observe)
        self.assertIn('R%08X F%08X C%u%u', observe)
        self.assertIn('cheeseburger_usb_ctl_diag', observe)
        self.assertIn('cheeseburger_usb_poll_count', observe)
        self.assertIn('cheeseburger_usb_mux_diag', observe)
        self.assertIn('cheeseburger_usb_mux_pkt', observe)
        self.assertIn('cheeseburger_iolog_tail', observe)
        self.assertIn('O%08X/%04X W%04X I%08X/%04X', observe)
        self.assertIn('words[0] == 6U', (ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBDevice.cpp').read_text(encoding='utf-8'))
        self.assertIn('Debug-only AppleUSBDeviceMux page', observe)
        self.assertIn('cb_obs_compact_redraw', observe)
        usb_log = (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsbLog.cpp').read_text(encoding='utf-8')
        usb_driver = (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8')
        self.assertIn('cheeseburger_usb_arm_mux_debug', usb_driver)
        self.assertIn('AppleUSBDeviceMux', usb_log)
        self.assertIn('DebugLevel', usb_log)
        self.assertIn('addMatchingNotification', usb_log)
        self.assertIn('mux->setProperties(properties)', usb_log)
        self.assertIn('firstMuxError', usb_log)
        self.assertIn('isMuxFailure', usb_log)
        self.assertIn('firstMuxData', usb_log)
        self.assertIn('firstMuxIgnore', usb_log)
        self.assertIn('firstMuxSendTrace', usb_log)
        self.assertIn('firstMuxOut', usb_log)
        self.assertIn('muxEventsSeen', usb_log)
        self.assertIn('muxEventsAtData', usb_log)
        self.assertIn('muxGateAtData', usb_log)
        self.assertIn('snapshotMuxGate', usb_log)
        self.assertIn('muxService', usb_log)
        self.assertIn('muxSessionAtData', usb_log)
        self.assertIn('muxSockPeek', usb_log)
        self.assertIn('sampleMuxSessionSocket', usb_log)
        self.assertIn('sock_getsockopt', usb_log)
        self.assertIn('repostMuxHostAttached', usb_log)
        self.assertIn('messageClients', usb_log)
        self.assertIn('0xe3ff8201', usb_log)
        self.assertIn('0x1020', usb_log)
        self.assertIn('muxSubmitAtData', usb_log)
        self.assertIn('cheeseburger_usb_mux_ep_submit', usb_log)
        self.assertIn('cheeseburger_usb_mux_peer_text', usb_log)
        self.assertIn('formatMuxCounterLine', usb_log)
        self.assertIn('readLockdownImageBase', usb_log)
        self.assertIn('task_get_all_image_info_addr', usb_log)
        self.assertIn('LockdownFrameSlots', usb_log)
        self.assertIn('lockdowndOffsets', usb_log)
        self.assertIn('lockdowndFrames', usb_log)
        launchd_policy = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-launchd-policy.patch').read_text(encoding='utf-8')
        self.assertIn('com.apple.fairplayd.H2', launchd_policy)
        self.assertIn('/private/var/db/com.apple.xpc.launchd/disabled.plist', launchd_policy)
        self.assertIn('/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist', launchd_policy)
        self.assertIn('<key>SetupState</key><string>SetupUsingAssistant</string>', launchd_policy)
        self.assertIn('cheeseburger_launchd_policy();', launchd_policy)
        self.assertIn('cheeseburger-launchd-policy.patch', (ROOT / 'devices/cheeseburger/patches/xnu/series').read_text(encoding='utf-8'))
        pairfs = (ROOT / 'devices/cheeseburger/patches/xnu/cheeseburger-pairfs-observe.patch').read_text(encoding='utf-8')
        self.assertIn('cheeseburger-pairfs-observe.patch', (ROOT / 'devices/cheeseburger/patches/xnu/series').read_text(encoding='utf-8'))
        self.assertIn('/private/var/root/Library/Lockdown/pair_records', pairfs)
        self.assertIn('cb_pairfs_note_open(p, upath, flags, error, fd);', pairfs)
        self.assertIn('cb_pairfs_note_stat(p, uap->path, error);', pairfs)
        self.assertIn('cb_pairfs_note_read(p, fd, error,', pairfs)
        self.assertIn('cb_pairfs_note_rename(p, from, to, error);', pairfs)
        self.assertIn('cb_pairfs_note_dir(p, upath, CB_PAIRFS_OP_UNLINK, error);', pairfs)
        self.assertIn('cheeseburger_pairfs_tail', pairfs)
        self.assertIn('P%X C%X O%X S%X R%X W%X N%X U%X M%X D%X E%X', pairfs)
        self.assertIn('event->src_marker', pairfs)
        self.assertIn('cheeseburger_pairfs_tail(out,capacity)', usb_log)
        gop = (ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplayCheeseburger.cpp').read_text(encoding='utf-8')
        self.assertIn('if (ok) cb_obs_compact_redraw(surface != nullptr && dstNonblack != 0);', gop)


    def test_control_request_state_change_uses_the_family_notification_slot(self):
        # The Family notifies the controller through the vtable slot right
        # after nativeSlot214; its default is an empty ret. A one-slot shift
        # leaves that hook as a no-op and lands our override on the state
        # machine helper instead, so the tracker never reports its states.
        header = (ROOT / 'drivers/CheeseburgerUsb/native/include/IOKit/usb/IOUSBDeviceController.h').read_text(encoding='utf-8')
        self.assertIn(
            '    virtual uintptr_t nativeSlot214(); // 212\n'
            '    virtual void handleControlRequestStateChange(IOUSBDeviceControlRequest::tControlRequestState,\n'
            '        IOUSBDeviceControlRequest::tControlRequestState); // 213\n'
            '    virtual uintptr_t nativeSlot215(); // 214\n', header)
        device = (ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBDevice.cpp').read_text(encoding='utf-8')
        self.assertIn('tControlRequestState from,', device)
        self.assertIn('((UInt32(from) & 0xffU) << 16)', device)
        self.assertIn('cheeseburger_usb_ctl_diag[4]', device)
        self.assertIn('cheeseburger_usb_ctl_diag[5]', device)
        self.assertIn('cheeseburger_usb_ctl_diag[6]', device)
        self.assertIn('cheeseburger_usb_ctl_diag[7]', device)
        self.assertIn('volatile uint32_t cheeseburger_usb_ctl_diag[12];', (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8'))
        self.assertIn('volatile uint32_t cheeseburger_usb_mux_diag[8];', (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8'))
        self.assertIn('volatile uint32_t cheeseburger_usb_mux_pkt[16];', (ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp').read_text(encoding='utf-8'))
        self.assertIn('completion.diagnosticBytes', (ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBDevice.cpp').read_text(encoding='utf-8'))
        self.assertIn('diagnosticLength()', (ROOT / 'drivers/CheeseburgerUsb/native/USBDeviceRequests.h').read_text(encoding='utf-8'))

    def test_controller_tracker_factory_sits_in_slot_221(self):
        # readyForHost creates the tracker by calling vtable call offset
        # 0x6e8 (slot 221) and stores it at controller + 0x1b8; the
        # standard-request dispatcher reads the same pointer back from
        # there. Slot 222 is a different Family default hook. Keeping the
        # factory in 222 yields a second tracker and the dispatcher never
        # sees the SETUP packet.
        header = (ROOT / 'drivers/CheeseburgerUsb/native/include/IOKit/usb/IOUSBDeviceController.h').read_text(encoding='utf-8')
        self.assertIn(
            '    virtual uintptr_t nativeSlot222(); // 220\n'
            '    virtual IOUSBDeviceControlRequest *createControlRequestTracker(); // 221\n'
            '    virtual uintptr_t nativeSlot224(); // 222\n'
            '    virtual uintptr_t nativeSlot225(); // 223\n'
            '    virtual IOReturn io(int, IOMemoryDescriptor *, IOByteCount, IOUSBDeviceCompletion *, UInt64 *, UInt32); // 224\n'
            '    virtual IOReturn ioGated(_IOUSBDeviceIORequestTag *) = 0; // 225\n', header)
        bindings = (ROOT / 'scripts/data/ios16-20g81-usb-bindings.S').read_text(encoding='utf-8')
        self.assertIn('BIND __ZN21IOUSBDeviceController13nativeSlot224Ev,        0xfffffff009dfc818', bindings)
        device = (ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBDevice.cpp').read_text(encoding='utf-8')
        self.assertIn('reinterpret_cast<const UInt8 *>(this) + 0x1b8', device)
        self.assertIn('published == s.tracker', device)
        self.assertIn('cheeseburger_usb_ctl_diag[8]', device)
        self.assertIn('cheeseburger_usb_ctl_diag[10]', device)


    def test_union_filesystems_report_root_fsid_for_cf_user_notification(self):
        # SpringBoard checks that a CFUserNotification sender and /System
        # report the same f_fsid.  The SystemOS bindfs union is a separate
        # filesystem and is rejected as UserDeniedPairing without a prompt.
        series = (ROOT / 'profiles/arch/arm64/patches/xnu/series').read_text(
            encoding='utf-8').splitlines()
        entry = '../../../../../patches/xnu/native-union-statfs-fsid.patch'
        self.assertIn(entry, series)
        self.assertLess(series.index('../../../../../patches/xnu/native-union-lower-directory.patch'),
                        series.index(entry))
        patch = (ROOT / 'patches/xnu/native-union-statfs-fsid.patch').read_text(encoding='utf-8')
        self.assertIn('sfs->f_fsid = vsfs->f_fsid;', patch)
        self.assertIn('mp->mnt_flag & MNT_UNION', patch)
        self.assertIn('mp->mnt_vnodecovered->v_flag & VROOT', patch)
        self.assertIn('mp->mnt_vnodecovered->v_mount->mnt_flag & MNT_ROOTFS', patch)
        self.assertIn('sfs->f_fsid = mp->mnt_vnodecovered->v_mount->mnt_vfsstat.f_fsid;', patch)
        self.assertIn('vsfs->f_mntonname, "/System"', patch)
        self.assertIn('vsfs->f_mntonname, "/usr"', patch)


if __name__ == '__main__':
    unittest.main()
