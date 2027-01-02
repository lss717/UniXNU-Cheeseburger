#!/usr/bin/env python3
"""Build and audit the cheeseburger S3320 + PM8998 IOHIDDevice archive."""
import hashlib
import json
import os
import struct
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'build' / 'cheeseburger-input'
sys.path.insert(0, str(ROOT / 'kits/XnuPrelink'))
sys.path.insert(0, str(ROOT / 'scripts'))
from native_prelink import macho, backed_offset, exports, unserialize_xml
from kernel_target import TRIPLE, check_object
import cheeseburger_mss_auth_profile as mss_auth_profile

KERNELCACHE_SHA = 'c0235ada3c3e9f721b31a9aa2ca7c62c63cc088e325b79af6cf9c4b8c41831cf'
HID_TEXT_SHA = '15c986bb04d0abbf87910f24b4260f0b20c8d78249ce7207b39a57caa082cfb7'
SLIDE = 0x4100000
IOHID_VPTR_RAW = 0xfffffff006cb9dd0
IOHID_META_RAW = 0xfffffff007a128e0
IOHID_C2_RAW = 0xfffffff00571ab9c
IOHID_D2_RAW = 0xfffffff00571abbc
IOHID_SLOTS = 207
IOHID_PURE_SLOT = 180
IOSERVICE_SLOTS = 168
CLASS_NAME = 'NativeCheeseburgerInput'


def run(command, **kwargs):
    return subprocess.check_output([str(part) for part in command], **kwargs)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require(value, message):
    if not value:
        raise SystemExit(message)


def sext(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def decode_adrp_add(pc, adrp_word, add_word):
    immediate = sext(((adrp_word >> 5) & 0x7ffff) << 2 | ((adrp_word >> 29) & 3), 21)
    page = (pc & ~0xfff) + (immediate << 12)
    shift = 12 if (add_word & 0x400000) else 0
    return page + (((add_word >> 10) & 0xfff) << shift)


def find_kernelcache():
    candidates = []
    if len(sys.argv) > 1:
        candidates.append(Path(sys.argv[1]))
    for base in (ROOT, Path.cwd(), *Path.cwd().parents, *ROOT.parents):
        candidates += [base / 'out/ipsw/20G81/kernelcache.decompressed',
                       base / 'ipsw/20G81/kernelcache.decompressed']
    candidates.append(Path(r'C:\Users\ls\AppData\Local\Temp\cheeseburger-20G81-kernelcache.decompressed'))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SystemExit('20G81 kernelcache.decompressed not found')


def audit_hid_abi():
    path = find_kernelcache()
    blob = path.read_bytes()
    require(hashlib.sha256(blob).hexdigest() == KERNELCACHE_SHA,
            'kernelcache is not the pinned 20G81 image')
    image = macho(blob)
    names = {name: address for address, group in exports(blob, image).items() for name in group}

    info = next(s for s in image['segments'] if s['name'] == '__PRELINK_INFO')
    info_at = backed_offset(image['segments'], info['va'], info['filesize'], len(blob))
    metadata = unserialize_xml(blob[info_at:info_at + info['filesize']])
    entries = {entry['CFBundleIdentifier']: entry for entry in metadata['_PrelinkInfoDictionary']}
    family = entries['com.apple.iokit.IOHIDFamily']
    module_at = backed_offset(image['segments'], family['_PrelinkExecutableLoadAddr'], 32, len(blob))
    module = macho(blob, module_at)

    def read(va, length):
        at = backed_offset(image['segments'], va, length, len(blob))
        return blob[at:at + length]

    def read64(va, count):
        return struct.unpack('<' + 'Q' * count, read(va, count * 8))

    executable = next(s for s in module['segments'] if s['name'] == '__TEXT_EXEC')
    require(hashlib.sha256(read(executable['va'], executable['size'])).hexdigest() == HID_TEXT_SHA,
            'IOHIDFamily executable text does not match the audited 20G81 image')

    methods = read64(IOHID_VPTR_RAW, IOHID_SLOTS)
    base = read64(names['__ZTV9IOService'] + 16, IOSERVICE_SLOTS)
    changed = [i for i in range(IOSERVICE_SLOTS) if methods[i] != base[i]]
    require(changed == [0, 1, 7, 12, 14, 21, 23, 76, 81, 82, 86, 87, 91, 92, 93, 101, 132, 140],
            'unexpected IOHIDDevice IOService override slots')
    require([i for i, value in enumerate(methods) if value == names['___cxa_pure_virtual']] == [IOHID_PURE_SLOT],
            'unexpected IOHIDDevice pure virtual slots')
    require(read(IOHID_VPTR_RAW + IOHID_SLOTS * 8, 24) == bytes(24),
            'IOHIDDevice vtable has an unexpected extent')
    require(decode_adrp_add(methods[7], *struct.unpack('<2I', read(methods[7], 8))) == IOHID_META_RAW,
            'IOHIDDevice getMetaClass no longer returns the audited metaclass')

    # The protected constructor stores the exact vtable address point and calls
    # the native IOService C2 through an audited branch island.
    c2 = struct.unpack('<8I', read(IOHID_C2_RAW, 32))
    require(c2[0] == 0xa9bf7bfd and c2[1] == 0x910003fd and c2[5] == 0xf9000008 and
            c2[6] == 0xa8c17bfd and c2[7] == 0xd65f03c0, 'IOHIDDevice C2 instruction shape changed')
    require(decode_adrp_add(IOHID_C2_RAW + 12, c2[3], c2[4]) == IOHID_VPTR_RAW,
            'IOHIDDevice C2 no longer stores the audited vtable')
    c2_target = (IOHID_C2_RAW + 8 + sext(c2[2] & 0x3ffffff, 26) * 4) & ((1 << 64) - 1)
    require(c2_target != 0, 'IOHIDDevice C2 branch target is empty')

    def resolve_island(pc):
        words = struct.unpack('<3I', read(pc, 12))
        require((words[0] & 0x9f000000) == 0x90000000 and
                (words[1] & 0xffc00000) == 0xf9400000 and
                words[2] == 0xd61f0200, f'expected branch island at {pc:#x}')
        page = decode_adrp_add(pc, words[0], 0x91000000)
        # decode_adrp_add's add is for ADD; decode the LDR literal address here.
        immediate = sext(((words[0] >> 5) & 0x7ffff) << 2 | ((words[0] >> 29) & 3), 21)
        page = (pc & ~0xfff) + (immediate << 12)
        return page + (((words[1] >> 10) & 0xfff) << 3)

    def resolve_branch(pc):
        word, = struct.unpack('<I', read(pc, 4))
        if (word & 0xfc000000) == 0x94000000:
            target = (pc + sext(word & 0x3ffffff, 26) * 4) & ((1 << 64) - 1)
        elif (word & 0xfc000000) == 0x14000000:
            target = (pc + sext(word & 0x3ffffff, 26) * 4) & ((1 << 64) - 1)
        else:
            require(False, 'expected BL/B branch')
        if (read(target, 4)[0] & 0x1f) == 0x10:
            got = resolve_island(target)
            return struct.unpack('<Q', read(got, 8))[0]
        return target

    c2_call = resolve_branch(IOHID_C2_RAW + 8)
    require(c2_call == names['__ZN9IOServiceC2EPK11OSMetaClass'],
            'IOHIDDevice C2 no longer calls native IOService C2')
    d2_word, = struct.unpack('<I', read(IOHID_D2_RAW, 4))
    require((d2_word & 0xfc000000) == 0x14000000, 'IOHIDDevice D2 branch shape changed')
    d2_target = (IOHID_D2_RAW + sext(d2_word & 0x3ffffff, 26) * 4) & ((1 << 64) - 1)
    d2_island_addr = resolve_island(d2_target)
    require(struct.unpack('<Q', read(d2_island_addr, 8))[0] == names['__ZN9IOServiceD2Ev'],
            'IOHIDDevice D2 no longer calls native IOService D2')

    return {
        'kernelcache': str(path),
        'kernelcache_sha256': KERNELCACHE_SHA,
        'hid_text_sha256': HID_TEXT_SHA,
        'vptr_raw': IOHID_VPTR_RAW,
        'vptr_final': IOHID_VPTR_RAW + SLIDE,
        'vtable_symbol_final': IOHID_VPTR_RAW + SLIDE - 16,
        'metaclass_final': IOHID_META_RAW + SLIDE,
        'constructor_final': IOHID_C2_RAW + SLIDE,
        'destructor_final': IOHID_D2_RAW + SLIDE,
        'methods': methods,
        'base': base,
        'names': names,
        'changed': changed,
    }


def generate_header():
    header = '''// Generated from the exact 20G81 IOHIDFamily audit; public virtual ABI only.\n#pragma once\n#include <IOKit/IOService.h>\n#include <IOKit/IOMemoryDescriptor.h>\nclass IOHIDDevice : public IOService {\n OSDeclareAbstractStructors(IOHIDDevice)\n unsigned char originalPrivate[0xd0-sizeof(IOService)];\npublic:\n using IOService::setProperty;\n IOReturn Dispatch(IORPC) override;\n void free() override;\n bool init(OSDictionary *properties=nullptr) override;\n bool setProperty(const OSSymbol *,OSObject *) override;\n bool willTerminate(IOService *,IOOptionBits) override;\n IOReturn configureReport(IOReportChannelList *,IOReportConfigureAction,void *,void *) override;\n IOReturn updateReport(IOReportChannelList *,IOReportUpdateAction,void *,void *) override;\n bool start(IOService *) override;\n void stop(IOService *) override;\n bool handleOpen(IOService *,IOOptionBits,void *) override;\n void handleClose(IOService *,IOOptionBits) override;\n bool handleIsOpen(const IOService *) const override;\n bool matchPropertyTable(OSDictionary *,SInt32 *) override;\n IOReturn message(UInt32,IOService *,void *) override;\n IOReturn newUserClient(task_t,void *,UInt32,OSDictionary *,IOUserClient **) override;\n'''
    for i in range(168, 207):
        if i == 171:
            header += ' virtual OSString *newTransportString() const;\n'
        elif i == 173:
            header += ' virtual OSString *newProductString() const;\n'
        elif i == 180:
            header += ' virtual IOReturn newReportDescriptor(IOMemoryDescriptor **) const=0;\n'
        elif i == 181:
            header += ' virtual IOReturn handleReport(IOMemoryDescriptor *,unsigned,IOOptionBits);\n'
        else:
            header += f' virtual __attribute__((deprecated("Unqualified prototype: never call from source"))) void opaque{i}();\n'
    header += '};\nstatic_assert(sizeof(IOHIDDevice)==0xd0,"Original IOHIDDevice instance size");\n'
    (OUT / 'OriginalHidDeviceABI.h').write_text(header)


def object_symbols(data):
    image = macho(data)
    symtab = next(p for c, p, _ in image['commands'] if c == 2)
    symoff, count, stroff, strsize = struct.unpack_from('<4I', data, symtab + 8)
    symbols = []
    for index in range(count):
        strx, kind, _, _, value = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        if strx >= strsize:
            continue
        end = data.find(b'\0', stroff + strx, stroff + strsize)
        if end < 0:
            continue
        symbols.append((data[stroff + strx:end].decode('latin1'), value, kind))
    return image, symbols


def build_image_object(stem, symbol, source):
    asm = OUT / f'{stem}.S'
    obj = OUT / f'{stem}.o'
    lines = [
        '.section __TEXT,__const',
        '.balign 8',
        f'.globl {symbol}',
        f'{symbol}:',
    ]
    if source is not None:
        path = str(Path(source).resolve()).replace('\\', '/').replace('"', '\\"')
        lines.append(f'.incbin "{path}"')
    lines.extend([
        f'.globl {symbol}_end',
        f'{symbol}_end:',
    ])
    asm.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    run(['xcrun', 'clang', '-target', TRIPLE, '-c', str(asm), '-o', str(obj)])
    return obj


def _read_profile_file(path, label):
    try:
        return Path(path).read_bytes()
    except OSError as error:
        raise SystemExit(f'{label} cannot be read: {path}: {error}') from error


def load_auth_profile_inputs():
    legacy_names = (
        'CHEESEBURGER_MBA_IMAGE',
        'CHEESEBURGER_MODEM_MDT',
        'CHEESEBURGER_MODEM_B00',
        'CHEESEBURGER_MODEM_B01',
    )
    new_names = (
        'CHEESEBURGER_MBA_200908_IMAGE',
        'CHEESEBURGER_MODEM_MDT_200908',
        'CHEESEBURGER_MODEM_B00_200908',
        'CHEESEBURGER_MODEM_B01_200908',
    )
    legacy_present = {name for name in legacy_names if os.environ.get(name)}
    new_present = {name for name in new_names if os.environ.get(name)}
    if legacy_present and new_present:
        raise SystemExit('mixed firmware profiles are mutually exclusive in one image')
    if not legacy_present and not new_present:
        return None

    if legacy_present:
        missing = {'CHEESEBURGER_MBA_IMAGE', 'CHEESEBURGER_MODEM_MDT'} - legacy_present
        if missing:
            raise SystemExit('incomplete 201203 auth profile: missing ' + ', '.join(sorted(missing)))
        split_present = legacy_present & {'CHEESEBURGER_MODEM_B00', 'CHEESEBURGER_MODEM_B01'}
        if split_present and len(split_present) != 2:
            raise SystemExit('201203 MODEM.B00 and MODEM.B01 must be supplied together')
        profile = '201203'
        mba_path = Path(os.environ['CHEESEBURGER_MBA_IMAGE'])
        mdt_path = Path(os.environ['CHEESEBURGER_MODEM_MDT'])
        b00_path = Path(os.environ['CHEESEBURGER_MODEM_B00']) if split_present else None
        b01_path = Path(os.environ['CHEESEBURGER_MODEM_B01']) if split_present else None
    else:
        missing = set(new_names) - new_present
        if missing:
            raise SystemExit('incomplete 200908 auth profile: missing ' + ', '.join(sorted(missing)))
        profile = '200908'
        mba_path = Path(os.environ['CHEESEBURGER_MBA_200908_IMAGE'])
        mdt_path = Path(os.environ['CHEESEBURGER_MODEM_MDT_200908'])
        b00_path = Path(os.environ['CHEESEBURGER_MODEM_B00_200908'])
        b01_path = Path(os.environ['CHEESEBURGER_MODEM_B01_200908'])

    mba = _read_profile_file(mba_path, 'MBA.MBN')
    mdt = _read_profile_file(mdt_path, 'MODEM.MDT')
    b00 = _read_profile_file(b00_path, 'MODEM.B00') if b00_path is not None else None
    b01 = _read_profile_file(b01_path, 'MODEM.B01') if b01_path is not None else None
    try:
        report = mss_auth_profile.validate_bundle(
            profile, mba, mdt, b00, b01, require_split=profile == '200908')
    except mss_auth_profile.ProfileError as error:
        raise SystemExit(f'{profile} auth profile rejected: {error.code}: {error}') from error
    return {
        'profile': profile,
        'mba_path': mba_path, 'mdt_path': mdt_path,
        'b00_path': b00_path, 'b01_path': b01_path,
        'mba': mba, 'mdt': mdt, 'b00': b00, 'b01': b01,
        'report': report,
    }


def audit_and_bind(abi, extra_objects=()):
    obj = OUT / f'{CLASS_NAME}.o'
    raw = obj.read_bytes()
    image, symbols = object_symbols(raw)
    vtable = next(value for name, value, _ in symbols if name == f'__ZTV{len(CLASS_NAME)}{CLASS_NAME}')
    relocations = {}
    for segment in image['segments']:
        for section in segment['sections']:
            if section['va'] <= vtable < section['va'] + section['size']:
                ro, rc = struct.unpack_from('<2I', raw, section['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', raw, ro + i * 8)
                    if (bits >> 27) & 1 and (bits >> 28) & 1 == 0 and (bits >> 25) & 3 == 3:
                        relocations[section['va'] + offset] = symbols[bits & 0xffffff][0]
    compiled = [relocations.get(vtable + 16 + i * 8) for i in range(IOHID_SLOTS)]
    require(all(compiled) and vtable + 16 + IOHID_SLOTS * 8 not in relocations,
            'compiled NativeCheeseburgerInput does not have the exact 207-slot vtable')
    owned = [i for i, name in enumerate(compiled) if CLASS_NAME in name]
    require(owned == [0, 1, 7, 14, 86, 87, 111, 171, 173, 180],
            f'unexpected NativeCheeseburgerInput overrides: {owned}')
    bindings = {
        '__ZN11IOHIDDeviceC2EPK11OSMetaClass': abi['constructor_final'],
        '__ZN11IOHIDDeviceD2Ev': abi['destructor_final'],
        '__ZN11IOHIDDevice10gMetaClassE': abi['metaclass_final'],
        '__ZTV11IOHIDDevice': abi['vtable_symbol_final'],
    }
    for i, name in enumerate(compiled):
        if i in owned:
            continue
        if '11IOHIDDevice' in name:
            bindings[name] = abi['methods'][i] + SLIDE
        else:
            require(i < IOSERVICE_SLOTS and abi['names'].get(name) == abi['methods'][i],
                    f'unexpected inherited vtable slot {i}: {name}')
    undefined = set(run(['xcrun', 'nm', '-u', str(obj)], text=True).splitlines())
    undefined = {line.split()[-1] for line in undefined if line.split()}
    hid_imports = {name for name in undefined if '11IOHIDDevice' in name}
    missing = sorted(hid_imports - set(bindings))
    require(not missing, 'unbound IOHIDDevice imports: ' + ', '.join(missing))
    asm = OUT / 'original-bindings.S'
    asm.write_text(''.join(f'.globl {name}\n.set {name}, {value:#x}\n'
                           for name, value in sorted(bindings.items())))
    binding_obj = OUT / 'input-bindings.o'
    sdk = run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-Werror', '-c', str(asm),
         '-o', str(binding_obj)])
    check_object(binding_obj.read_bytes(), 'IOHIDDevice bindings')

    llvm = shutil.which('llvm-objcopy')
    if llvm is None:
        llvm = str(Path(run(['brew', '--prefix', 'llvm'], text=True).strip()) / 'bin' / 'llvm-objcopy')
    late = OUT / f'{CLASS_NAME}.late.o'
    late.unlink(missing_ok=True)
    run([llvm, '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_NativeCheeseburgerInput.cpp', str(obj), str(late)])
    late_raw = late.read_bytes()
    late_image, _ = object_symbols(late_raw)
    require(not any(section['name'] == '__mod_init_func'
                    for segment in late_image['segments'] for section in segment['sections']),
            'late object still carries __mod_init_func')

    def text_bytes(data):
        info = macho(data)
        sec = next(s for segment in info['segments'] for s in segment['sections']
                   if s['name'] == '__text')
        return data[sec['fileoff']:sec['fileoff'] + sec['size']]

    require(text_bytes(raw) == text_bytes(late_raw), 'late staging changed executable code')
    check_object(late_raw, 'NativeCheeseburgerInput late object')
    archive = OUT / 'libCheeseburgerInput.a'
    archive.unlink(missing_ok=True)
    members = [str(late), str(binding_obj)] + [str(obj) for obj in extra_objects]
    run(['xcrun', 'ar', 'rcs', str(archive), *members])
    return bindings, archive, owned, compiled


def run_host_test():
    outputs = []
    for stem, include in (
            ('cheeseburger_input_core', 'CheeseburgerInputCore.h'),
            ('cheeseburger_pmic_core', 'CheeseburgerPmicCore.h'),
            ('cheeseburger_mss_load_core', 'CheeseburgerMssLoadCore.h'),
            ('cheeseburger_mss_auth_core', 'CheeseburgerMssAuthCore.h'),
            ('cheeseburger_mss_plan_core', 'CheeseburgerMssPlanCore.h'),
            ('cheeseburger_mss_rehearsal_core', 'CheeseburgerMssRehearsalCore.h'),
            ('cheeseburger_rpm_session_arbiter', 'CheeseburgerRpmSessionArbiter.h'),
            ('cheeseburger_rpm_session_slot', 'CheeseburgerRpmSessionSlot.h'),
            ('cheeseburger_gpu_a1_core', 'CheeseburgerGpuA1Core.h'),
            ('cheeseburger_gpu_a2_core', 'CheeseburgerGpuA2Core.h'),
            ('cheeseburger_gpu_a2a1_core', 'CheeseburgerGpuA2A1Core.h'),
            ('cheeseburger_gpu_a2a2_core', 'CheeseburgerGpuA2A2Core.h'),
            ('cheeseburger_gpu_a2a3_core', 'CheeseburgerGpuA2A3Core.h'),
            ('cheeseburger_gpu_a2b_core', 'CheeseburgerGpuA2BCore.h'),
            ('cheeseburger_rpm_v0_core', 'CheeseburgerRpmV0Core.h'),
            ('cheeseburger_rpm_mx_core', 'CheeseburgerRpmMxCore.h'),
            ('cheeseburger_gpu_rpm_owner_core', 'CheeseburgerRpmOwnerCore.h'),
            ('cheeseburger_shared_rpm_owner_core', 'CheeseburgerSharedRpmOwnerCore.h'),
            ('cheeseburger_gpu_supply_core', 'CheeseburgerGpuSupplyCore.h'),
            ('cheeseburger_gpu_power_lease_core', 'CheeseburgerGpuPowerLeaseCore.h'),
            ('cheeseburger_pmic8005_provider_core', 'CheeseburgerPmic8005ProviderCore.h'),
            ('cheeseburger_gpu_a2b13_lease_provider', 'CheeseburgerGpuPmic8005LeaseAdapter.h'),
            ('cheeseburger_pmic8005_spmi_write_core', 'CheeseburgerPmic8005SpmiWriteCore.h'),
            ('cheeseburger_gpu_a2b3_core', 'CheeseburgerGpuA2B3Core.h'),
            ('cheeseburger_gpu_a2b4_core', 'CheeseburgerGpuA2B4Core.h'),
            ('cheeseburger_gpu_a2b7_core', 'CheeseburgerGpuA2B7Core.h'),
            ('cheeseburger_gpu_a2b14_core', 'CheeseburgerGpuA2B14Core.h'),
            ('cheeseburger_gpu_a2b15_core', 'CheeseburgerGpuA2B15Core.h'),
            ('cheeseburger_gpu_a2b16_core', 'CheeseburgerGpuA2B16Core.h'),
            ('cheeseburger_gpu_a2b17_core', 'CheeseburgerPmic8005ProviderCore.h'),
            ('cheeseburger_rpm_rx_dispatch_core', 'CheeseburgerRpmRxDispatchCore.h'),
            ('cheeseburger_rpm_reply_reassembly_core', 'CheeseburgerRpmReplyReassemblyCore.h'),
            ('cheeseburger_rpm_ring_core', 'CheeseburgerRpmRingCore.h'),
            ('cheeseburger_rpm_glink_handoff_record', 'RpmGlinkHandoffRecord.h'),
            ('cheeseburger_rpm_r2110_return_w0', 'RpmGlinkReturnW0.h'),
            ('cheeseburger_rpm_glink_pre_ebs_history', 'RpmGlinkPreEbsHistory.h'),
            ('cheeseburger_rpm_r260_toc_diag_core', 'CheeseburgerRpmTocDiag.h'),
            ('cheeseburger_rpm_r261_desc_diag_core', 'CheeseburgerRpmApDescDiag.h'),
            ('cheeseburger_rpm_owner_session_core', 'CheeseburgerRpmOwnerSessionCore.h'),
            ('cheeseburger_rpm_w1_correlation_core', 'CheeseburgerRpmW1CorrelationCore.h'),
            ('cheeseburger_rpm_w1_send_core', 'CheeseburgerRpmW1SendCore.h'),
            ('cheeseburger_rpm_owner_dispatch_core', 'CheeseburgerRpmOwnerDispatchCore.h'),
            ('cheeseburger_rpm_handoff_readonly_core', 'CheeseburgerRpmHandoffReadOnlyCore.h'),
            ('cheeseburger_rpm_cold_handshake_adapter', 'CheeseburgerRpmColdHandshakeAdapter.h'),
            ('cheeseburger_rpm_shared_entry_core', 'CheeseburgerRpmSharedEntryCore.h'),
            ('cheeseburger_rpm_production_port_core', 'CheeseburgerRpmProductionPortCore.h'),
            ('cheeseburger_gpu_a2b26_core', 'CheeseburgerGpuA2B26Core.h'),
            ('cheeseburger_gpu_a2b30_core', 'CheeseburgerGpuA2B30Core.h'),
            ('cheeseburger_rpm_observation_core', 'RpmObservation.h'),
            ('cheeseburger_rpm_ebs_capture_core', 'RpmEbsCapture.h'),
            ('cheeseburger_rpm_alloc_tracker_core', 'RpmAllocTracker.h'),
            ('cheeseburger_rpm_sha256_core', 'RpmSha256.h'),
            ('cheeseburger_rpm_r240_wire_core', 'RpmEbsImage.h'),
            ('cheeseburger_rpm_r241_core', 'RpmEbsImage.h')):
        output = OUT / f'{stem}_test'
        host_source = next((base / f'tests/macos/{stem}.cpp'
                            for base in (ROOT, *ROOT.parents)
                            if (base / f'tests/macos/{stem}.cpp').is_file()), None)
        require(host_source is not None, f'{stem} host test source not found')
        # Compile the header alone so the host build refuses a missing include.
        (OUT / f'{stem}_include.cpp').write_text(f'#include "{include}"\n', encoding='utf-8')
        run(['xcrun', 'clang++', '-std=c++17', '-Wall', '-Wextra', '-Werror',
             '-I', ROOT / 'drivers/CheeseburgerInput',
             '-I', ROOT / 'drivers/DarwinBoot/DarwinBootPkg/Driver',
             OUT / f'{stem}_include.cpp', host_source, '-o', str(output)])
        run([str(output)])
        outputs.append(output)
    return outputs


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    abi = audit_hid_abi()
    generate_header()
    (OUT / 'iohid-abi-audit.json').write_text(json.dumps({
        key: value for key, value in abi.items() if key not in ('methods', 'base', 'names')
    }, indent=2) + '\n')
    print(run(['python3', ROOT / 'scripts/build-arm-driver.py', 'NativeCheeseburgerInput'], text=True), end='')
    inputs = load_auth_profile_inputs()
    active_profile = inputs['profile'] if inputs else None
    legacy_input = inputs if active_profile == '201203' else None
    new_input = inputs if active_profile == '200908' else None
    extra_objects = [
        build_image_object('CheeseburgerMbaImage', '_cb_mba_image',
                           legacy_input['mba_path'] if legacy_input else None),
        build_image_object('CheeseburgerModemMdtImage', '_cb_modem_mdt_image',
                           legacy_input['mdt_path'] if legacy_input else None),
        build_image_object('CheeseburgerMba200908Image', '_cb_mba_200908_image',
                           new_input['mba_path'] if new_input else None),
        build_image_object('CheeseburgerModemMdt200908Image', '_cb_modem_mdt_200908_image',
                           new_input['mdt_path'] if new_input else None),
    ]
    bindings, archive, owned, compiled = audit_and_bind(abi, extra_objects)
    embedded = {}
    if inputs:
        archive_bytes = archive.read_bytes()
        for key in ('mba', 'mdt'):
            count = archive_bytes.count(inputs[key])
            require(count == 1, f'{active_profile} {key} appears {count} times in archive')
            embedded[key] = {
                'size': len(inputs[key]),
                'sha256': mss_auth_profile.sha256_hex(inputs[key]),
                'occurrences': count,
            }
    host_test = run_host_test()
    mba_sha256 = legacy_input['report']['mba']['sha256'] if legacy_input else None
    mdt_sha256 = legacy_input['report']['mdt']['sha256'] if legacy_input else None
    mba_200908_sha256 = new_input['report']['mba']['sha256'] if new_input else None
    mdt_200908_sha256 = new_input['report']['mdt']['sha256'] if new_input else None
    report = {
        'kernelcache_sha256': KERNELCACHE_SHA,
        'iohid_text_sha256': HID_TEXT_SHA,
        'original_slots': IOHID_SLOTS,
        'original_instance_size': 0xd0,
        'owned_slots': owned,
        'bindings': {name: hex(value) for name, value in sorted(bindings.items())},
        'archive_sha256': sha(archive),
        'mba_image_embedded': mba_sha256 is not None,
        'mba_image_sha256': mba_sha256,
        'modem_mdt_image_embedded': mdt_sha256 is not None,
        'modem_mdt_image_sha256': mdt_sha256,
        'modem_mdt_image_size': legacy_input['report']['mdt']['size'] if legacy_input else 0,
        'mba_200908_image_embedded': mba_200908_sha256 is not None,
        'mba_200908_image_sha256': mba_200908_sha256,
        'modem_mdt_200908_image_embedded': mdt_200908_sha256 is not None,
        'modem_mdt_200908_image_sha256': mdt_200908_sha256,
        'modem_mdt_200908_image_size': new_input['report']['mdt']['size'] if new_input else 0,
        'mss_auth_profile': active_profile,
        'mss_auth_profile_verified': inputs is not None,
        'mss_auth_profile_report': inputs['report'] if inputs else None,
        'mss_auth_embedded_blobs': embedded,
        'source_sha256': {
            str(path.relative_to(ROOT)): sha(path) for path in (
                ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmDebugCal.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerInputCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerPmicCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssLoadCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssAuthCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssPlanCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssRehearsalCore.h',
                ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerMmio.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerQup.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerTouch.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerPmic.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerBattery.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerHaptics.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerTorch.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA1Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA1.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A1Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A1.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A2Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A2.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A3Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A3.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2BCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmV0Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmMxCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmRxDispatchCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuSupplyCore.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B3Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B3.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B4Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B4.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B14Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B15Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B16Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B26.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B30Core.h',
                ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B30.h',
                ROOT / 'drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h',
                ROOT / 'scripts/build-cheeseburger-input.py',
                ROOT / 'scripts/build-arm-driver.py',
                ROOT / 'scripts/cheeseburger_mss_auth_profile.py',
                ROOT / 'scripts/cheeseburger_mss_plan_audit.py',
            )
        },
        'host_core_tests': [str(path.relative_to(ROOT)) for path in host_test],
        'runtime_qualified': False,
    }
    (OUT / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'PASS: cheeseburger input archive {archive} sha256 {report["archive_sha256"][:12]}')


if __name__ == '__main__':
    main()
