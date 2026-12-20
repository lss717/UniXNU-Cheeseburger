#!/usr/bin/env python3
"""Build the pure-CPU 20G81 GopFramebuffer archive for OnePlus 5.

The script audits the pinned original kernelcache, generates the exact 338-slot
OriginalLegacyFramebufferABI.h, compiles the owned backend and board probe
against the native XNU source headers, binds only unchanged original-family
targets, and emits build/native-legacy-display/libNativeLegacyDisplay.late.a
plus build-report.json for scripts/build-xnu-4k-baseline.sh.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'build/native-legacy-display'
AUDIT_OUT = ROOT / 'build/display-analysis/cheeseburger-legacy-display-abi.json'
sys.path.insert(0, str(ROOT / 'kits/XnuPrelink'))
sys.path.insert(0, str(ROOT / 'scripts'))
from native_prelink import macho

try:
    from kernel_target import TRIPLE, check_object
except Exception as error:  # pragma: no cover - only a hard diagnostic
    raise SystemExit(f'kernel_target unavailable: {error}')


def require(value, message):
    if not value:
        raise SystemExit(message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, **kwargs):
    return subprocess.run([str(part) for part in command], check=True, **kwargs)


def find_kernelcache():
    candidates = []
    if os.environ.get('UNIXNU_20G81_KERNELCACHE'):
        candidates.append(Path(os.environ['UNIXNU_20G81_KERNELCACHE']))
    for base in [Path.cwd(), ROOT, *Path.cwd().parents, *ROOT.parents]:
        candidates += [
            base / 'ipsw/20G81/kernelcache.decompressed',
            base / 'out/ipsw/20G81/kernelcache.decompressed',
        ]
    candidates.append(Path(r'C:\Users\ls\AppData\Local\Temp\cheeseburger-20G81-kernelcache.decompressed'))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SystemExit('20G81 kernelcache.decompressed not found for the ABI audit')


def find_probe():
    candidates = [
        ROOT / 'kits/cheeseburger/LegacyDisplayProbe.cpp',
        ROOT / 'devices/cheeseburger/package/LegacyDisplayProbe.cpp',
        ROOT.parent / 'devices/cheeseburger/package/LegacyDisplayProbe.cpp',
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SystemExit('LegacyDisplayProbe.cpp not found under kits/cheeseburger or devices/cheeseburger/package')


def generate_header(audit):
    pure = set(audit['abstract_slots'])
    controller = audit['controller_fields']
    request = audit['request_constants']
    fields = audit['object_fields']
    # 20G81 user-client selector 0x4a calls slot 212 with (index, count*,
    # 64-byte key buffer). x4 is leftover call state, not a mask parameter.
    named = {
        174: ' virtual int hasDefaultFBSurface(uint32_t,uint32_t);\n',
        177: ' virtual int swap_prepare(void *,void *);\n',
        178: ' virtual int swap_submit(void *,IOUserClient *);\n',
        182: ' virtual int externalMethodGate(uint32_t);\n',
        184: ' virtual bool isMainDisplay();\n',
        188: ' virtual IOReturn getDotPitch(uint32_t *);\n',
        210: ' virtual IOReturn setNotifyTagMaskGated(uint32_t,void *,uint32_t);\n',
        211: ' virtual IOReturn notificationStateChanged(uint32_t,void *,uint32_t)=0;\n',
        212: ' virtual IOReturn supportedFrameInfo(uint32_t,uint32_t *,char *)=0;\n',
        246: ' virtual void getDisplayDimensions(uint32_t *,uint32_t *);\n',
        274: ' virtual bool startHardware();\n',
        276: ' virtual void kickSwapQueue();\n',
        281: ' virtual void completeCurrentSwap();\n',
        282: ' virtual bool validateSwap(const OriginalLegacySwapRequest *);\n',
        287: ' virtual bool getRefreshAttributes(uint64_t *,bool);\n',
        292: ' virtual IOReturn setFrameInfoNotificationState(void *,bool)=0;\n',
        293: ' virtual IOReturn doSwapInfoNotify(void *,const void *)=0;\n',
        321: ' virtual IOReturn collectCompletionReports(uint32_t,void *,uint32_t *,uint32_t)=0;\n',
        336: ' virtual IOReturn applyStateRequest(const OriginalLegacyStateRequest *,bool);\n',
    }
    leaves = sorted(pure - {211, 212, 292, 293, 321})
    header = [
        '// SPDX-License-Identifier: BSD-2-Clause-Patent\n',
        '// Generated from the exact iOS 16.6.1 / 20G81 IOMobileGraphicsFamily audit.\n',
        '// Unclassified entries are original dispatch targets only; concrete\n',
        '// implementations must not call them from source.\n',
        '#pragma once\n',
        '#include <IOKit/IOService.h>\n',
        '#include <IOKit/IOUserClient.h>\n',
        '#include <libkern/libkern.h>\n',
        'struct OriginalLegacySwapRequest;\n',
        'struct OriginalLegacyStateRequest {\n',
        '    uint32_t skipDisplay,display,skipPower,power;\n',
        '    uint8_t suppressApply,reserved[3];\n',
        '};\n',
        'static_assert(sizeof(OriginalLegacyStateRequest)==20,"20G81 state request extent");\n',
        f'static constexpr unsigned kLegacyVsyncClients={fields["vsync_clients"]};\n',
        'static constexpr unsigned kLegacyFrameInfoClients=0x1360;\n',
        'static constexpr unsigned kLegacyNotifyAsyncReference=0x18,kLegacyNotifyMask=0x78,kLegacyNotifyLastTime=0x80;\n',
        f'static constexpr unsigned kLegacyCurrentSwap={controller["current"]};\n',
        f'static constexpr unsigned kLegacyReadyHead={controller["ready_head"]},kLegacyReadyTail={controller["ready_tail"]};\n',
        f'static constexpr unsigned kLegacyPendingHead={controller["pending_head"]},kLegacyPendingTail={controller["pending_tail"]};\n',
        f'static constexpr unsigned kLegacyWidth={fields["width"]},kLegacyHeight={fields["height"]};\n',
        f'static constexpr unsigned kLegacyScheduling={fields["scheduling"]},kLegacyPower={fields["scanout_power"]};\n',
        f'static constexpr unsigned kRequestRect0={request["rect0"]},kRequestRect1={request["rect1"]};\n',
        f'static constexpr unsigned kRequestMasks={request["masks"]},kRequestOptions={request["options"]},kRequestDims={request["dims"]};\n',
        f'static constexpr unsigned kRequestSurfaces={request["surfaces"]},kRequestNext={request["next"]},kRequestPrev={request["previous"]};\n',
        '#define NATIVE_LEGACY_LEAVES(LEAF) ' + ' '.join(f'LEAF({slot})' for slot in leaves) + '\n',
        'extern "C" void native_legacy_request_state(void *,const void *,uint32_t);\n',
        'class IOMobileFramebufferLegacy : public IOService {\n',
        '    OSDeclareAbstractStructors(IOMobileFramebufferLegacy)\n',
        '    unsigned char originalPrivate[0x1660-sizeof(IOService)];\n',
        'public:\n',
        '    void installBootDimensions(uint32_t width,uint32_t height) {\n',
        '        memcpy(reinterpret_cast<unsigned char *>(this)+kLegacyWidth,&width,4);\n',
        '        memcpy(reinterpret_cast<unsigned char *>(this)+kLegacyHeight,&height,4);\n',
        '    }\n',
        '    const OriginalLegacySwapRequest *readySwapRequest() const {\n',
        '        const OriginalLegacySwapRequest *request=nullptr;\n',
        '        memcpy(&request,reinterpret_cast<const unsigned char *>(this)+kLegacyReadyHead,sizeof(request));\n',
        '        return request;\n',
        '    }\n',
        '    const OriginalLegacySwapRequest *pendingSwapRequest() const {\n',
        '        const OriginalLegacySwapRequest *request=nullptr;\n',
        '        memcpy(&request,reinterpret_cast<const unsigned char *>(this)+kLegacyPendingHead,sizeof(request));\n',
        '        return request;\n',
        '    }\n',
        '    // Original 20G81 tail queue: ready head/tail at 4880/4888,\n',
        '    // pending head/tail at 4896/4904, current at 4872, links at\n',
        '    // request +2408/+2416. Move the sole ready head to current for the\n',
        '    // original completion body and mark its original state 3.\n',
        '    bool activateOnlyReadySwap(const OriginalLegacySwapRequest *request) {\n',
        '        auto self=reinterpret_cast<unsigned char *>(this);\n',
        '        auto bytes=reinterpret_cast<const unsigned char *>(request);\n',
        '        const void *current=nullptr,*head=nullptr,*tail=nullptr,*next=nullptr,*previous=nullptr;\n',
        '        memcpy(&current,self+kLegacyCurrentSwap,8);\n',
        '        memcpy(&head,self+kLegacyReadyHead,8);\n',
        '        memcpy(&tail,self+kLegacyReadyTail,8);\n',
        '        if(!request || current || head!=request)return false;\n',
        '        memcpy(&next,bytes+kRequestNext,8);\n',
        '        memcpy(&previous,bytes+kRequestPrev,8);\n',
        '        if(previous!=self+kLegacyReadyHead)return false;\n',
        '        if(next) {\n',
        '            const void *link=self+kLegacyReadyHead;\n',
        '            memcpy(const_cast<unsigned char *>(reinterpret_cast<const unsigned char *>(next))+kRequestPrev,&link,8);\n',
        '        } else if(tail!=bytes+kRequestNext)return false;\n',
        '        memcpy(self+kLegacyCurrentSwap,&request,8);\n',
        '        if(next) {memcpy(self+kLegacyReadyHead,&next,8);}\n',
        '        else {\n',
        '            const void *empty=nullptr,*emptyTail=self+kLegacyReadyHead;\n',
        '            memcpy(self+kLegacyReadyHead,&empty,8);\n',
        '            memcpy(self+kLegacyReadyTail,&emptyTail,8);\n',
        '        }\n',
        '        const void *zero=nullptr;\n',
        '        memcpy(const_cast<unsigned char *>(bytes)+kRequestNext,&zero,8);\n',
        '        memcpy(const_cast<unsigned char *>(bytes)+kRequestPrev,&zero,8);\n',
        '        native_legacy_request_state(this,request,3);\n',
        '        return true;\n',
        '    }\n',
        '    void free() override;\n',
        '    bool init(OSDictionary *properties=nullptr) override;\n',
        '    IOReturn setProperties(OSObject *) override;\n',
        '    void systemWillShutdown(IOOptionBits) override;\n',
        '    IOService *probe(IOService *,SInt32 *) override;\n',
        '    bool start(IOService *) override;\n',
        '    void stop(IOService *) override;\n',
        '    IOWorkLoop *getWorkLoop() const override;\n',
        '    IOReturn newUserClient(task_t,void *,UInt32,IOUserClient **) override;\n',
        '    IOReturn setPowerState(unsigned long,IOService *) override;\n',
    ]
    for slot in range(168, audit['legacy_virtual_entries']):
        if slot in named:
            header.append(named[slot])
        elif slot in pure:
            header.append(f' virtual __attribute__((noreturn)) void opaque{slot}()=0;\n')
        else:
            header.append(f' virtual __attribute__((deprecated("Unclassified 20G81 Legacy ABI; do not call"))) void opaque{slot}();\n')
    header += [
        '};\n',
        'static_assert(sizeof(IOMobileFramebufferLegacy)==0x1660,"20G81 Legacy instance extent");\n',
    ]
    return ''.join(header)


def compile_source(record, source, destination, extra=None):
    command = []
    arguments = record['arguments']
    index = 0
    while index < len(arguments):
        value = arguments[index]
        if value == record['file']:
            command.append(str(source))
        elif value == '-o':
            command.extend(['-o', str(destination)])
            index += 1
        elif value == '-Xclang' and arguments[index + 1].startswith('-W'):
            index += 1
        elif not value.startswith('-W'):
            command.append(value)
        index += 1
    command.extend(['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                    '-Wno-c99-designator', '-Wno-reorder-init-list',
                    '-Wno-deprecated-enum-enum-conversion',
                    '-I', str(ROOT / '.cache/xnu-work/osfmk'), '-I', str(OUT)])
    if extra:
        command.extend(extra)
    result = subprocess.run(command, cwd=record['directory'], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    destination.with_suffix('.log').write_text(result.stdout)
    if result.returncode:
        raise SystemExit(result.stdout[-5000:])
    check_object(destination.read_bytes(), destination.name)


def object_symbols(raw):
    image = macho(raw)
    symtab = next(offset for command, offset, _ in image['commands'] if command == 2)
    symoff, count, stroff, strsize = struct.unpack_from('<4I', raw, symtab + 8)
    symbols = []
    for index in range(count):
        strx, kind, section, _, value = struct.unpack_from('<IBBHQ', raw, symoff + index * 16)
        if strx >= strsize:
            raise SystemExit('object symbol string index outside table')
        end = raw.find(b'\0', stroff + strx)
        name = raw[stroff + strx:end].decode()
        symbols.append((name, value, kind))
    return image, symbols


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    kernelcache = find_kernelcache()
    audit = subprocess.check_output(
        [sys.executable, str(ROOT / 'scripts/audit-cheeseburger-legacy-display.py'),
         '--kernelcache', str(kernelcache), '--output', str(AUDIT_OUT)], text=True)
    print(audit, end='')
    abi = json.loads(AUDIT_OUT.read_text())
    header_text = generate_header(abi)
    (OUT / 'OriginalLegacyFramebufferABI.h').write_text(header_text)

    recipe = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    require(recipe.is_file(), f'XNU compile record missing: {recipe}')
    record = json.loads(recipe.read_text().strip().rstrip(','))
    driver = ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplayCheeseburger.cpp'
    probe = find_probe()
    require(driver.is_file(), f'driver source missing: {driver}')
    obj = OUT / 'NativeLegacyDisplay.o'
    compile_source(record, driver, obj)
    probe_obj = OUT / 'LegacyDisplayProbe.o'
    compile_source(record, probe, probe_obj)
    keystore_probe = find_probe().with_name('KeyStoreProbe.cpp')
    require(keystore_probe.is_file(), 'cheeseburger KeyStoreProbe.cpp missing')
    keystore_obj = OUT / 'KeyStoreProbe.o'
    compile_source(record, keystore_probe, keystore_obj)
    keyevents_obj = ROOT / 'build/apple-key-store-state/NativeKeyStoreEvents.o'
    require(keyevents_obj.is_file(), 'AppleKeyStoreState object missing; run build-arm-driver.py AppleKeyStoreState first')

    raw = obj.read_bytes()
    image, symbols = object_symbols(raw)
    vtable = next((value for name, value, _ in symbols if name == '__ZTV19NativeLegacyDisplay'), None)
    require(vtable is not None, 'NativeLegacyDisplay vtable not emitted')
    relocations = {}
    for segment in image['segments']:
        for section in segment['sections']:
            if section['va'] <= vtable < section['va'] + section['size']:
                reloc_offset, reloc_count = struct.unpack_from('<2I', raw, section['command_offset'] + 56)
                for index in range(reloc_count):
                    offset, bits = struct.unpack_from('<2I', raw, reloc_offset + index * 8)
                    if bits >> 27 & 1 and bits >> 28 == 0 and bits >> 25 & 3 == 3:
                        relocations[section['va'] + offset] = symbols[bits & 0xffffff][0]
    count = abi['legacy_virtual_entries']
    compiled = [relocations.get(vtable + 16 + index * 8) for index in range(count)]
    require(all(compiled) and vtable + 16 + count * 8 not in relocations,
            f'compiled vtable is not exactly {count} entries')
    pure = set(abi['abstract_slots'])
    owned = [index for index, name in enumerate(compiled)
             if name.startswith(('__ZN19NativeLegacyDisplay', '__ZNK19NativeLegacyDisplay'))]
    allowed_owned = {0, 1, 7, 14, 84, 86, 87, 141, 155, 174, 177, 178, 182, 184, 188, 210, 211, 212,
                     242, 243, 274, 276, 282, 287, 292, 293, 321, 322, 329, 336}
    required_owned = {84, 86, 87, 141, 155, 174, 177, 178, 182, 184, 188, 210, 212, 274, 276, 282, 287, 321, 336} | pure
    require(set(owned) <= allowed_owned,
            'unexpected owned dispatch slots: ' + str(sorted(set(owned) - allowed_owned)))
    require(required_owned <= set(owned),
            'missing owned dispatch slots: ' + str(sorted(required_owned - set(owned))))
    explicit = {
        '__ZTV25IOMobileFramebufferLegacy': int(abi['legacy_vtable_symbol'], 16),
        '__ZN25IOMobileFramebufferLegacy10gMetaClassE': int(abi['legacy_metaclass'], 16),
        '__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass': int(abi['protected_constructor'], 16),
        '__ZN25IOMobileFramebufferLegacyD2Ev': int(abi['base_destructor'], 16),
        '_native_legacy_vsync_notify': int(abi['original_addresses']['vsync_sender'], 16),
        '_native_legacy_set_refresh_properties': int(abi['original_addresses']['set_refresh_properties'], 16),
        '_native_legacy_request_state': int(abi['original_addresses']['request_state_helper'], 16),
        '_native_legacy_original_swap_prepare': int(abi['original_addresses']['swap_prepare'], 16),
        '_native_legacy_original_swap_submit': int(abi['original_addresses']['swap_submit'], 16),
        '_native_legacy_original_apply_state_request': int(abi['original_addresses']['apply_state_request'], 16),
        # Pre-linked AppleM2ScalerCSCDriver lifecycle/metaclass must not be
        # redefined in our translation unit; alias the audited 20G81 entries.
        '__ZN22AppleM2ScalerCSCDriver10gMetaClassE': int(abi['original_addresses']['scaler_metaclass'], 16),
        '__ZN22AppleM2ScalerCSCDriverC1EPK11OSMetaClass': int(abi['original_addresses']['scaler_ctor_alias'], 16),
        '__ZN22AppleM2ScalerCSCDriverC2EPK11OSMetaClass': int(abi['original_addresses']['scaler_ctor'], 16),
        '__ZN22AppleM2ScalerCSCDriverD1Ev': int(abi['original_addresses']['scaler_dtor_alias'], 16),
        '__ZN22AppleM2ScalerCSCDriverD2Ev': int(abi['original_addresses']['scaler_dtor'], 16),
        '_cheeseburger_iosurface_lookup': int(abi['original_addresses']['iosurface_lookup'], 16),
    }
    for name, spec in abi['iosurface_getters'].items():
        address = spec['final_address']
        explicit['_native_legacy_surface_' + name] = address if isinstance(address, int) else int(address, 16)
    bindings = dict(explicit)
    suffix_to_slot = {}
    native_bad = []
    for index, name in enumerate(compiled):
        if index in owned:
            for prefix in ('__ZN19NativeLegacyDisplay', '__ZNK19NativeLegacyDisplay'):
                if name.startswith(prefix):
                    suffix_to_slot[name[len(prefix):]] = index
            continue
        if '25IOMobileFramebufferLegacy' in name:
            require(index not in pure, f'pure Legacy slot {index} is not guarded/implemented')
            final_address = abi['methods'][index]['final_address']
            require(final_address, f'Legacy slot {index} has no audited final address')
            bindings[name] = int(final_address, 16)
            for prefix in ('__ZN25IOMobileFramebufferLegacy', '__ZNK25IOMobileFramebufferLegacy'):
                if name.startswith(prefix):
                    suffix_to_slot[name[len(prefix):]] = index
        else:
            names = abi['methods'][index]['kernel_names']
            if name not in names:
                native_bad.append((index, name, names))
    require(not native_bad, 'unqualified native vtable entries: ' + str(native_bad[:8]))

    undefined = {name for name, value, kind in symbols if kind == 1 and value == 0}
    for name in sorted(name for name in undefined if '25IOMobileFramebufferLegacy' in name):
        if name in bindings:
            continue
        if re.search(r'C[12]EPK11OSMetaClass$', name):
            bindings[name] = int(abi['protected_constructor'], 16)
            continue
        if re.search(r'D[12]Ev$', name):
            bindings[name] = int(abi['base_destructor'], 16)
            continue
        suffix = None
        for prefix in ('__ZN25IOMobileFramebufferLegacy', '__ZNK25IOMobileFramebufferLegacy'):
            if name.startswith(prefix):
                suffix = name[len(prefix):]
                break
        require(suffix is not None and suffix in suffix_to_slot, f'unmapped original Legacy import: {name}')
        bindings[name] = int(abi['methods'][suffix_to_slot[suffix]]['final_address'], 16)

    # Locate the compiler-generated class-registration initializer. It is
    # staged into the archive as a normal global function and called by the
    # board probe between OSMetaClass::preModLoad and postModLoad.
    init_symbols = sorted({name for name, _, _ in symbols if name.startswith('__GLOBAL__sub_I_')})
    require(len(init_symbols) == 1, f'expected one class-registration initializer, got {init_symbols}')
    init_symbol = init_symbols[0]
    llvm_prefix = None
    brew = shutil.which('brew')
    if brew:
        prefix = subprocess.check_output([brew, '--prefix', 'llvm'], text=True).strip()
        if Path(prefix, 'bin/llvm-objcopy').is_file():
            llvm_prefix = Path(prefix, 'bin')
    if llvm_prefix is None:
        objcopy = shutil.which('llvm-objcopy')
        require(objcopy, 'llvm-objcopy not found')
        llvm_objcopy = Path(objcopy)
    else:
        llvm_objcopy = llvm_prefix / 'llvm-objcopy'
    late = OUT / 'NativeLegacyDisplay.late.o'
    late.unlink(missing_ok=True)
    run([llvm_objcopy, '--remove-section=__DATA,__mod_init_func',
         f'--globalize-symbol={init_symbol}', obj, late])
    late_raw = late.read_bytes()
    late_image, late_symbols = object_symbols(late_raw)
    require(not any(section['name'] == '__mod_init_func'
                    for segment in late_image['segments'] for section in segment['sections']),
            'late object still carries __mod_init_func')
    init_record = next(record for record in late_symbols if record[0] == init_symbol)
    require(init_record[2] & 0x0e == 0x0e and init_record[2] & 0xe0 == 0,
            'class-registration initializer is not an exported text symbol in the late object')

    def text_section(blob):
        info = macho(blob)
        section = next(section for segment in info['segments'] for section in segment['sections']
                       if section['name'] == '__text')
        return blob[section['fileoff']:section['fileoff'] + section['size']]
    require(text_section(raw) == text_section(late_raw), 'late staging changed owned executable instructions')

    keyevents_raw = keyevents_obj.read_bytes()
    keyevents_symbols = object_symbols(keyevents_raw)[1]
    keyevents_init_symbol = '__GLOBAL__sub_I_NativeKeyStoreEvents.cpp'
    require(any(name == keyevents_init_symbol for name, _, _ in keyevents_symbols),
            'AppleKeyStoreState class-registration initializer missing')
    keyevents_late = OUT / 'NativeKeyStoreEvents.late.o'
    keyevents_late.unlink(missing_ok=True)
    run([llvm_objcopy, '--remove-section=__DATA,__mod_init_func',
         f'--globalize-symbol={keyevents_init_symbol}', keyevents_obj, keyevents_late])
    keyevents_late_raw = keyevents_late.read_bytes()
    keyevents_late_image, keyevents_late_symbols = object_symbols(keyevents_late_raw)
    require(not any(section['name'] == '__mod_init_func'
                    for segment in keyevents_late_image['segments'] for section in segment['sections']),
            'AppleKeyStoreState late object still carries __mod_init_func')
    keyevents_init_record = next(record for record in keyevents_late_symbols
                                 if record[0] == keyevents_init_symbol)
    require(keyevents_init_record[2] & 0x0e == 0x0e and keyevents_init_record[2] & 0xe0 == 0,
            'AppleKeyStoreState initializer is not exported text in the late object')
    require(text_section(keyevents_raw) == text_section(keyevents_late_raw),
            'AppleKeyStoreState late staging changed executable instructions')

    asm_lines = []
    for name, value in sorted(bindings.items()):
        asm_lines.append(f'.globl {name}\n.set {name}, {value:#x}\n')
    asm_lines.append(f'.globl _native_legacy_display_static_init\n')
    asm_lines.append(f'.set _native_legacy_display_static_init, {init_symbol}\n')
    assembly = OUT / 'original-bindings.S'
    assembly.write_text(''.join(asm_lines))
    assembly_obj = OUT / 'original-bindings.o'
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-Werror', '-c', assembly, '-o', assembly_obj])
    check_object(assembly_obj.read_bytes(), assembly_obj.name)

    archive = OUT / 'libNativeLegacyDisplay.late.a'
    archive.unlink(missing_ok=True)
    run(['xcrun', 'ar', 'rcs', archive, late, assembly_obj, probe_obj, keystore_obj, keyevents_late])

    def relative_source(path):
        try:
            return str(path.relative_to(ROOT))
        except ValueError:
            try:
                return str(path.resolve().relative_to(ROOT.resolve()))
            except ValueError:
                return str(path)
    sources = [
        driver,
        ROOT / 'drivers/GopFramebuffer/NativeLegacyRequest.h',
        probe,
        keystore_probe,
        ROOT / 'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp',
        ROOT / 'scripts/audit-cheeseburger-legacy-display.py',
    ]
    source_hashes = {}
    for source in sources:
        relative = relative_source(source)
        source_hashes[relative] = sha256(source)
    report = dict(
        archive_sha256=sha256(archive),
        generated_abi_sha256=sha256(OUT / 'OriginalLegacyFramebufferABI.h'),
        audit_sha256=sha256(AUDIT_OUT),
        kernelcache_sha256=abi['kernelcache_sha256'],
        original_family_text_sha256=abi['original_family_text_sha256'],
        compiled_object_sha256=sha256(obj),
        late_object_sha256=sha256(late),
        probe_object_sha256=sha256(probe_obj),
        keystore_probe_object_sha256=sha256(keystore_obj),
        keyevents_late_object_sha256=sha256(keyevents_late),
        bindings_object_sha256=sha256(assembly_obj),
        source_sha256=source_hashes,
        bindings={name: hex(value) for name, value in sorted(bindings.items())},
        virtual_entries=count,
        owned_entries=sorted(owned),
        guarded_backend_leaves=sorted(pure - {211, 212, 292, 293, 321}),
        original_instructions_modified=False,
        physical_panel_qualified=False,
        desktop_verified=False,
    )
    (OUT / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'PASS: 20G81 Legacy display archive built: {len(owned)} owned slots, '
          f'{len(bindings)} original bindings, archive {report["archive_sha256"][:12]}')


if __name__ == '__main__':
    main()
