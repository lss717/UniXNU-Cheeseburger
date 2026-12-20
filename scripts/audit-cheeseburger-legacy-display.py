#!/usr/bin/env python3
"""Qualify the exact iOS 16.6.1 (20G81) IOMobileFramebufferLegacy ABI.

The input is the un-slid original kernelcache. Every prelinked component
address in the emitted ABI JSON is converted to the final linked address by
adding the profile's 0x4100000 prelink slide; native kernel symbols are left
alone and are resolved by the normal linker.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'kits/XnuPrelink'))
from native_prelink import backed_offset, exports, macho, unserialize_xml

KERNELCACHE_SHA256 = 'c0235ada3c3e9f721b31a9aa2ca7c62c63cc088e325b79af6cf9c4b8c41831cf'
SLIDE = 0x4100000
FAMILY = 'com.apple.iokit.IOMobileGraphicsFamily'
SURFACE = 'com.apple.iokit.IOSurface'
FAMILY_TEXT_SHA256 = '86677d8cf3516179dbd5b73662007db03b214d15556213bba0981af93ce3fb0f'
SURFACE_TEXT_SHA256 = '6da8e1f88d684e9b8fae2873253ffb69fa4da1a789a5c63fa03996f9ebd527ef'

# Final addresses in the 6116c6f prelinked kernel. The raw kernelcache stores
# prelinked component code at these addresses minus SLIDE.
LEGACY_VPTR = 0xfffffff00aeef7a0
LEGACY_VTABLE_SYMBOL = 0xfffffff00aeef790
BASE_VPTR = 0xfffffff00aeed2b0
SERVICE_VPTR = 0xfffffff00aeedb40
USERCLIENT_VPTR = 0xfffffff00aeec328
LEGACY_METACLASS = 0xfffffff00bb458c0
LEGACY_CTOR = 0xfffffff009d19bbc
LEGACY_DTOR = 0xfffffff009d19c08

LEGACY_SLOTS = 338
BASE_SLOTS = 252
SERVICE_SLOTS = 252
USERCLIENT_SLOTS = 187
INSTANCE_BYTES = 0x1660

EXPECTED_PURE = [211, 212, 242, 243, 292, 293, 321, 322, 329]
EXPECTED_OVERRIDES = [0, 1, 7, 14, 21, 44, 79, 85, 86, 87, 111, 141, 155]

# Slot names qualified by the 20G81 static audit. Slots not listed keep their
# original implementation through a direct original-vtable binding.
LEGACY_METHODS = {
    7: 'getMetaClass',
    86: 'start',
    87: 'stop',
    111: 'getWorkLoop',
    141: 'newUserClient',
    155: 'setPowerState',
    177: 'swap_prepare',
    178: 'swap_submit',
    182: 'externalMethodGate',
    184: 'isMainDisplay',
    188: 'getDotPitch',
    212: 'supportedFrameInfo',
    246: 'getDisplayDimensions',
    274: 'startHardware',
    276: 'kickSwapQueue',
    281: 'completeCurrentSwap',
    282: 'validateSwap',
    287: 'getRefreshAttributes',
    296: 'verifySwapHelper',
    321: 'collectCompletionReports',
    336: 'applyStateRequest',
}

SCALER_METACLASS = 0xfffffff00bb3c568
SCALER_CTOR = 0xfffffff009c4a700
SCALER_CTOR_ALIAS = 0xfffffff009c4a6dc
SCALER_DTOR = 0xfffffff009c4a734
SCALER_DTOR_ALIAS = 0xfffffff009c4a724
IOSURFACE_LOOKUP = 0xfffffff009b67e04

ORIGINAL_BINDINGS = {
    'legacy_ctor': 0xfffffff009d19bbc,
    'legacy_dtor': 0xfffffff009d19c08,
    'legacy_metaclass': 0xfffffff00bb458c0,
    'legacy_vtable_symbol': 0xfffffff00aeef790,
    'request_state_helper': 0xfffffff009d1d538,
    'submission_move_helper': 0xfffffff009d2c738,
    'vsync_sender': 0xfffffff009d29838,
    'set_refresh_properties': 0xfffffff009d31610,
    'swap_prepare': 0xfffffff009d219d0,
    'swap_submit': 0xfffffff009d22930,
    'apply_state_request': 0xfffffff009d2a1d8,
    'scaler_metaclass': SCALER_METACLASS,
    'scaler_ctor': SCALER_CTOR,
    'scaler_ctor_alias': SCALER_CTOR_ALIAS,
    'scaler_dtor': SCALER_DTOR,
    'scaler_dtor_alias': SCALER_DTOR_ALIAS,
    'iosurface_lookup': IOSURFACE_LOOKUP,
}

IOSURFACE_GETTERS = {
    'descriptor': dict(address=0xfffffff009b5c71c, encoding='001c40f9c0035fd6', field='0x38', wide=True),
    'width': dict(address=0xfffffff009b5c7f4, encoding='009040b9c0035fd6', field='0x90', wide=False),
    'height': dict(address=0xfffffff009b5c7fc, encoding='009440b9c0035fd6', field='0x94', wide=False),
    'stride': dict(address=0xfffffff009b5c80c, encoding='009840b9c0035fd6', field='0x98', wide=False),
    'allocation': dict(address=0xfffffff009b5c804, encoding='00a040b9c0035fd6', field='0xa0', wide=False),
    'format': dict(address=0xfffffff009b5c7e4, encoding='00a440b9c0035fd6', field='0xa4', wide=False),
    'planes': dict(address=0xfffffff009b5c82c, encoding='00b040b9c0035fd6', field='0xb0', wide=False),
    'bpe': dict(address=0xfffffff009b5c814, encoding='00384179c0035fd6', field='0x9c', wide=False),
    'element_width': dict(address=0xfffffff009b5c81c, encoding='00784239c0035fd6', field='0x9e', wide=False),
    'element_height': dict(address=0xfffffff009b5c824, encoding='007c4239c0035fd6', field='0x9f', wide=False),
}

REQUEST_CONSTANTS = dict(
    rect0=17,
    rect1=81,
    masks=792,
    options=804,
    dims=816,
    surfaces=2184,
    pointer=2200,
    next=2408,
    previous=2416,
)
CONTROLLER_FIELDS = dict(
    current=4872,
    ready_head=4880,
    ready_tail=4888,
    pending_head=4896,
    pending_tail=4904,
)
OBJECT_FIELDS = dict(
    provider=0x13b0,
    work_loop=0x13b8,
    vsync_clients=0x1380,
    width=0x1458,
    height=0x145c,
    scheduling=0x1474,
    scanout_power=0x1478,
    instance_bytes=INSTANCE_BYTES,
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def require(value, message):
    if not value:
        raise SystemExit(message)


def locate_kernelcache(explicit):
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    for base in [Path.cwd(), ROOT, *Path.cwd().parents, *ROOT.parents]:
        candidates += [
            base / 'ipsw/20G81/kernelcache.decompressed',
            base / 'out/ipsw/20G81/kernelcache.decompressed',
        ]
    candidates.append(Path(r'C:\Users\ls\AppData\Local\Temp\cheeseburger-20G81-kernelcache.decompressed'))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SystemExit('20G81 kernelcache.decompressed not found; pass --kernelcache')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernelcache', type=Path)
    parser.add_argument('--output', type=Path,
                        default=ROOT / 'build/display-analysis/cheeseburger-legacy-display-abi.json')
    args = parser.parse_args()

    path = locate_kernelcache(args.kernelcache)
    blob = path.read_bytes()
    require(sha256(blob) == KERNELCACHE_SHA256, 'kernelcache SHA-256 is not the pinned 20G81 image')
    image = macho(blob)
    symbols = exports(blob, image)
    names = {name: address for address, group in symbols.items() for name in group}

    # Locate the actual embedded module Mach-Os and qualify their executable
    # hashes, not just their names.
    info = next(segment for segment in image['segments'] if segment['name'] == '__PRELINK_INFO')
    info_at = backed_offset(image['segments'], info['va'], info['filesize'], len(blob))
    metadata = unserialize_xml(blob[info_at:info_at + info['filesize']])
    entries = {entry['CFBundleIdentifier']: entry for entry in metadata['_PrelinkInfoDictionary']}
    module_info = {}
    for identifier, expected_sha in ((FAMILY, FAMILY_TEXT_SHA256), (SURFACE, SURFACE_TEXT_SHA256)):
        require(identifier in entries, f'missing embedded module {identifier}')
        load = entries[identifier]['_PrelinkExecutableLoadAddr']
        module_at = backed_offset(image['segments'], load, 32, len(blob))
        module = macho(blob, module_at)
        text = next(segment for segment in module['segments'] if segment['name'] == '__TEXT_EXEC')
        text_at = backed_offset(image['segments'], text['va'], text['size'], len(blob))
        digest = sha256(blob[text_at:text_at + text['size']])
        require(digest == expected_sha, f'{identifier} __TEXT_EXEC hash changed: {digest}')
        module_info[identifier] = dict(load_address=load, text_va=text['va'], text_size=text['size'],
                                       text_sha256=digest)

    def raw_value(final_address):
        """Convert an audited final prelinked address back to the original kernelcache."""
        return final_address - SLIDE

    def read(final_address, length):
        at = backed_offset(image['segments'], raw_value(final_address), length, len(blob))
        return blob[at:at + length]

    def words(final_address, count):
        return struct.unpack('<' + 'I' * count, read(final_address, 4 * count))

    def expect_words(final_address, expected, label):
        actual = words(final_address, len(expected))
        require(actual == tuple(expected), f'{label} instruction window changed: '
                + ' '.join(f'{value:08x}' for value in actual))

    def expect_encoding(final_address, expected_hex, label):
        actual = read(final_address, len(expected_hex) // 2).hex()
        require(actual == expected_hex, f'{label} encoding changed: {actual}')

    pure_target = names.get('___cxa_pure_virtual')
    require(pure_target is not None, 'original kernel lacks ___cxa_pure_virtual')

    legacy = struct.unpack('<' + 'Q' * LEGACY_SLOTS, read(LEGACY_VPTR, LEGACY_SLOTS * 8))
    base = struct.unpack('<' + 'Q' * BASE_SLOTS, read(BASE_VPTR, BASE_SLOTS * 8))
    service = struct.unpack('<' + 'Q' * SERVICE_SLOTS, read(SERVICE_VPTR, SERVICE_SLOTS * 8))
    userclient = struct.unpack('<' + 'Q' * USERCLIENT_SLOTS, read(USERCLIENT_VPTR, USERCLIENT_SLOTS * 8))
    require(all(base) and all(service) and all(userclient), 'original class vtables contain null slots')
    require(all(legacy) and read(LEGACY_VPTR + LEGACY_SLOTS * 8, 24) == bytes(24),
            'original Legacy vtable extent is not exactly 338 nonnull entries')
    pure = [index for index, value in enumerate(legacy) if value == pure_target]
    require(pure == EXPECTED_PURE, f'unexpected Legacy pure virtual slots: {pure}')
    changed = [index for index, (a, b) in enumerate(zip(base, legacy)) if a != b]
    base_overrides = [index for index in changed if index < 168]
    require(base_overrides == EXPECTED_OVERRIDES,
            f'unexpected Legacy base-slot overrides: {base_overrides}')
    require(all(index >= 168 for index in changed if index >= 168), 'Legacy vtable mismatch')
    FAMILY_TEXT_START = module_info[FAMILY]['text_va']
    FAMILY_TEXT_SIZE = module_info[FAMILY]['text_size']

    # The vtable symbol is the address point minus 16 (offset-to-top plus typeinfo).
    require(LEGACY_VTABLE_SYMBOL == LEGACY_VPTR - 16, 'Legacy vtable symbol address mismatch')
    # Slot 7 returns the exact Legacy metaclass.
    expect_words(legacy[7] + SLIDE,
                 [0xd10043ff, 0xf90007e0, 0x9000f160, 0x91230000, 0x910043ff, 0xd65f03c0],
                 'Legacy getMetaClass')
    def branch_target(final_address):
        word = words(final_address, 1)[0]
        require(word & 0xfc000000 == 0x94000000, f'expected BL at {final_address:#x}')
        immediate = word & 0x3ffffff
        if immediate & 0x2000000:
            immediate -= 0x4000000
        return final_address + immediate * 4

    # Constructor stores the exact Legacy vtable and calls the protected Service ctor.
    # The true constructor entry is the sub sp/stp x29,x30/add x29 prologue at
    # 0x9d19bbc; 0x9d19bc8 is four instructions into the body (the vptr setup).
    expect_words(LEGACY_CTOR, [0xd100c3ff, 0xa9027bfd, 0x910083fd, 0xd0008ea8,
                                 0x911e4108, 0x91004108, 0xf90007e8, 0xf81f83a0],
                 'Legacy constructor prologue')
    require(branch_target(LEGACY_CTOR + 0x30) == 0xfffffff009d0f86c, 'Legacy protected Service ctor call')
    expect_words(LEGACY_DTOR, [0xd10083ff, 0xa9017bfd, 0x910043fd, 0xf90007e0], 'Legacy destructor header')
    require(branch_target(LEGACY_DTOR + 0x18) == 0xfffffff009d0f8b8, 'Legacy protected Service dtor call')

    # Method entry points and instruction evidence from the exact raw module.
    methods = []
    for slot, address in enumerate(legacy):
        if slot in pure:
            methods.append(dict(slot=slot, address=None, raw_address=hex(pure_target),
                                final_address=None, abstract=True, name=LEGACY_METHODS.get(slot),
                                kernel_names=[]))
            continue
        require(FAMILY_TEXT_START <= address < FAMILY_TEXT_START + FAMILY_TEXT_SIZE
                or address in symbols, f'slot {slot} target is not in the family or native kernel')
        methods.append(dict(slot=slot, address=hex(address), raw_address=hex(address),
                            final_address=hex(address + SLIDE),
                            abstract=False, name=LEGACY_METHODS.get(slot),
                            kernel_names=symbols.get(address, [])))

    def require_method_slot(slot, final_address, label):
        require(legacy[slot] == raw_value(final_address),
                f'{label}: expected slot {slot} to be {final_address:#x}, got {legacy[slot] + SLIDE:#x}')

    require_method_slot(86, 0xfffffff009d1a8cc, 'Legacy start')
    require_method_slot(87, 0xfffffff009d1bff4, 'Legacy stop')
    require_method_slot(111, 0xfffffff009d202bc, 'Legacy getWorkLoop')
    require_method_slot(141, 0xfffffff009d1c840, 'Legacy newUserClient')
    require_method_slot(155, 0xfffffff009d2a390, 'Legacy setPowerState')
    require_method_slot(177, 0xfffffff009d219d0, 'swap_prepare')
    require_method_slot(178, 0xfffffff009d22930, 'swap_submit')
    require_method_slot(182, 0xfffffff009d32684, 'externalMethodGate')
    require_method_slot(184, 0xfffffff009d20264, 'isMainDisplay')
    require_method_slot(188, 0xfffffff009d2b128, 'getDotPitch')
    require_method_slot(246, 0xfffffff009d327ac, 'getDisplayDimensions')
    require_method_slot(274, 0xfffffff009d25e44, 'startHardware')
    require_method_slot(276, 0xfffffff009d272b8, 'kickSwapQueue')
    require_method_slot(281, 0xfffffff009d28ce4, 'completeCurrentSwap')
    require_method_slot(282, 0xfffffff009d28d10, 'validateSwap')
    require_method_slot(287, 0xfffffff009d314b4, 'getRefreshAttributes')
    require_method_slot(296, 0xfffffff009d2f4a0, 'verifySwapHelper')
    require_method_slot(336, 0xfffffff009d2a1d8, 'applyStateRequest')
    expect_words(0xfffffff009d32684, [0xd10043ff, 0xf90007e0, 0x52800000, 0x910043ff, 0xd65f03c0],
                 'external method gate returns zero')

    # Start calls startHardware through slot 274; the base kick is empty.
    expect_words(0xfffffff009d1b5d4, [0xf9400008, 0xf9444908, 0xd63f0100], 'start -> startHardware')
    expect_words(0xfffffff009d272b8, [0xd10043ff, 0xf90007e0, 0x910043ff, 0xd65f03c0], 'base kickSwapQueue')
    # completeCurrentSwap passes true to the inner completion entry.
    require(branch_target(0xfffffff009d28d00) == 0xfffffff009d1e12c, 'completeCurrentSwap completion target')
    expect_words(0xfffffff009d28cf4, [0xf94007e0, 0x52800028, 0x12000101, 0x97ffd50b], 'completeCurrentSwap args')
    # validateSwap base returns false; the submit path dispatches slot 282 and logs verify_swap failed on refusal.
    expect_words(0xfffffff009d28d10, [0xd10043ff, 0xf90007e0, 0xf90003e1, 0x52800008, 0x12000100, 0x910043ff, 0xd65f03c0],
                 'base validateSwap false')
    expect_words(0xfffffff009d245ac, [0xf85303a1, 0xf9400008, 0xf9446908], 'submit dispatches slot 282')
    require(branch_target(0xfffffff009d24608) == 0xfffffff009d34cec, 'verify_swap failure log call')
    # Slot 296 is the internal verify helper and is not the platform validator.
    expect_words(0xfffffff009d2f4c0, [0xb9431908, 0x52b00009, 0x6a090108, 0x1a9f17e8], 'slot 296 request masks')

    # Queue storage and pending -> ready -> current flow.
    expect_words(0xfffffff009d1b45c,
                 [0xd282620a, 0xf909893f, 0xaa0903e8, 0x8b0a0108, 0xf9098d28, 0x14000001,
                  0x14000001, 0xf9404fe9, 0xd282640a, 0xf909913f, 0xaa0903e8, 0x8b0a0108, 0xf9099528],
                 'ready/pending tail queue initialization')
    expect_words(0xfffffff009d1b70c, [0xf909851f], 'current swap clear')
    expect_words(0xfffffff009d24ef4,
                 [0xf94007e0, 0xd2826409, 0xaa0003e8, 0x8b090101, 0xd2826209, 0xaa0003e8, 0x8b090102, 0xf85e83a3],
                 'submission pending->ready helper args')
    require(branch_target(0xfffffff009d24f14) == 0xfffffff009d2c738, 'submission move helper target')
    expect_words(0xfffffff009d24ff8, [0xf94007e0, 0xf9400008, 0xf9445108, 0xd63f0100], 'submission dispatches slot 276')
    # Move helper matches request swap ID at 0x314 and links at 0x968/0x970.
    expect_words(0xfffffff009d2c7ac, [0xf85d83a8, 0xb9431508, 0xf85d03a9, 0xb9431529], 'move helper swap id')
    expect_words(0xfffffff009d2c7d4, [0xf85d83a8, 0xf944b508, 0xf1000108, 0x1a9f17e8], 'move helper next link')
    expect_words(0xfffffff009d2c904, [0xf9000128, 0x14000001], 'move helper unlink store')
    expect_words(0xfffffff009d2cbb4, [0xf85d83a1, 0x52800022, 0x97ffc25f], 'move helper state argument')
    require(branch_target(0xfffffff009d2cbbc) == 0xfffffff009d1d538, 'move helper request state target')

    # Object state fields and measured geometry getters.
    expect_words(0xfffffff009d32788, [0xb9545900], 'getDisplayDimensions width field')
    expect_words(0xfffffff009d327a0, [0xb9545d00], 'getDisplayDimensions height field')
    expect_words(0xfffffff009d2a240, [0xb9547529], 'applyStateRequest display state read')
    expect_words(0xfffffff009d2a260, [0xb9147528], 'applyStateRequest display state write')
    expect_words(0xfffffff009d2a294, [0xb9547929], 'applyStateRequest power state read')
    expect_words(0xfffffff009d2a2b4, [0xb9147928], 'applyStateRequest power state write')

    # Vsync client list at +0x1380 and the original refresh publisher.
    expect_words(0xfffffff009d29838, [0xd10203ff, 0xa9077bfd, 0x9101c3fd, 0xf81f83a0, 0xf81f03a1, 0xf81e83a2],
                 'vsync sender prologue')
    expect_words(0xfffffff009d29948, [0xf949c108], 'vsync sender client list 0x1380')
    expect_words(0xfffffff009d314b4, [0xd10183ff, 0xa9057bfd, 0x910143fd, 0xd2888888], 'getRefreshAttributes prologue')
    expect_words(0xfffffff009d31610, [0xd10203ff, 0xa9077bfd, 0x9101c3fd, 0xf81f03a0, 0xf85f03a8, 0xf9000fe8,
                                       0xb201f3e8, 0xf90013e8], 'setDisplayRefreshProperties prologue')

    # IOSurface getters are pure one-instruction accessors; alias them directly.
    getters = {}
    for name, spec in IOSURFACE_GETTERS.items():
        expect_encoding(spec['address'], spec['encoding'], f'IOSurface {name} getter')
        getters[name] = dict(final_address=hex(spec['address']), encoding=spec['encoding'],
                             field=spec['field'], wide=spec['wide'])

    require(LEGACY_METACLASS == 0xfffffff00bb458c0, 'Legacy metaclass constant mismatch')

    # Pre-linked 20G81 AppleM2ScalerCSCDriver and IOSurfaceRoot::lookupSurface.
    # All expect_words inputs are final addresses; raw_value applies the slide.
    require(SCALER_METACLASS == 0xfffffff00bb3c568, 'Scaler metaclass constant mismatch')
    expect_words(0xfffffff009c53930,
                 [0xa9bf7bfd, 0x910003fd, 0xb000f740, 0x9115a000,
                  0xb0ff9e01, 0x91287021, 0xd00092e2, 0xf945c042],
                 'AppleM2ScalerCSCDriver metaclass initializer')
    expect_words(SCALER_CTOR,
                 [0xa9bf7bfd, 0x910003fd, 0x9400cec3, 0x900093c8, 0x91006108,
                  0xf9000008, 0xf901201f, 0xa8c17bfd], 'AppleM2ScalerCSCDriver C2')
    expect_words(SCALER_CTOR_ALIAS,
                 [0xa9bf7bfd, 0x910003fd, 0x9400cecc, 0x900093c8, 0x91006108,
                  0xf9000008, 0xf901201f, 0xa8c17bfd], 'AppleM2ScalerCSCDriver C1')
    expect_words(SCALER_DTOR,
                 [0x900093c8, 0x91006108, 0xf9000008, 0x1400ceb8],
                 'AppleM2ScalerCSCDriver D2')
    expect_words(SCALER_DTOR_ALIAS,
                 [0x900093c8, 0x91006108, 0xf9000008, 0x1400cebc],
                 'AppleM2ScalerCSCDriver D1')
    expect_words(IOSURFACE_LOOKUP,
                 [0xa9bd57f6, 0xa9014ff4, 0xa9027bfd, 0x910083fd, 0xaa0203f5,
                  0xaa0103f6, 0xaa0003f4, 0xaa0203e1], 'IOSurfaceRoot lookupSurface')

    # Slot 7's ADRP+ADD pair decodes to raw LEGACY_METACLASS-SLIDE; verify
    # the two pages independently against the raw instruction words.
    adrp_word, add_word = words(legacy[7] + SLIDE, 6)[2:4]
    adrp_immediate = ((adrp_word >> 5) & 0x7ffff) << 2 | ((adrp_word >> 29) & 3)
    if adrp_immediate & 0x100000:
        adrp_immediate -= 0x200000
    decoded_metaclass = ((raw_value(legacy[7] + SLIDE) & ~4095) + (adrp_immediate << 12)
                         + ((add_word >> 10) & 4095)) + SLIDE
    require(decoded_metaclass == LEGACY_METACLASS,
            f'slot 7 does not return LEGACY_METACLASS: {decoded_metaclass:#x}')

    output = dict(
        target='iOS 16.6.1 / 20G81',
        kernelcache_sha256=KERNELCACHE_SHA256,
        prelink_slide=hex(SLIDE),
        original_family_text_sha256=FAMILY_TEXT_SHA256,
        original_surface_text_sha256=SURFACE_TEXT_SHA256,
        module_info=module_info,
        legacy_instance_bytes=INSTANCE_BYTES,
        legacy_virtual_entries=LEGACY_SLOTS,
        base_virtual_entries=BASE_SLOTS,
        service_virtual_entries=SERVICE_SLOTS,
        userclient_virtual_entries=USERCLIENT_SLOTS,
        base_vptr=hex(BASE_VPTR),
        service_vptr=hex(SERVICE_VPTR),
        legacy_vptr=hex(LEGACY_VPTR),
        legacy_vtable_symbol=hex(LEGACY_VTABLE_SYMBOL),
        userclient_vptr=hex(USERCLIENT_VPTR),
        legacy_metaclass=hex(LEGACY_METACLASS),
        protected_constructor=hex(LEGACY_CTOR),
        base_destructor=hex(LEGACY_DTOR),
        abstract_slots=pure,
        inherited_base_overrides=EXPECTED_OVERRIDES,
        methods=methods,
        request_constants=REQUEST_CONSTANTS,
        controller_fields=CONTROLLER_FIELDS,
        object_fields=OBJECT_FIELDS,
        original_addresses={key: hex(value) for key, value in ORIGINAL_BINDINGS.items()},
        iosurface_getters=getters,
        static_dispatch_audit=True,
        original_instructions_modified=False,
        device_commands_executed=False,
        desktop_verified=False,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + '\n')
    print(f'PASS: 20G81 Legacy ABI has {LEGACY_SLOTS} slots, {len(pure)} abstract leaves, '
          f'{len(base_overrides)} base overrides; kernelcache {KERNELCACHE_SHA256[:12]}')


if __name__ == '__main__':
    main()
