#!/usr/bin/env python3
"""Bundle cheeseburger's two unchanged original 20G81 trust-cache modules.

The iPhone10,2 16.6.1 (20G81) restore IPSW carries StaticTrustCache and
Cryptex1,SystemTrustCache as IM4Ps. DarwinBoot expects the raw version-2
payloads in one little-endian module table. Keep both original modules
byte-for-byte and verify the IPSW manifest selection before writing the bundle.
"""
import argparse
import hashlib
import json
import plistlib
import struct
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DYLD_CACHE_CDHASH = bytes.fromhex('69f890f028f43aa8755c488bfe2c3a6e3e1408de')
COMPONENTS = (
    ('StaticTrustCache',
     'Firmware/096-57032-083.dmg.trustcache',
     'd698962fd3380f31a3ea60e03532a897be5e9e0449d531d4808d23e0990c6d5a',
     'be8b4817d9a635881cfc6ab8065c7053973707e1c024dbf8ef78a5b538ad9b9f',
     2754),
    ('Cryptex1,SystemTrustCache',
     'Firmware/096-56666-083.dmg.trustcache',
     '26afbfd36231a4517f1e57d446e9f8f09aca10dd5ddd5c43480ea8da20344572',
     '78a082227d77f97e95088b63f52388e8d27277b95d5980f11206b9f07a254935',
     61),
)


def der(data, at):
    if at + 2 > len(data):
        raise SystemExit('truncated DER input')
    tag, size = data[at:at + 2]
    at += 2
    if size & 0x80:
        count = size & 0x7f
        if not 0 < count <= 4 or at + count > len(data):
            raise SystemExit('invalid DER length')
        size = int.from_bytes(data[at:at + count], 'big')
        at += count
    if at + size > len(data):
        raise SystemExit('DER value exceeds input')
    return tag, data[at:at + size], at + size


def im4p_payload(data, label):
    tag, sequence, end = der(data, 0)
    fields, cursor = [], 0
    while cursor < len(sequence):
        kind, value, cursor = der(sequence, cursor)
        fields.append((kind, value))
    if (tag != 0x30 or end != len(data) or len(fields) != 4 or
            [kind for kind, _ in fields] != [0x16, 0x16, 0x16, 0x04] or
            fields[0][1] != b'IM4P'):
        raise SystemExit(f'{label}: not an original IM4P wrapper')
    return fields[3][1]


def validate_module(data, label):
    if len(data) < 24 or struct.unpack_from('<I', data)[0] != 2:
        raise SystemExit(f'{label}: not a version-2 trust-cache module')
    entries = struct.unpack_from('<I', data, 20)[0]
    if len(data) != 24 + entries * 24:
        raise SystemExit(f'{label}: unexpected version-2 module length')
    hashes = []
    for index in range(entries):
        offset = 24 + index * 24
        cdhash = data[offset:offset + 20]
        if hashes and hashes[-1] >= cdhash:
            raise SystemExit(f'{label}: CDHashes are not strictly sorted')
        if not 1 <= data[offset + 20] <= 4 or data[offset + 23] != 0:
            raise SystemExit(f'{label}: unsupported hash/flags/reserved bytes')
        hashes.append(cdhash)
    return hashes


def valid_like_darwinboot(bundle):
    if len(bundle) < 8:
        return False
    count = struct.unpack_from('<I', bundle)[0]
    if not 0 < count <= 128:
        return False
    for index in range(count):
        start = struct.unpack_from('<I', bundle, 4 + index * 4)[0]
        end = (struct.unpack_from('<I', bundle, 8 + index * 4)[0]
               if index + 1 < count else len(bundle))
        if (start < 4 + count * 4 or start & 3 or end > len(bundle) or
                end - start < 24 or struct.unpack_from('<I', bundle, start)[0] != 2):
            return False
        entries = struct.unpack_from('<I', bundle, start + 20)[0]
        if end - start != 24 + entries * 24:
            return False
        for entry in range(entries):
            at = start + 24 + entry * 24
            if not 1 <= bundle[at + 20] <= 4 or (
                    entry and bundle[at - 24:at - 4] >= bundle[at:at + 20]):
                return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipsw', required=True, type=Path)
    parser.add_argument('--output', type=Path,
                        default=ROOT / 'build/cheeseburger-original-trust/static-system-trust.bundle')
    args = parser.parse_args()

    with zipfile.ZipFile(args.ipsw) as archive:
        manifest = plistlib.loads(archive.read('BuildManifest.plist'))
        if (manifest.get('ProductVersion') != '16.6.1' or
                manifest.get('ProductBuildVersion') != '20G81' or
                'iPhone10,2' not in manifest.get('SupportedProductTypes', [])):
            raise SystemExit('require the iPhone10,2 iOS 16.6.1 (20G81) restore IPSW')
        identities = [item for item in manifest['BuildIdentities']
                      if item.get('Info', {}).get('DeviceClass') == 'd21ap']
        if not identities:
            raise SystemExit('IPSW has no d21ap build identities')

        modules, component_reports = [], []
        for component, expected_path, im4p_sha, module_sha, expected_entries in COMPONENTS:
            paths, digests = set(), set()
            for identity in identities:
                entry = identity.get('Manifest', {}).get(component)
                if not entry:
                    raise SystemExit(f'd21ap identity lacks {component}')
                paths.add(entry['Info']['Path'])
                digests.add(None if entry.get('Digest') is None else bytes(entry['Digest']))
            if paths != {expected_path} or len(digests) != 1 or None in digests:
                raise SystemExit(f'{component}: unexpected manifest path or digest')
            im4p = archive.read(expected_path)
            manifest_digest = next(iter(digests))
            if (hashlib.sha256(im4p).hexdigest() != im4p_sha or
                    hashlib.sha384(im4p).digest() != manifest_digest):
                raise SystemExit(f'{component}: original IM4P does not match manifest or expected hash')
            module = im4p_payload(im4p, component)
            hashes = validate_module(module, component)
            if (hashlib.sha256(module).hexdigest() != module_sha or
                    len(hashes) != expected_entries):
                raise SystemExit(f'{component}: original module does not match expected identity')
            component_reports.append({
                'component': component,
                'member': expected_path,
                'im4p_sha256': im4p_sha,
                'im4p_sha384': manifest_digest.hex(),
                'module_sha256': module_sha,
                'entries': len(hashes),
                'module_uuid': str(uuid.UUID(bytes=module[4:20])),
            })
            modules.append(module)

    static_hashes = [modules[0][24 + i * 24:44 + i * 24]
                     for i in range(struct.unpack_from('<I', modules[0], 20)[0])]
    system_hashes = [modules[1][24 + i * 24:44 + i * 24]
                     for i in range(struct.unpack_from('<I', modules[1], 20)[0])]
    if DYLD_CACHE_CDHASH in static_hashes or system_hashes.count(DYLD_CACHE_CDHASH) != 1:
        raise SystemExit('the unchanged System module must contain the audited dyld CDHash once')
    system_index = system_hashes.index(DYLD_CACHE_CDHASH)

    header = 4 + 4 * len(modules)
    offsets, cursor = [], header
    for module in modules:
        offsets.append(cursor)
        cursor += len(module)
    bundle = struct.pack(f'<{1 + len(modules)}I', len(modules), *offsets) + b''.join(modules)
    if not valid_like_darwinboot(bundle):
        raise SystemExit('bundle would be rejected by DarwinBoot ValidTrustCaches')
    if len(bundle) != cursor:
        raise AssertionError('bundle size mismatch')

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(bundle)
    report = {
        'schema_version': 1,
        'target': 'iPhone10,2 / iOS 16.6.1 / 20G81 / d21ap',
        'ipsw': str(args.ipsw),
        'component_order': [item[0] for item in COMPONENTS],
        'components': component_reports,
        'dyld_cache_cdhash': DYLD_CACHE_CDHASH.hex(),
        'dyld_cache_module_index': 1,
        'dyld_cache_entry_index': system_index,
        'bundle': str(args.output),
        'bundle_bytes': len(bundle),
        'bundle_sha256': hashlib.sha256(bundle).hexdigest(),
        'bundle_layout': {'count': len(modules), 'offsets': offsets},
        'original_modules_modified': False,
        'credential_or_manifest_chain_verified': False,
    }
    args.output.with_suffix(args.output.suffix + '.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'PASS: original StaticTrustCache + Cryptex1,SystemTrustCache bundle ({len(bundle)} bytes)')
    print(f'SHA-256: {report["bundle_sha256"]}')
    print(f'Target dyld cache CDHash {DYLD_CACHE_CDHASH.hex()} at System module entry {system_index}')


if __name__ == '__main__':
    main()