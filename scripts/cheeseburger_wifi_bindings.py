"""Read-only 20G81 WLAN dependency audit. Never emits a kernel or fixups."""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'kits/XnuPrelink'))
import native_prelink as np


def audit(native, stock, root):
    segments = np.macho(stock)['segments']

    def offset(va, length):
        return np.backed_offset(segments, va, length, len(stock))

    info = next(s for s in segments if s['name'] == '__PRELINK_INFO')
    start = offset(info['va'], info['filesize'])
    meta = np.unserialize_xml(stock[start:start + info['filesize']])
    entries = {e['CFBundleIdentifier']: e for e in meta['_PrelinkInfoDictionary']}
    pending = [root]
    ranges = {}
    while pending:
        name = pending.pop()
        entry = entries[name]
        if name in ranges or entry.get('OSKernelResource'):
            continue
        pending.extend(entry.get('OSBundleLibraries') or {})
        ranges[name] = []
        if entry.get('_PrelinkExecutableSize'):
            header = offset(entry['_PrelinkExecutableLoadAddr'], 32)
            for seg in np.macho(stock, header)['segments']:
                if seg['name'] != '__LINKEDIT' and seg['size']:
                    ranges[name].append(range(seg['va'], seg['va'] + seg['size']))

    symbols = {}
    for address, names in np.exports(native, np.macho(native)).items():
        for name in names:
            symbols.setdefault(name, set()).add(address)
    original = np.exports(stock, np.macho(stock))
    base = next(s['va'] for s in segments if s['name'] == '__PRELINK_TEXT')
    packed = meta['_PrelinkLinkKASLROffsets']
    count, = struct.unpack_from('<I', packed)
    if len(packed) != 4 + 4 * count:
        raise ValueError('Invalid relocation table')
    result = {k: {} for k in ranges}
    for delta, in struct.iter_unpack('<I', packed[4:]):
        site = base + delta
        owner = next((k for k, spans in ranges.items() if any(site in r for r in spans)), None)
        if owner is None:
            continue
        target, = struct.unpack_from('<Q', stock, offset(site, 8))
        if any(target in r for spans in ranges.values() for r in spans):
            continue
        try:
            np.unique_kernel_binding(target, original, symbols)
        except ValueError as exc:
            result[owner][hex(target)] = str(exc)
    return result


if __name__ == '__main__':
    kernel, stock = map(Path, sys.argv[1:])
    print(json.dumps(audit(kernel.read_bytes(), stock.read_bytes(),
                           'com.apple.iokit.IO80211Family'), indent=2))
