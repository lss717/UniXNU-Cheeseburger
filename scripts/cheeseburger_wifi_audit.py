"""Offline OnePlus 5 PVT1 modem-firmware and boot-memory audit.

The stock firmware is a build-side input and is never copied into this
repository.  The tool parses NON-HLOS.bin with pyfatfs, validates the
MODEM.MDT program-header table and all MODEM.Bxx blobs, and emits a stable
per-segment load manifest for the vendor PIL sequence.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import plistlib
import re
import struct
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[1]
STOCK_MODEM_REGION = (0x8D000000, 0x7000000)
STOCK_MBA_REGION = (0x94500000, 0x200000)
STOCK_MODEM_MDT_SHA256 = 'f1c05dbcbf988d447de30ad7dcb620f029bf13c00940cf8908ae87019500aae1'
STOCK_MODEM_EXPECTED = {
    'mdt_bytes': 8412,
    'phdr_count': 30,
    'loadable_count': 28,
    'file_segment_count': 25,
    'zero_only_indices': [15, 19, 29],
    'zero_only_count': 3,
    'bxx_file_count': 27,
    'bxx_total_bytes': 56682497,
    'b00_bytes': 1012,
    'b01_bytes': 7400,
    'sum_filesz': 56674085,
    'sum_memsz': 0x06F155F1,
    'sum_zero_fill': 59805388,
    'gap_total': 0x0EAA0F,
    'span_bytes': 0x07000000,
    'min_address': 0x8D000000,
    'max_end': 0x94000000,
    'entry': 0x8D000000,
    'entry_relocated': 0x8D000000,
    'entry_segment_index': 2,
    'relocatable_count': 28,
    'align': 0x100000,
    'verify_calls': 28,
    'verify_code_start': 0x8D000000,
    'verify_length_final': 0x06F155F1,
}
# Board contract that is intentionally audited offline against the real DTB.
ABL = {
    'dram_base': 0x80000000,
    'ramdisk_top': 0x85600000,
    'ramdisk_padding': 0x800,
    'live_dtb_size': 0x200000,
    'live_dtb_padding': 0x800,
    'firmware_fd_base': 0xD0000000,
    'firmware_fd_size': 0x600000,
    'dtb_store': 0xD0007FF8,
    'dtb_store_size': 8,
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def le16(data, offset):
    return struct.unpack_from('<H', data, offset)[0]


def le32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def be32(data, offset):
    return struct.unpack_from('>I', data, offset)[0]


def be64(data, offset):
    return struct.unpack_from('>Q', data, offset)[0]


def elf32_header(data):
    if len(data) < 52 or data[:7] != b'\x7fELF\x01\x01\x01':
        raise ValueError('expected little-endian ELF32')
    return {
        'type': le16(data, 16),
        'machine': le16(data, 18),
        'version': le32(data, 20),
        'entry': le32(data, 24),
        'phoff': le32(data, 28),
        'shoff': le32(data, 32),
        'flags': le32(data, 36),
        'ehsize': le16(data, 40),
        'phentsize': le16(data, 42),
        'phnum': le16(data, 44),
        'shentsize': le16(data, 46),
        'shnum': le16(data, 48),
        'shstrndx': le16(data, 50),
    }


def load_segments(data, split=False):
    """List all ELF32 PT_LOAD records accepted by the vendor loader.

    A PT_LOAD with the vendor hash-metadata flag (p_flags bits 24..26 == 2)
    or zero p_memsz is not a loadable segment.  When split is false the
    program header's file bytes must be present in this buffer; when true
    the caller supplies the MODEM.Bxx blob named by the segment index.
    """
    hdr = elf32_header(data)
    offset, stride, count = hdr['phoff'], hdr['phentsize'], hdr['phnum']
    if offset < 52 or stride != 32 or offset + count * stride > len(data):
        raise ValueError('invalid program header table')
    segments = []
    for index in range(count):
        kind, pos, vaddr, paddr, filesz, memsz, flags, align = struct.unpack_from(
            '<8I', data, offset + index * stride)
        if kind != 1 or (flags & 0x07000000) == 0x02000000 or memsz == 0:
            continue
        if filesz > memsz:
            raise ValueError(f'filesz > memsz in segment {index}')
        if paddr + memsz > 1 << 32:
            raise ValueError(f'segment {index} exceeds 32-bit physical range')
        if not split and filesz and pos + filesz > len(data):
            raise ValueError(f'truncated segment {index}')
        segments.append({
            'index': index,
            'offset': pos,
            'address': paddr,
            'vaddr': vaddr,
            'filesz': filesz,
            'memsz': memsz,
            'flags': flags,
            'align': align,
            'relocatable': bool(flags & 0x08000000),
        })
    if not segments:
        raise ValueError('no loadable segments')
    return segments


def _sorted_load_plan(segments, region):
    region_start, region_size = region
    region_end = region_start + region_size
    relocatable = [s for s in segments if s['relocatable']]
    image_relocated = bool(relocatable)
    base_addr = min(s['address'] for s in (relocatable or segments))

    translated = []
    for seg in segments:
        item = dict(seg)
        item['relocated_address'] = (
            item['address'] - base_addr + region_start
            if item['relocatable'] else item['address'])
        translated.append(item)
    translated.sort(key=lambda s: (s['relocated_address'], s['index']))

    prev_end = region_start
    sum_filesz = sum_memsz = sum_gap = 0
    for order, seg in enumerate(translated, 1):
        start = seg['relocated_address']
        end = start + seg['memsz']
        if start < prev_end or end > region_end or start < region_start:
            raise ValueError(f"overlap or out of bounds: {seg['index']}")
        gap = start - prev_end
        sum_filesz += seg['filesz']
        sum_memsz += seg['memsz']
        sum_gap += gap
        seg.update(
            order=order,
            gap=gap,
            zero_fill=seg['memsz'] - seg['filesz'],
            cumulative_filesz=sum_filesz,
            cumulative_memsz=sum_memsz,
        )
        prev_end = end

    image_relocated = bool(relocatable)
    align = min(relocatable, key=lambda s: s['address'])['align'] if relocatable else 0
    return {
        'segments': translated,
        'base_addr': base_addr,
        'image_relocated': image_relocated,
        'align': align,
        'span_start': translated[0]['relocated_address'],
        'span_end': translated[-1]['relocated_address'] + translated[-1]['memsz'],
        'sum_filesz': sum_filesz,
        'sum_memsz': sum_memsz,
        'sum_gap': sum_gap,
        'boot_end': prev_end,
    }


def check_modem(mdt, read, region, list_files=None):
    """Validate MODEM.MDT + MODEM.Bxx as the vendor PIL loader does."""
    hdr = elf32_header(mdt)
    segments = load_segments(mdt, split=True)
    b00 = read('MODEM.B00')
    b01 = read('MODEM.B01')
    if b00 + b01 != mdt:
        raise ValueError('MDT differs from B00 + B01')
    if list_files is not None:
        names = {Path(name).name for name in list_files
                 if re.fullmatch(r'MODEM\.B\d\d', Path(name).name)}
        wanted = {'MODEM.B00', 'MODEM.B01'} | {
            'MODEM.B%02d' % s['index'] for s in segments if s['filesz']}
        if names != wanted:
            missing = sorted(wanted - names)
            extra = sorted(names - wanted)
            raise ValueError(f'MODEM.Bxx file set mismatch: missing={missing} extra={extra}')

    plan = _sorted_load_plan(segments, region)
    for seg in plan['segments']:
        if seg['filesz']:
            name = 'MODEM.B%02d' % seg['index']
            raw = read(name)
            if len(raw) != seg['filesz']:
                raise ValueError(f'size mismatch: {name}')
            seg['file'] = name
            seg['sha256'] = digest(raw)

    if not plan['image_relocated']:
        entry = hdr['entry']
    else:
        entry = hdr['entry'] - plan['base_addr'] + region[0]
    entry_seg = None
    for seg in plan['segments']:
        if seg['relocated_address'] <= entry < seg['relocated_address'] + seg['memsz']:
            entry_seg = seg
            break
    plan.update(
        segments=plan['segments'],
        entry=hdr['entry'],
        entry_relocated=entry,
        entry_segment_index=entry_seg['index'] if entry_seg else None,
        phdr_count=hdr['phnum'],
        elf=hdr,
    )
    return plan['segments']


def modem_summary(mdt, segments, region, *, bxx_names=None,
                  bxx_total_bytes=None, b00_bytes=None, b01_bytes=None,
                  expected=None):
    hdr = elf32_header(mdt)
    plan = _sorted_load_plan(segments, region)
    segments = plan['segments']
    span_bytes = plan['span_end'] - plan['span_start']
    files = [s for s in segments if s['filesz']]
    zero_only = [s for s in segments if s['filesz'] == 0]
    entry = hdr['entry']
    entry_relocated = (
        entry - plan['base_addr'] + region[0]
        if plan['image_relocated'] else entry)
    entry_seg = next(
        (s for s in segments
         if s['relocated_address'] <= entry_relocated < s['relocated_address'] + s['memsz']),
        None)
    canonical = []
    for s in segments:
        canonical.append({k: s[k] for k in (
            'index', 'address', 'relocated_address', 'filesz', 'memsz',
            'flags', 'align', 'relocatable', 'gap', 'zero_fill',
            'cumulative_filesz', 'cumulative_memsz', 'file', 'sha256')
            if k in s})
    summary = {
        'mdt_bytes': len(mdt),
        'mdt_sha256': digest(mdt),
        'phdr_count': hdr['phnum'],
        'loadable_count': len(segments),
        'file_segment_count': len(files),
        'zero_only_indices': [s['index'] for s in zero_only],
        'zero_only_count': len(zero_only),
        'sum_filesz': plan['sum_filesz'],
        'sum_memsz': plan['sum_memsz'],
        'sum_zero_fill': plan['sum_memsz'] - plan['sum_filesz'],
        'gap_total': plan['sum_gap'],
        'span_bytes': span_bytes,
        'min_address': plan['span_start'],
        'max_end': plan['span_end'],
        'entry': entry,
        'entry_relocated': entry_relocated,
        'entry_segment_index': entry_seg['index'] if entry_seg else None,
        'relocatable_count': sum(1 for s in segments if s['relocatable']),
        'align': plan['align'],
        'region': {'start': region[0], 'size': region[1], 'end': region[0] + region[1]},
        'relocated': plan['image_relocated'],
        'verify_calls': len(segments),
        'verify_code_start': segments[0]['relocated_address'],
        'verify_length_final': segments[-1]['cumulative_memsz'],
        'manifest_sha256': digest(json.dumps(canonical, sort_keys=True, separators=(',', ':')).encode()),
        'segments': segments,
    }
    if bxx_names is not None:
        summary['bxx_files'] = sorted(Path(n).name for n in bxx_names)
        summary['bxx_file_count'] = len(summary['bxx_files'])
    if bxx_total_bytes is not None:
        summary['bxx_total_bytes'] = bxx_total_bytes
    if b00_bytes is not None:
        summary['b00_bytes'] = b00_bytes
    if b01_bytes is not None:
        summary['b01_bytes'] = b01_bytes
    if expected:
        for key, value in expected.items():
            if summary.get(key) != value:
                raise ValueError(f'stock MODEM.MDT {key}: {summary.get(key)!r} != {value!r}')
    return summary


def read_firmware_image(path):
    path = Path(path)
    raw = path.read_bytes()
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            return archive.read('firmware-update/NON-HLOS.bin')
    return raw


def audit_nonhlos(image_bytes, region=STOCK_MODEM_REGION,
                  mba_region=STOCK_MBA_REGION):
    from pyfatfs.PyFatFS import PyFatBytesIOFS
    with PyFatBytesIOFS(io.BytesIO(image_bytes)) as fs:
        names = sorted(Path(n).name for n in fs.listdir('/IMAGE'))
        def read(name):
            return fs.readbytes('/IMAGE/' + name)
        bxx = [n for n in names if re.fullmatch(r'MODEM\.B\d\d', n)]
        hashes = {'NON-HLOS.bin': digest(image_bytes)}
        report = {}
        for name in ('MBA.MBN', 'MODEM.MDT', 'WLANMDSP.MBN'):
            if name in names:
                hashes[name] = digest(read(name))
        if 'MODEM.MDT' not in names:
            raise ValueError('MODEM.MDT missing from NON-HLOS.bin')
        mdt = read('MODEM.MDT')
        mdt_segments = check_modem(mdt, read, region, list_files=bxx)
        b00 = read('MODEM.B00') if 'MODEM.B00' in names else b''
        b01 = read('MODEM.B01') if 'MODEM.B01' in names else b''
        mdt_summary = modem_summary(
            mdt, mdt_segments, region, bxx_names=bxx,
            bxx_total_bytes=sum(len(read(n)) for n in bxx),
            b00_bytes=len(b00), b01_bytes=len(b01),
            expected=STOCK_MODEM_EXPECTED)
        if mdt_summary['mdt_sha256'] != STOCK_MODEM_MDT_SHA256:
            raise ValueError('unexpected MODEM.MDT sha256')
        report['MODEM.MDT'] = mdt_summary
        for name in ('MBA.MBN', 'WLANMDSP.MBN'):
            if name in names:
                report[name] = {'segments': load_segments(read(name))}
        if 'MBA.MBN' in names and len(read('MBA.MBN')) > mba_region[1]:
            raise ValueError('MBA file exceeds staging capacity')
        return hashes, report


def fat_free_bytes(image):
    """Return free payload bytes in a FAT32 volume (used for budget evidence)."""
    if len(image) < 512 or image[510:512] != b'\x55\xaa':
        raise ValueError('not a FAT boot sector')
    bps = struct.unpack_from('<H', image, 11)[0]
    spc = image[13]
    reserved = struct.unpack_from('<H', image, 14)[0]
    fats = image[16]
    fat16 = struct.unpack_from('<H', image, 22)[0]
    total16 = struct.unpack_from('<H', image, 19)[0]
    fat32 = struct.unpack_from('<I', image, 36)[0]
    total32 = struct.unpack_from('<I', image, 32)[0]
    fat_size = fat32 or fat16
    total = total32 or total16
    if not (bps in (512, 1024, 2048, 4096) and spc and reserved and fats and fat_size and total):
        raise ValueError('unsupported FAT geometry')
    data_start = reserved + fats * fat_size
    clusters = (total - data_start) // spc
    fat_start = reserved * bps
    free_clusters = 0
    for index in range(2, clusters + 2):
        at = fat_start + index * 4
        if at + 4 > len(image):
            raise ValueError('truncated FAT')
        if struct.unpack_from('<I', image, at)[0] & 0x0FFFFFFF == 0:
            free_clusters += 1
    return free_clusters * spc * bps


def boot_image_audit(path, nonhlos_image, firmware_report):
    from pyfatfs.PyFatFS import PyFatBytesIOFS
    data = Path(path).read_bytes()
    if len(data) < 2048 or data[:8] != b'ANDROID!':
        raise ValueError('not an Android boot image')
    fields = struct.unpack_from('<8s10I', data, 0)
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr = fields[1:5]
    second_size, _, tags, page, version = fields[5], fields[6], fields[7], fields[8], fields[9]
    kernel_start = page
    ramdisk_start = kernel_start + ((kernel_size + page - 1) // page) * page
    kernel_section = data[kernel_start:kernel_start + kernel_size]
    payload = data[ramdisk_start:ramdisk_start + ramdisk_size]
    import zlib
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    firmware = dec.decompress(kernel_section)
    dtb = dec.unused_data
    if not dec.eof or not dtb:
        raise ValueError('boot kernel section is not gzip firmware + DTB')
    with PyFatBytesIOFS(io.BytesIO(payload)) as pfs:
        names = set(Path(n).name for n in pfs.listdir('/EFI/UniXNU/Payloads'))
        kernel = pfs.readbytes('/EFI/UniXNU/Payloads/kernel.macho')
        adt = pfs.readbytes('/EFI/UniXNU/Payloads/kernel.macho.adt')
        cfg_text = pfs.readtext('/EFI/UniXNU/unixnu.toml')
    cfg = tomllib.loads(cfg_text)
    xnu_entries = [entry for entry in cfg.get('entry', []) if entry.get('type') == 'xnu']
    xnu_args = xnu_entries[0].get('args', '') if xnu_entries else ''
    mdt_summary = firmware_report['MODEM.MDT']
    with PyFatBytesIOFS(io.BytesIO(nonhlos_image)) as ffs:
        mdt = ffs.readbytes('/IMAGE/MODEM.MDT')
        mba = ffs.readbytes('/IMAGE/MBA.MBN') if 'MBA.MBN' in ffs.listdir('/IMAGE') else b''
        segment_present = []
        for seg in mdt_summary['segments']:
            if seg['index'] >= 2 and seg['filesz']:
                raw = ffs.readbytes('/IMAGE/' + seg['file'])
                segment_present.append({'index': seg['index'], 'file': seg['file'],
                                        'embedded': raw in kernel})
    free_bytes = fat_free_bytes(payload)
    dram_base = 0x80000000
    budget = abl_budget(ramdisk_size, dram_base, mdt_summary['sum_filesz'],
                        free_bytes)
    return {
        'boot_image': str(path),
        'boot_image_bytes': len(data),
        'boot_image_sha256': digest(data),
        'header_version': version,
        'page_size': page,
        'kernel_section_bytes': kernel_size,
        'ramdisk_bytes': ramdisk_size,
        'kernel_addr': hex(kernel_addr),
        'ramdisk_addr': hex(ramdisk_addr),
        'tags_addr': hex(tags),
        'firmware_sha256': digest(firmware),
        'appended_dtb_bytes': len(dtb),
        'dtb_sha256': digest(dtb),
        'payload_kernel_sha256': digest(kernel),
        'payload_adt_sha256': digest(adt),
        'payload_files': sorted(names),
        'xnu_args': xnu_args,
        'xnu_w1': next((tok for tok in xnu_args.split() if tok.startswith('w1=')), None),
        'outside_unused_pil_release': 'outside-unused-pil=1' in xnu_args,
        'mdt_occurrences_in_kernel': kernel.count(mdt[:mdt_summary['mdt_bytes']]),
        'mba_occurrences_in_kernel': kernel.count(mba) if mba else 0,
        'segment_presence': segment_present,
        'embedded_segment_count': sum(1 for item in segment_present if item['embedded']),
        'segment_count_with_files': len(segment_present),
        'segment_data_embedded': bool(segment_present) and all(item['embedded'] for item in segment_present),
        'fat_free_bytes': free_bytes,
        'shrink_payload_bytes': ramdisk_size - free_bytes,
        'budget': budget,
        'precheck_ready': (kernel.count(mdt[:mdt_summary['mdt_bytes']]) == 1 and
                           bool(segment_present) and
                           all(item['embedded'] for item in segment_present) and
                           budget['raw_embed_fits'] and
                           'outside-unused-pil=1' not in xnu_args),
    }


def parse_fdt(blob):
    if len(blob) < 40 or blob[:4] != b'\xd0\x0d\xfe\xed':
        raise ValueError('not a flattened device tree')
    magic, total, off_struct, off_strings, off_rsv, ver, last, bootcpu, size_str, size_struct = \
        struct.unpack_from('>10I', blob, 0)
    if total > len(blob) or off_struct + size_struct > total or off_strings + size_str > total:
        raise ValueError('truncated FDT')
    strings = blob[off_strings:off_strings + size_str]
    def string_at(offset):
        end = strings.find(b'\0', offset)
        if end < 0:
            raise ValueError('unterminated FDT string')
        return strings[offset:end].decode('ascii', 'replace')
    root = {'name': '', 'props': {}, 'children': []}
    stack = [root]
    pos = off_struct
    while pos + 4 <= off_struct + size_struct:
        token = be32(blob, pos); pos += 4
        if token == 1:  # BEGIN_NODE
            end = blob.find(b'\0', pos, off_struct + size_struct)
            if end < 0:
                raise ValueError('unterminated FDT node name')
            node = {'name': blob[pos:end].decode('ascii', 'replace'),
                    'props': {}, 'children': []}
            stack[-1]['children'].append(node)
            stack.append(node)
            pos = (end + 1 + 3) & ~3
        elif token == 2:  # END_NODE
            if len(stack) == 1:
                raise ValueError('unbalanced FDT nodes')
            stack.pop()
        elif token == 3:  # PROP
            length, nameoff = struct.unpack_from('>II', blob, pos)
            pos += 8
            if pos + length > off_struct + size_struct:
                raise ValueError('truncated FDT property')
            stack[-1]['props'][string_at(nameoff)] = blob[pos:pos + length]
            pos = (pos + length + 3) & ~3
        elif token == 4:  # NOP
            continue
        elif token == 9:  # END
            break
        else:
            raise ValueError(f'unexpected FDT token {token:#x}')
    # Memory reservation map.
    memreserve = []
    pos = off_rsv
    while pos + 16 <= len(blob):
        base, size = struct.unpack_from('>QQ', blob, pos)
        pos += 16
        if not base and not size:
            break
        memreserve.append((base, size))
    root['memreserve'] = memreserve
    return root


def walk_fdt(node, path=''):
    path = path + '/' + node['name']
    yield path, node
    for child in node['children']:
        yield from walk_fdt(child, path)


def fdt_reg_entries(reg, addr_cells=2, size_cells=2):
    word_count = addr_cells + size_cells
    width = word_count * 4
    if len(reg) % width:
        raise ValueError('malformed FDT reg property')
    out = []
    for at in range(0, len(reg), width):
        words = struct.unpack_from('>' + 'I' * word_count, reg, at)
        addr = 0
        for value in words[:addr_cells]:
            addr = (addr << 32) | value
        size = 0
        for value in words[addr_cells:]:
            size = (size << 32) | value
        out.append((addr, size))
    return out


def fdt_phandle(node):
    for key in ('phandle', 'linux,phandle'):
        if key in node['props'] and len(node['props'][key]) == 4:
            return be32(node['props'][key], 0)
    return None


def fdt_reserved_audit(blob):
    root = parse_fdt(blob)
    nodes = list(walk_fdt(root))
    reserved = next((n for p, n in nodes if p.rstrip('/').endswith('/reserved-memory')), None)
    if reserved is None:
        raise ValueError('FDT has no /reserved-memory')
    addr_cells = be32(reserved['props'].get('#address-cells', b'\0\0\0\2'), 0)
    size_cells = be32(reserved['props'].get('#size-cells', b'\0\0\0\2'), 0)
    regions = []
    by_phandle = {}
    for child in reserved['children']:
        ph = fdt_phandle(child)
        compatible = child['props'].get('compatible', b'').split(b'\0')[0].decode('ascii', 'replace')
        if ph is not None:
            by_phandle[ph] = child
        if 'reg' in child['props']:
            for base, size in fdt_reg_entries(child['props']['reg'], addr_cells, size_cells):
                regions.append({'name': child['name'], 'compatible': compatible,
                                'base': base, 'size': size})
    mss = next((n for p, n in nodes if p.endswith('/qcom,mss@4080000')), None)
    mba_node = next((n for p, n in nodes if p.endswith('/qcom,mba-mem@0') or '/qcom,mba-mem@' in p), None)
    if mss is None or mba_node is None:
        raise ValueError('FDT lacks modem mss or mba-mem node')
    def resolve_region(node):
        prop = node['props'].get('memory-region')
        if not prop or len(prop) != 4:
            raise ValueError(f"{node['name']} lacks memory-region phandle")
        target = by_phandle.get(be32(prop, 0))
        if target is None or 'reg' not in target['props']:
            raise ValueError('memory-region phandle does not resolve to reg')
        entries = fdt_reg_entries(target['props']['reg'], addr_cells, size_cells)
        if len(entries) != 1:
            raise ValueError('expected one reg tuple for memory-region')
        return target['name'], entries[0][0], entries[0][1]
    modem_name, modem_base, modem_size = resolve_region(mss)
    mba_name, mba_base, mba_size = resolve_region(mba_node)
    return {
        'root': root,
        'regions': regions,
        'memreserve': root['memreserve'],
        'modem': {'name': modem_name, 'base': modem_base, 'size': modem_size},
        'mba': {'name': mba_name, 'base': mba_base, 'size': mba_size},
        'phandles': by_phandle,
    }


def _overlap(a_base, a_size, b_base, b_size):
    return a_size > 0 and b_size > 0 and a_base < b_base + b_size and b_base < a_base + a_size


def parse_adt(blob):
    def read_node(at):
        prop_count, child_count = struct.unpack_from('<II', blob, at)
        at += 8
        props = {}
        for _ in range(prop_count):
            raw_name, size = struct.unpack_from('<32sI', blob, at)
            at += 36
            name = raw_name.split(b'\0')[0].decode('ascii', 'replace')
            props[name] = blob[at:at + size]
            at = (at + size + 3) & ~3
        children = {}
        for _ in range(child_count):
            child, at = read_node(at)
            children[child['name']] = child
        node = {'name': props.get('name', b'\0').split(b'\0')[0].decode('ascii', 'replace'),
                'props': props, 'children': children}
        return node, at
    root, end = read_node(0)
    if end != len(blob):
        raise ValueError('ADT trailing bytes')
    return root


def adt_dram(adt):
    root = parse_adt(adt)
    chosen = root['children'].get('chosen', {'props': {}})
    props = chosen['props']
    if 'dram-base' not in props or 'dram-size' not in props:
        raise ValueError('ADT has no dram-base/dram-size')
    base = struct.unpack('<Q', props['dram-base'])[0]
    size = struct.unpack('<Q', props['dram-size'])[0]
    return base, size


def abl_budget(payload_size, dram_base, segment_filesz=None, payload_free_bytes=None):
    max_ramdisk = (ABL['ramdisk_top'] - ABL['ramdisk_padding'] -
                   ABL['live_dtb_size'] - ABL['live_dtb_padding'] - dram_base)
    initrd_end = ABL['ramdisk_top'] - ABL['ramdisk_padding']
    initrd_start = initrd_end - payload_size
    live_start = initrd_start - ABL['live_dtb_size'] - ABL['live_dtb_padding']
    live_end = live_start + ABL['live_dtb_size']
    report = {
        'dram_base': dram_base,
        'ramdisk_top': ABL['ramdisk_top'],
        'ramdisk_padding': ABL['ramdisk_padding'],
        'live_dtb_size': ABL['live_dtb_size'],
        'live_dtb_padding': ABL['live_dtb_padding'],
        'payload_bytes': payload_size,
        'max_ramdisk_bytes': max_ramdisk,
        'headroom_bytes': max_ramdisk - payload_size,
        'abl_initrd': {'start': initrd_start, 'end': initrd_end, 'size': payload_size},
        'abl_live_dtb': {'start': live_start, 'end': live_end, 'size': ABL['live_dtb_size']},
        'within_dram': live_start >= dram_base and initrd_end <= ABL['ramdisk_top'],
    }
    if segment_filesz is not None:
        report.update({
            'segment_filesz': segment_filesz,
            'raw_embed_total_payload': payload_size + segment_filesz,
            'raw_embed_fits': segment_filesz <= (max_ramdisk - payload_size),
            'raw_embed_over_bytes': max(0, segment_filesz - (max_ramdisk - payload_size)),
        })
    if payload_free_bytes is not None:
        report.update({
            'payload_free_bytes': payload_free_bytes,
            'shrink_payload_bytes': payload_size - payload_free_bytes,
            'shrink_plus_segment_bytes': payload_size - payload_free_bytes + (segment_filesz or 0),
            'shrink_embed_fits': (payload_size - payload_free_bytes + (segment_filesz or 0)) <= max_ramdisk,
        })
    return report


def audit_run(run_dir, fdt_blob, adt_blob, firmware_report, xnu_window):
    run = Path(run_dir)
    payload_json = json.loads((run / 'payload.json').read_text()) if (run / 'payload.json').is_file() else {}
    payload_bytes = payload_json.get('payload_bytes')
    images = sorted(run.glob('*.img'))
    if payload_bytes is None and images:
        data = images[0].read_bytes()
        fields = struct.unpack_from('<8s10I', data, 0)
        payload_bytes = fields[4]
    if payload_bytes is None:
        raise ValueError('cannot determine payload size')
    dram_base, dram_size = adt_dram(adt_blob)
    fdt = fdt_reserved_audit(fdt_blob)
    regions = fdt['regions']
    issues = []
    if fdt['modem']['base'] != STOCK_MODEM_REGION[0] or fdt['modem']['size'] != STOCK_MODEM_REGION[1]:
        issues.append('FDT modem region differs from 0x8d000000+0x7000000')
    if fdt['mba']['base'] != STOCK_MBA_REGION[0] or fdt['mba']['size'] != STOCK_MBA_REGION[1]:
        issues.append('FDT MBA region differs from 0x94500000+0x200000')
    overlaps = []
    for i, a in enumerate(regions):
        for b in regions[i + 1:]:
            if _overlap(a['base'], a['size'], b['base'], b['size']):
                overlaps.append([a['name'], b['name']])
    if overlaps:
        issues.append('reserved-memory regions overlap')
    # Runtime windows from the static board contract and the pinned AL build.
    windows = {
        'xnu_window': xnu_window,
        'firmware_fd': (ABL['firmware_fd_base'], ABL['firmware_fd_size']),
        'dtb_store': (ABL['dtb_store'], ABL['dtb_store_size']),
    }
    budget = abl_budget(payload_bytes, dram_base,
                        firmware_report['MODEM.MDT']['sum_filesz'])
    windows['abl_initrd'] = (budget['abl_initrd']['start'],
                             budget['abl_initrd']['end'] - budget['abl_initrd']['start'])
    windows['abl_live_dtb'] = (budget['abl_live_dtb']['start'], budget['abl_live_dtb']['size'])
    reserved_overlaps = []
    for wname, (wbase, wsize) in windows.items():
        for reg in regions:
            if _overlap(wbase, wsize, reg['base'], reg['size']):
                reserved_overlaps.append([wname, reg['name']])
    if reserved_overlaps:
        issues.append('runtime window overlaps a reserved-memory region')
    # Check the actual DTB modem range against every other runtime window.
    modem = (fdt['modem']['base'], fdt['modem']['size'])
    modem_overlaps = [w for w, (base, size) in windows.items()
                      if _overlap(modem[0], modem[1], base, size)]
    if not budget['within_dram']:
        issues.append('ABL initrd/live-DTB window leaves DRAM')
    if 'outside-unused-pil=1' in payload_json.get('kernel_args', ''):
        issues.append('outside-unused-pil=1 would release PIL carveouts')
    return {
        'payload_bytes': payload_bytes,
        'adt_dram': {'base': dram_base, 'size': dram_size},
        'fdt': {'modem': fdt['modem'], 'mba': fdt['mba'], 'regions': regions,
                'memreserve': [{'base': b, 'size': s} for b, s in fdt['memreserve']]},
        'reserved_overlaps': overlaps,
        'runtime_windows': {k: {'base': v[0], 'size': v[1]} for k, v in windows.items()},
        'modem_runtime_overlaps': modem_overlaps,
        'runtime_window_reserved_overlaps': reserved_overlaps,
        'budget': budget,
        'issues': issues,
        'outside_unused_pil_release': 'outside-unused-pil=1' in payload_json.get('kernel_args', ''),
    }


def board(blob):
    """Compatibility helper for the former stock-DTB audit entry point."""
    data = fdt_reserved_audit(blob)
    return {
        'modem_region': [data['modem']['base'], data['modem']['size']],
        'mba_region': [data['mba']['base'], data['mba']['size']],
        'reserved_regions': data['regions'],
    }


def firmware(source, reference=None):
    image = read_firmware_image(source)
    report_hashes, report = audit_nonhlos(image)
    return report_hashes, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dtb', nargs='?', type=Path, help='appended PVT1 flattened device tree')
    parser.add_argument('firmware', nargs='?', type=Path, help='stock NON-HLOS.bin or OTA zip')
    parser.add_argument('run', nargs='?', type=Path, help='run directory with payload/ADT/JSON')
    parser.add_argument('--non-hlos', type=Path, help='stock NON-HLOS.bin (alternative to positional OTA)')
    parser.add_argument('--manifest', type=Path, help='write the JSON manifest here')
    parser.add_argument('--boot-image', type=Path, help='final boot image to audit for carried firmware')
    parser.add_argument('--xnu-window', default='0x180004000:0x280004000',
                        help='runtime vm_first_phys:vm_last_phys from AL evidence')
    args = parser.parse_args()
    if not args.firmware and not args.non_hlos:
        parser.error('stock NON-HLOS.bin or OTA zip is required')
    source = args.non_hlos or args.firmware
    image = read_firmware_image(source)
    hashes, firmware_report = audit_nonhlos(image)
    result = {
        'firmware_hashes': hashes,
        'firmware': firmware_report,
    }
    if args.dtb is not None:
        start, end = (int(part, 0) for part in args.xnu_window.split(':', 1))
        adt_blob = b''
        if args.run is not None and (args.run / 'payload-adt.bin').is_file():
            adt_blob = (args.run / 'payload-adt.bin').read_bytes()
            result['payload_adt_sha256'] = digest(adt_blob)
            if (args.run / 'payload.json').is_file():
                result['payload_json'] = json.loads((args.run / 'payload.json').read_text())
        dtb_blob = args.dtb.read_bytes()
        if adt_blob:
            layout = audit_run(args.run, dtb_blob, adt_blob, firmware_report, (start, end))
            result['memory_audit'] = layout
        else:
            result['fdt'] = board(dtb_blob)
        if args.boot_image is not None:
            result['boot_image_audit'] = boot_image_audit(args.boot_image, image, firmware_report)
    text = json.dumps(result, indent=2) + '\n'
    if args.manifest:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(text)
    print(text)


if __name__ == '__main__':
    main()
