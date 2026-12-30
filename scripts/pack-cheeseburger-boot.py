#!/usr/bin/env python3
"""Replace the payload ramdisk in the verified OnePlus 5 boot image layout."""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from unixnu.command_line import (  # noqa: E402
    DARWINBOOT_COMMAND_LINE_BYTES, CommandLineError, validate_entries,
)

PAGE = 2048
KERNEL_ADDR = 0x10000000
RAMDISK_ADDR = 0x12000000
TAGS_ADDR = 0x18000000


def align(value, boundary):
    return (value + boundary - 1) & -boundary


def validate_payload_command_lines(payload, capacity):
    """Read the final payload FAT entry and enforce DarwinBoot's fixed buffer."""
    mcopy = shutil.which('mcopy')
    if not mcopy:
        raise SystemExit('mcopy is required to validate the final payload command line')
    with tempfile.TemporaryDirectory(prefix='cheeseburger-args-') as directory:
        config = Path(directory) / 'unixnu.toml'
        result = subprocess.run([
            mcopy, '-o', '-i', str(payload), '::/EFI/UniXNU/unixnu.toml', str(config),
        ], capture_output=True, text=True)
        if result.returncode:
            raise SystemExit(f'cannot read unixnu.toml from payload: {result.stderr.strip() or result.stdout.strip()}')
        try:
            text = config.read_bytes().decode('ascii')
            document = tomllib.loads(text)
            return validate_entries(document, capacity, cheeseburger=True)
        except (UnicodeDecodeError, tomllib.TOMLDecodeError, CommandLineError) as error:
            raise SystemExit(f'invalid unixnu.toml command line: {error}') from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--template', required=True, type=Path,
                        help='known-bootable v1 boot image with the firmware/DTB kernel section')
    parser.add_argument('--ramdisk', required=True, type=Path, help='unixnu payload.img FAT volume')
    parser.add_argument('--firmware', type=Path, help='optional replacement MSM8998PKG_UEFI.fd; the template DTB is preserved')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--command-line-capacity', type=int, default=DARWINBOOT_COMMAND_LINE_BYTES,
                        help='DarwinBoot CommandLine bytes including the terminating NUL (default: 1024)')
    args = parser.parse_args()

    command_lines = validate_payload_command_lines(args.ramdisk, args.command_line_capacity)
    data = args.template.read_bytes()
    ramdisk = args.ramdisk.read_bytes()
    if data[:8] != b'ANDROID!' or len(data) < 48:
        raise SystemExit('template is not an Android boot image')
    fields = struct.unpack_from('<8s10I', data, 0)
    kernel_size, kernel_addr, old_ramdisk_size, ramdisk_addr, second_size, _, tags, page, version, _ = fields[1:]
    if (version, page, kernel_addr, ramdisk_addr, tags, second_size) != (
            1, PAGE, KERNEL_ADDR, RAMDISK_ADDR, TAGS_ADDR, 0):
        raise SystemExit('template does not match the verified OnePlus 5 v1 layout')
    kernel_start = page
    ramdisk_start = kernel_start + align(kernel_size, page)
    template_end = ramdisk_start + align(old_ramdisk_size, page)
    if template_end != len(data):
        raise SystemExit('template has unexpected trailing bytes')
    template_kernel = data[kernel_start:kernel_start + kernel_size]
    try:
        unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
        template_firmware = unpacker.decompress(template_kernel)
    except zlib.error as error:
        raise SystemExit(f'template kernel is not valid gzip firmware: {error}') from error
    if not unpacker.eof or not unpacker.unused_data:
        raise SystemExit('template kernel is not firmware gzip followed by an appended DTB')
    dtb = unpacker.unused_data
    firmware = args.firmware.read_bytes() if args.firmware else template_firmware
    compressor = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    kernel = compressor.compress(firmware) + compressor.flush() + dtb
    if len(ramdisk) > old_ramdisk_size:
        raise SystemExit(f'payload is {len(ramdisk)} bytes, template capacity is {old_ramdisk_size}')

    header = bytearray(data[:page])
    struct.pack_into('<I', header, 8, len(kernel))
    struct.pack_into('<I', header, 16, len(ramdisk))
    output_ramdisk_start = kernel_start + align(len(kernel), page)
    output = bytes(header) + kernel + b'\0' * (align(len(kernel), page) - len(kernel))
    output += ramdisk + b'\0' * (align(len(ramdisk), page) - len(ramdisk))

    out_fields = struct.unpack_from('<8s10I', output, 0)
    if out_fields[0] != b'ANDROID!' or out_fields[1] != len(kernel) or out_fields[3] != len(ramdisk):
        raise SystemExit('output header verification failed')
    check_kernel = output[page:page + len(kernel)]
    unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
    check_firmware = unpacker.decompress(check_kernel)
    check_ramdisk = output[output_ramdisk_start:output_ramdisk_start + len(ramdisk)]
    if check_kernel != kernel or check_firmware != firmware or unpacker.unused_data != dtb or check_ramdisk != ramdisk:
        raise SystemExit('output section verification failed')

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(output)
    report = {
        'template': str(args.template),
        'template_sha256': hashlib.sha256(data).hexdigest(),
        'kernel_sha256': hashlib.sha256(kernel).hexdigest(),
        'firmware_sha256': hashlib.sha256(firmware).hexdigest(),
        'firmware_source': str(args.firmware) if args.firmware else 'template',
        'appended_dtb_bytes': len(dtb),
        'ramdisk_sha256': hashlib.sha256(ramdisk).hexdigest(),
        'ramdisk_bytes': len(ramdisk),
        'header_version': version,
        'page_size': page,
        'kernel_address': hex(kernel_addr),
        'ramdisk_address': hex(ramdisk_addr),
        'tags_address': hex(tags),
        'image_sha256': hashlib.sha256(output).hexdigest(),
        'image_bytes': len(output),
        'command_line_limit_bytes': args.command_line_capacity,
        'command_lines': command_lines,
    }
    args.output.with_suffix(args.output.suffix + '.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
