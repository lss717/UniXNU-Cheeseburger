"""Private OnePlus 5 identity files. Never derive a serial from hardware identifiers."""
import os
from pathlib import Path
import re
import secrets
import struct
import tempfile
import tomllib

from .util import Error


def location(root, alias):
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', alias):
        raise Error('Use a lowercase device alias with letters, digits, underscores or hyphens')
    return Path(root) / 'device-identity' / (alias + '.toml')


def properties(values):
    if set(values) != {'device_serial', 'model_number', 'region_info'}:
        raise Error('Expected device_serial, model_number and region_info in identity file')
    result = {}
    for key, attr, pattern in (
            ('device_serial', 'serial-number', r'CB5[A-Z2-7]{7}'),
            ('model_number', 'model-number', r'[A-Z0-9]{1,16}'),
            ('region_info', 'region-info', r'(?:[A-Z0-9]{1,4}/[A-Z])?')):
        value = values[key]
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise Error(f'Invalid identity field: {key}')
        if value:
            result[attr] = value.encode('ascii') + b'\0'
    return result


def read(path):
    try:
        values = tomllib.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        raise Error(f'Cannot read {path.name}. Restore the original identity file from backup.') from None
    properties(values)
    return values


def load(root, alias):
    path = location(root, alias)
    values = read(path)
    for other in path.parent.glob('*.toml'):
        if other != path and read(other)['device_serial'] == values['device_serial']:
            raise Error('Duplicate device serial in device-identity/')
    return values


def create(root, alias, model_number, region_info):
    path = location(root, alias)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists():
        raise Error(f'{path.name} already exists. Use check to verify it.')
    serial = 'CB5' + ''.join(secrets.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') for _ in range(7))
    values = dict(device_serial=serial, model_number=model_number, region_info=region_info)
    properties(values)
    if any(read(other)['device_serial'] == serial for other in path.parent.glob('*.toml')):
        raise Error('Duplicate device serial. No file was created.')
    # Publish a complete file without overwriting a concurrent creator.
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as f:
            for key, value in values.items():
                f.write(f'{key} = "{value}"\n')
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, path)
    finally:
        os.unlink(tmp)
    return values


def verify(blob, values):
    """Read root properties only. A matching string in a child is insufficient."""
    expected = properties(values)
    if len(blob) < 8:
        raise Error('Truncated ADT header')
    offset = 8
    found = {}
    for _ in range(struct.unpack_from('<I', blob)[0]):
        if offset + 36 > len(blob):
            raise Error('Truncated ADT property')
        key, size = struct.unpack_from('<32sI', blob, offset)
        offset += 36
        key = key.split(b'\0', 1)[0].decode('ascii', errors='replace')
        size &= 0x7fffffff
        if offset + size > len(blob):
            raise Error('Truncated ADT value')
        if key in expected:
            if key in found:
                raise Error(f'Duplicate ADT property: {key}')
            found[key] = blob[offset:offset + size]
        offset += (size + 3) & ~3
    if found != expected:
        raise Error('ADT device identity mismatch')
