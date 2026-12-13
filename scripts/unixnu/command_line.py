"""Shared limits for the arguments crossing UniXNU into DarwinBoot and XNU."""
import re

DARWINBOOT_COMMAND_LINE_BYTES = 1024
UFS_CHALLENGE_OPTION = 'cufs'
UFS_NONCE_PATTERN = re.compile(r'[0-9a-fA-F]{32}')

class CommandLineError(ValueError):
    pass

def check_args(arguments, capacity=DARWINBOOT_COMMAND_LINE_BYTES):
    """Return the joined ASCII line after enforcing the fixed DarwinBoot buffer."""
    if capacity < 1:
        raise CommandLineError('command line capacity must be positive')
    for value in arguments:
        if not re.fullmatch(r'[A-Za-z0-9_.\-]+(=[A-Za-z0-9_.,/\-:=]+)?', value):
            raise CommandLineError(f'unsupported kernel argument: {value}')
    line = ' '.join(arguments)
    try:
        encoded = line.encode('ascii')
    except UnicodeEncodeError as error:
        raise CommandLineError('kernel command line must be ASCII') from error
    if len(encoded) + 1 > capacity:
        raise CommandLineError(
            f'the kernel command line is {len(encoded)} bytes plus NUL; '
            f'the limit is {capacity} bytes including NUL')
    return line

def _tokens(line):
    return line.split() if line else []

def compact_ufs_nonce(line):
    """Return the compact cufs challenge nonce, validating there is exactly one."""
    tokens = _tokens(line)
    values = [token.split('=', 1)[1] for token in tokens
              if token.startswith(UFS_CHALLENGE_OPTION + '=') and '=' in token]
    old = [token for token in tokens if token.startswith('cheeseburger-ufs-')]
    if old:
        raise CommandLineError(
            'use one compact cufs=<32 hex> argument; split cheeseburger-ufs-* arguments are not accepted')
    if len(values) > 1:
        raise CommandLineError('cufs may appear only once in the kernel command line')
    if values and not UFS_NONCE_PATTERN.fullmatch(values[0]):
        raise CommandLineError('cufs must carry exactly 32 hexadecimal characters')
    return values[0] if values else None

def validate_entries(document, capacity=DARWINBOOT_COMMAND_LINE_BYTES):
    """Validate every XNU entry of a parsed unixnu.toml document."""
    entries = document.get('entry', [])
    if not isinstance(entries, list):
        raise CommandLineError('unixnu.toml [[entry]] must be an array')
    results = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or entry.get('type') != 'xnu':
            continue
        line = entry.get('args', '')
        if not isinstance(line, str):
            raise CommandLineError(f'XNU entry {index}: args must be a string')
        try:
            result = check_args(_tokens(line), capacity)
        except CommandLineError as error:
            raise CommandLineError(f'XNU entry {index}: {error}') from error
        compact_ufs_nonce(result)
        results.append({'index': index, 'id': entry.get('id'), 'line': result,
                        'bytes_without_nul': len(result.encode('ascii')),
                        'bytes_with_nul': len(result.encode('ascii')) + 1})
    if not results:
        raise CommandLineError('unixnu.toml has no XNU entry')
    return results
