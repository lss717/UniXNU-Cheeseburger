"""Device UEFI firmware backends.

The Mu-Silicium backend builds a checkout whose layout is Resources/Configs and
the shared EDK II tree.  The edk2-msm8998 backend drives a legacy MSM8998
checkout through its own build.sh and then exposes the generated firmware
volume to the UniXNU boot-image step.
"""
import hashlib
import json
import os
import shlex
import shutil
import struct
import zlib
from pathlib import Path

from .config import load_toml
from .util import Error, clang_bin, git, log, run, tool, validate_clang_bin

BACKENDS = ('mu-silicium', 'edk2-msm8998')

# edk2-msm8998@c4cf20d stores this EDK2 source with CRLF line endings, while
# its h237 compatibility patch is encoded with LF.  Git apply therefore
# rejects the untouched submodule even though the patch is required for
# diagnostic exception context output.  Normalize only this exact, reviewed
# source file before handing the tree to the upstream build script; the script
# still applies the patch normally and all exception-reporting semantics stay
# unchanged.  Other revisions and mismatched patches fail closed.
_LEGACY_EXCEPTION_PATCH = Path('Patches/h237-exception-context.patch')
_LEGACY_EXCEPTION_TARGET = Path(
    'Common/edk2/ArmPkg/Library/DefaultExceptionHandlerLib/AArch64/DefaultExceptionHandler.c')
_LEGACY_EXCEPTION_PATCH_SHA256 = (
    '1967c81241c8b5f6a70668483423f6fdd1981d9567006987c6800948e6b87109')


def _normalize_legacy_exception_patch_source(uefi):
    """Make the reviewed LF-only diagnostic patch applicable to the CRLF source.

    Returns True when the target file was normalized.  It never edits the
    patch and never skips it: edk2-msm8998/build.sh remains responsible for
    checking/applying the patch before compiling.
    """
    patch = uefi / _LEGACY_EXCEPTION_PATCH
    target = uefi / _LEGACY_EXCEPTION_TARGET
    if not patch.is_file() or not target.is_file():
        return False
    actual = hashlib.sha256(patch.read_bytes()).hexdigest()
    if actual != _LEGACY_EXCEPTION_PATCH_SHA256:
        raise Error(
            f'{patch}: diagnostic exception patch hash {actual} '
            'is not the reviewed h237 patch')
    data = target.read_bytes()
    if b'\r\n' not in data:
        return False
    if b'\n' in data.replace(b'\r\n', b''):
        raise Error(
            f'{target}: mixed line endings prevent safe h237 patch normalization')
    target.write_bytes(data.replace(b'\r\n', b'\n'))
    log(f'firmware: normalized CRLF line endings in {target} for reviewed h237 patch')
    return True


def _device_path(ctx, value):
    path = Path(value).expanduser()
    return path if path.is_absolute() else (ctx.device / path).resolve()


def resolve(ctx, requested=None):
    """Return a firmware checkout, fetching [firmware].repository when configured."""
    fw = ctx.board.get('firmware')
    if not fw:
        raise Error('board.toml has no [firmware]')
    if requested:
        path = Path(requested).expanduser().resolve()
        if not path.is_dir():
            raise Error(f'firmware checkout is not a directory: {path}')
        return path
    local = fw.get('local') or fw.get('path')
    if local:
        path = _device_path(ctx, local)
        if not path.is_dir():
            raise Error(f'firmware checkout is not a directory: {path}')
        return path
    repository = fw.get('repository')
    if repository:
        from .feeds import Module, fetch
        name = fw.get('name') or Path(repository.rstrip('/')).stem
        source = {'name': name, 'kind': 'firmware', 'git': repository}
        if fw.get('commit'):
            source['commit'] = fw['commit']
        if fw.get('branch'):
            source['ref'] = fw['branch']
        module = Module('firmware', name, None, 'git', source)
        fetch(ctx, {('firmware', name): module})
        if module.path is None or not module.path.is_dir():
            raise Error(f'could not resolve firmware repository {repository}')
        return module.path
    raise Error('firmware needs --uefi DIR, UNIXNU_UEFI, [firmware].local, or [firmware].repository')


def uefi_config(ctx, uefi):
    fw = ctx.board.get('firmware')
    if not fw:
        raise Error('board.toml has no [firmware]')
    return fw, load_toml(uefi / 'Resources/Configs' / f'{fw["config"]}.toml')


def fd_path(ctx, uefi, target='DEBUG'):
    fw = ctx.board['firmware']
    values = {'target': target, 'mode': target.upper(), 'uefi': str(uefi), 'work': str(ctx.work)}
    value = Path(fw['fd'].format(**values))
    return value if value.is_absolute() else uefi / value


def preflight_toolchain(ctx):
    """Resolve the firmware toolchain before starting other requested builds."""
    selected = ctx.option('clang_bin', 'CLANG_BIN')
    ctx.firmware_clang_bin = validate_clang_bin(selected) if selected else clang_bin(ctx.work / 'toolchain')


def build(ctx, modules, uefi, edk2, target='DEBUG'):
    fw = ctx.board.get('firmware')
    if not fw:
        raise Error('board.toml has no [firmware]')
    backend = fw.get('backend', 'mu-silicium')
    if backend == 'mu-silicium':
        return build_mu_silicium(ctx, modules, uefi, edk2, target)
    if backend == 'edk2-msm8998':
        return build_edk2_msm8998(ctx, uefi, target)
    raise Error(f'unknown firmware backend {backend!r}; expected one of {", ".join(BACKENDS)}')


def _range(name, start, size):
    return {'name': name, 'start': start, 'size': size, 'end': start + size}


def _overlaps(left, right):
    return left['size'] > 0 and right['size'] > 0 and left['start'] < right['end'] and right['start'] < left['end']


def _abl_load_windows(fw, ramdisk_size):
    """Return the real ABL ramdisk and live-FDT windows for this boot image."""
    top = fw.get('abl_ramdisk_top')
    if not isinstance(top, int):
        return None, None
    ramdisk_padding = fw.get('abl_ramdisk_padding', 0x800)
    live_dtb_size = fw.get('abl_live_dtb_size', 0x200000)
    live_dtb_padding = fw.get('abl_live_dtb_padding', 0x800)
    initrd_end = top - ramdisk_padding
    initrd_start = initrd_end - ramdisk_size
    live_dtb_start = initrd_start - live_dtb_size - live_dtb_padding
    initrd = _range('abl-initrd', initrd_start, ramdisk_size)
    live_dtb = _range('abl-live-dtb', live_dtb_start, live_dtb_size)
    return initrd, live_dtb


def verify_boot_image(ctx, path, fd):
    """Unpack an edk2-msm8998 Android boot image and validate its declared load windows."""
    data = Path(path).read_bytes()
    if data[:8] != b'ANDROID!':
        raise Error(f'{path}: Android boot image magic missing')
    if len(data) < 4096:
        raise Error(f'{path}: truncated Android boot header')
    (kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, second_addr,
     tags_addr, page_size, header_version, _os_version) = struct.unpack_from('<10I', data, 8)
    if header_version not in (0, 1, 2):
        raise Error(f'{path}: unsupported Android boot header version {header_version}')
    if page_size not in (2048, 4096):
        raise Error(f'{path}: unsupported Android boot page size {page_size}')
    kernel_offset = page_size
    ramdisk_offset = kernel_offset + ((kernel_size + page_size - 1) // page_size) * page_size
    second_offset = ramdisk_offset + ((ramdisk_size + page_size - 1) // page_size) * page_size
    if second_offset + ((second_size + page_size - 1) // page_size) * page_size > len(data):
        raise Error(f'{path}: declared sections exceed the image size')
    kernel = data[kernel_offset:kernel_offset + kernel_size]
    ramdisk = data[ramdisk_offset:ramdisk_offset + ramdisk_size]
    firmware = Path(fd).read_bytes()
    unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
    combined = unpacker.decompress(kernel)
    if not unpacker.eof:
        raise Error(f'{path}: kernel gzip stream is incomplete')
    if combined[:len(firmware)] != firmware:
        raise Error(f'{path}: kernel gzip does not carry the selected firmware volume')
    dtb = unpacker.unused_data
    if len(dtb) < 8 or dtb[:4] != b'\xd0\x0d\xfe\xed':
        raise Error(f'{path}: kernel gzip is not followed by an FDT blob')
    kernel_window = _range('kernel', kernel_addr, kernel_size)
    ramdisk_window = _range('ramdisk', ramdisk_addr, ramdisk_size)
    fw = ctx.board['firmware']
    fd_base = fw.get('fd_base')
    fd_size = fw.get('size')
    dtb_store = fw.get('dtb_store')
    reserved = []
    if isinstance(fd_base, int) and isinstance(fd_size, int):
        reserved.append(_range('firmware-fd', fd_base, fd_size))
    if isinstance(dtb_store, int):
        reserved.append(_range('firmware-dtb-store', dtb_store, 8))
    empty_marker = ramdisk_size <= 1
    actual_initrd, live_dtb = (None, None) if empty_marker else _abl_load_windows(fw, ramdisk_size)
    errors = []
    if not empty_marker and ramdisk_size % 512:
        errors.append(f'ramdisk size {ramdisk_size} is not 512-byte aligned for CheeseburgerBootMemoryDxe')
    if not empty_marker and ramdisk_addr == 0:
        errors.append('non-empty ramdisk has no declared load address')
    if not empty_marker and _overlaps(kernel_window, ramdisk_window):
        errors.append(f"kernel [{kernel_window['start']:#x},{kernel_window['end']:#x}) overlaps ramdisk "
                      f"[{ramdisk_window['start']:#x},{ramdisk_window['end']:#x})")
    for region in (kernel_window, ramdisk_window):
        if empty_marker and region['name'] == 'ramdisk':
            continue
        for item in reserved:
            if _overlaps(region, item):
                errors.append(f"{region['name']} overlaps {item['name']}")
    for item in reserved:
        for region in (actual_initrd, live_dtb):
            if region is not None and _overlaps(item, region):
                errors.append(f"{item['name']} overlaps {region['name']}")
    report = {
        'ok': not errors,
        'image': str(path),
        'image_bytes': len(data),
        'image_sha256': hashlib.sha256(data).hexdigest(),
        'header_version': header_version,
        'page_size': page_size,
        'kernel': {**kernel_window, 'sha256': hashlib.sha256(kernel).hexdigest()},
        'ramdisk': {**ramdisk_window, 'sha256': hashlib.sha256(ramdisk).hexdigest(),
                    'empty_marker': empty_marker, 'sector_aligned': ramdisk_size % 512 == 0},
        'actual_initrd': actual_initrd,
        'live_dtb': live_dtb,
        'second': {'size': second_size, 'address': second_addr},
        'tags_address': tags_addr,
        'firmware': {'path': str(fd), 'size': len(firmware), 'sha256': hashlib.sha256(firmware).hexdigest()},
        'firmware_dtb_bytes': len(dtb),
        'reserved': reserved,
        'errors': errors,
    }
    report_path = Path(path).with_name('boot-preflight.json')
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    if errors:
        raise Error(f'{path}: boot image preflight failed:\n  ' + '\n  '.join(errors))
    log(f'boot preflight: {report_path}')
    return report


def build_edk2_msm8998(ctx, uefi, target='DEBUG'):
    fw = ctx.board['firmware']
    log(f'firmware: edk2-msm8998 {uefi}')
    for name in ('bash', 'git', 'python3', 'make'):
        tool(name)
    _normalize_legacy_exception_patch_source(uefi)
    output = ctx.work / 'firmware'
    output.mkdir(parents=True, exist_ok=True)
    command = ['bash', fw.get('script', 'build.sh'), '--device', fw.get('device', ctx.name),
               '--release', target, '--skip-rootfs-gen', '--outputdir', str(output)]
    env = dict(os.environ, UNIXNU_TREE=str(ctx.tree))
    if getattr(ctx, 'firmware_clang_bin', None):
        env['CLANG_BIN'] = ctx.firmware_clang_bin
        # Legacy edk2-msm8998 tools_def files use CLANG38_BIN, including a trailing slash.
        prefix = ctx.firmware_clang_bin.rstrip('/') + '/'
        env['CLANG38_BIN'] = prefix
        # tools_def passes -fuse-ld=lld to clang.  Put the selected compiler
        # prefix first so a companion AArch64-capable ld.lld in that directory
        # wins over an unrelated host linker on PATH.
        env['PATH'] = os.pathsep.join(
            [ctx.firmware_clang_bin.rstrip('/'), env.get('PATH', '')])
    env.setdefault('SOURCE_DATE_EPOCH', git(uefi, 'log', '-1', '--format=%ct').strip())
    run(command, cwd=uefi, env=env, log_file=ctx.logs / 'firmware.log')
    fd = fd_path(ctx, uefi, target)
    if not fd.is_file():
        raise Error(f'{fd} missing after edk2-msm8998 build')
    expected = fw.get('size')
    if expected and fd.stat().st_size != expected:
        raise Error(f'{fd} is {fd.stat().st_size:#x} bytes; [firmware].size is {expected:#x}')
    log(f'firmware: {fd}')
    boot = output / f'boot-{fw.get("device", ctx.name)}.img'
    if boot.is_file():
        verify_boot_image(ctx, boot, fd)
    return fd


def build_mu_silicium(ctx, modules, uefi, edk2, target='DEBUG'):
    log(f'firmware: {uefi.name}')
    fw, config = uefi_config(ctx, uefi)
    for name in ('clang', 'python3', 'make'):
        tool(name)
    base, size = config['uefi_fd']['base'], config['uefi_fd']['size']
    if fw.get('submodules'):
        # Upstream Mu-Silicium submodules the board needs (Mu_Basecore is provided separately).
        log('firmware: initializing submodules of the Mu-Silicium checkout')
        run(['git', '-C', uefi, 'submodule', 'update', '--init', '--depth', '1', '--', *fw['submodules']])
    for entry in [] if ctx.args.skip_preflight else fw.get('preflight', []):
        parts = shlex.split(entry)
        script = Path(parts[0]) if Path(parts[0]).is_absolute() else ctx.tree / parts[0]
        run(['python3', script, *parts[1:]], cwd=ctx.tree,
            env=dict(os.environ, UNIXNU_UEFI=str(uefi), UNIXNU_DEVICE=str(ctx.device)), log_file=ctx.logs / 'firmware-preflight.log')
    defines = {'FD_BASE': hex(base), 'FD_SIZE': hex(size), 'FD_BLOCKS': str(size // 0x1000)}
    defines.update({key: str(value) for key, value in fw.get('defines', {}).items()})
    fields = {'uefi': str(uefi), 'edk2': str(edk2), 'tree': str(ctx.tree)}
    packages = ':'.join(item.format(**fields) for item in fw['packages'])
    tools = edk2 / 'BaseTools'
    if not (tools / 'Source/C/bin/GenFw').is_file():
        log('firmware: building BaseTools')
        run(['make', '-C', tools / 'Source/C', f'-j{ctx.jobs}'], log_file=ctx.logs / 'basetools.log')
    conf = ctx.work / 'edk2-conf'
    conf.mkdir(parents=True, exist_ok=True)
    for name in ('target', 'tools_def', 'build_rule'):
        if not (conf / f'{name}.txt').is_file():
            shutil.copy(tools / 'Conf' / f'{name}.template', conf / f'{name}.txt')
    env = dict(os.environ, WORKSPACE=str(uefi), EDK_TOOLS_PATH=str(tools), CONF_PATH=str(conf), PACKAGES_PATH=packages,
               PYTHON_COMMAND='python3',
               PATH=os.pathsep.join([str(tools / 'BinWrappers/PosixLike'), str(tools / 'Source/C/bin'), os.environ['PATH']]))
    if not getattr(ctx, 'firmware_clang_bin', None):
        preflight_toolchain(ctx)
    env['CLANG_BIN'] = ctx.firmware_clang_bin
    # EDK II embeds the build time; pin it to the commit time so the same sources give the same firmware.
    env.setdefault('SOURCE_DATE_EPOCH', git(uefi, 'log', '-1', '--format=%ct').strip())
    applied = []
    try:
        # Board patches for the shared edk2 checkout: applied for the build, always reverted.
        for patch in fw.get('patches', []):
            path = uefi / patch
            run(['git', '-C', edk2, 'apply', '--check', path])
            run(['git', '-C', edk2, 'apply', path])
            applied.append(path)
        command = ['build', '-p', fw['dsc'], '-a', 'AARCH64', '-b', target, '-t', 'CLANGPDB', '-n', str(ctx.jobs)]
        for key, value in defines.items():
            command += ['-D', f'{key}={value}']
        run(command, cwd=uefi, env=env, log_file=ctx.logs / 'firmware.log')
    finally:
        for path in reversed(applied):
            git(edk2, 'apply', '--reverse', str(path))
    fd = fd_path(ctx, uefi, target)
    if not fd.is_file() or fd.stat().st_size != size:
        raise Error(f'{fd} missing or not {size:#x} bytes')
    log(f'firmware: {fd}')
    return fd
