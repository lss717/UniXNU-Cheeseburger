"""Boot payload: the FAT volume that becomes the ramdisk of the boot image.

The volume is what UniXNU reads at boot: its config, the kernel Mach-O (optionally with the panic
screen patched into a copy), the device tree sidecar the board script generates, and optionally the
trust cache and the Data ramdisk seed. The loader (DarwinBoot) is part of the firmware volume.

Inputs that are not in a repository are options: the prelinked kernel (default: the output of
"build kernel"), --trust-cache, --data-ramdisk and the platform seed --unique-chip-id.
The volume is written with mtools, without mounting, so it is the same on every run.
"""
import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from . import kernel as kernel_step
from . import logconfig
from .command_line import (
    DARWINBOOT_COMMAND_LINE_BYTES, CommandLineError, check_args as check_command_args,
    compact_ufs_nonce,
)
from .util import Error, expand, log, run, sha256_file, tool

EPOCH = 315532800   # 1980-01-01, the first FAT timestamp; keeps the volume reproducible


def paths(ctx):
    out = ctx.work / 'payload'
    return out, out / 'payload.img', out / 'payload.json'


def begin_build(ctx):
    out = paths(ctx)[0]
    out.mkdir(parents=True, exist_ok=True)
    (out / '.build-pending').write_text('The latest payload build has not completed\n')


def finish_build(ctx):
    (paths(ctx)[0] / '.build-pending').unlink(missing_ok=True)


def require_complete(ctx):
    if (paths(ctx)[0] / '.build-pending').exists():
        raise Error('the latest payload build did not complete; rerun unixnu build payload successfully before bootimg')


def check_args(arguments, capacity=1001, *, cheeseburger=False):
    try:
        line = check_command_args(arguments, capacity, cheeseburger=cheeseburger)
        compact_ufs_nonce(line)
        return line
    except CommandLineError as error:
        raise Error(str(error)) from error


def check_data_input(ctx, data):
    """An owner-Data kernel needs a seed even when it resumes a persistent overlay."""
    if data:
        return
    from .config import parse_config
    config = ctx.config
    if not ctx.config_path.is_file() and ctx.config_name:
        selected = ctx.device / 'configs' / ctx.config_name
        if selected.is_file():
            config = parse_config(selected.read_text())
    if config.get('XNU_OWNER_DATA_MOUNT'):
        raise Error('CONFIG_XNU_OWNER_DATA_MOUNT requires --data-ramdisk FILE (or [build] data_ramdisk); '
                    'persistent Data still needs its original seed to publish the volume')


def check_native_root(kernel, arguments, vmm_present=False):
    """Refuse the known bare-metal AMFI panic before the volume is written.

    A board whose device tree declares vmm-present has no PMGR for AMFI to wait for; it needs no PMGR stand-in."""
    if vmm_present:
        return
    values = {}
    for argument in arguments:
        key, separator, value = argument.partition('=')
        if separator:
            values.setdefault(key, []).append(value)
    if '1' not in values.get('native-ufs-root', []):
        return
    if values.get('pmgr') != ['2']:
        raise Error('native UFS root boot needs exactly one pmgr=2; the unchanged target AMFI otherwise panics with No PMGR')
    symbols = run([tool('llvm-nm', 'brew install llvm'), '--defined-only', kernel], capture=True)
    if not any(line.split()[-1:] == ['_sheng_pmgr_run'] for line in symbols.splitlines()):
        raise Error('the native UFS root kernel lacks the linked sheng PMGR integration')


def require_addon_materials(addon, owner_trust, arguments):
    """Refuse builds whose boot addon and trust cache cannot agree.

    gpu-addon=1 makes the kernel mount /private/var/ngpu from the payload.  If
    the payload omits the addon, the persistent Data copy can remain and be
    mounted instead.  An ad-hoc owned executable also needs its CDHash in the
    owner trust bundle on this AMFI/TrustCache platform, so an add-on cannot be
    paired with the unchanged Apple cache alone.
    """
    if addon is None and 'gpu-addon=1' in arguments:
        raise Error('gpu-addon=1 requires --gpu-addon; omitting it can mount stale Data under /private/var/ngpu')
    if addon is not None and not owner_trust:
        raise Error('--gpu-addon requires --owner-trust-cache so its executable CDHashes are trusted')


def write_volume(stage, image, label, size_mib):
    """Publish only a FAT volume whose complete file set was accepted by mtools."""
    for tool_name in ('mformat', 'mcopy'):
        tool(tool_name, 'brew install mtools')
    if size_mib < 1:
        raise Error('payload size_mib must be positive')
    image.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, MTOOLS_SKIP_CHECK='1', TZ='UTC')
    sectors = size_mib * 2048
    # Cluster rounding, long filenames and FAT metadata are accounted for by
    # mtools. A percentage of logical file sizes is not a filesystem limit.
    with tempfile.TemporaryDirectory(prefix='.payload-', dir=image.parent) as scratch:
        candidate = Path(scratch) / image.name
        run(['mformat', '-C', '-F', '-T', str(sectors), '-v', label, '-N', '53484e47', '-i', candidate, '::'], env=env, capture=True)
        try:
            for entry in sorted(stage.iterdir()):
                run(['mcopy', '-i', candidate, '-s', '-Q', '-m', entry, '::/'], env=env, capture=True)
        except Error as error:
            raise Error(f'cannot populate the {size_mib} MiB payload FAT volume; previous image retained: {error}') from error
        candidate.replace(image)


def skip_setup_seed(ctx, base, tool_path, tool_args=()):
    """A copy of the Data seed whose preferences mark Setup (the Hello pages) as done; cached by the hash of the base and the
    tool's extra arguments (board.toml [payload] skip_setup_args)."""
    tool('hdiutil')
    out = paths(ctx)[0]
    out.mkdir(parents=True, exist_ok=True)
    key = sha256_file(base)[:12] + (('-' + hashlib.sha256(' '.join(tool_args).encode()).hexdigest()[:8]) if tool_args else '')
    seed = out / f'data-skip-setup-{key}.dbr'
    if not seed.is_file():
        log('payload: marking Setup as done in a copy of the Data seed (mounts the seed read-write, no root needed)')
        for stale in out.glob('data-skip-setup-*'):
            stale.unlink()
        (ctx.tree / 'build').mkdir(exist_ok=True)
        run(['python3', ctx.tree / tool_path, base, seed, *tool_args], cwd=ctx.tree, log_file=ctx.logs / 'payload-skip-setup.log')
    return seed



def entry_probe_requested(probe_spec):
    """Whether the board or command line explicitly requested an entry probe."""
    return bool(
        probe_spec.get('panic_screen') or
        probe_spec.get('entry_probe_reset_delay') or
        probe_spec.get('entry_probe_no_reset') or
        probe_spec.get('entry_probe_reset_after_address') is not None or
        probe_spec.get('panic_after') or
        probe_spec.get('console_after'))


def configure_debug_probe(probe_spec, debug_enabled):
    """Debug builds show the XNU entry stages without a reset unless a probe
    explicitly asked for something else. Debug-off builds emit no probe."""
    if debug_enabled and not entry_probe_requested(probe_spec):
        probe_spec['entry_probe_no_reset'] = True
    return probe_spec


def config_logging_block(board):
    """Write the menu-relevant debug switch without coupling it to serial."""
    logging = logconfig.settings(board)
    if logging is None:
        return ''
    return '[logging]\ndebug = %s\n' % ('true' if logging['debug'] else 'false')

def entry_probe_mode(probe_spec):
    if probe_spec.get('entry_probe_no_reset'):
        return ['--no-reset']
    delay = probe_spec.get('entry_probe_reset_delay')
    return ['--reset-delay', str(int(delay))] if delay else ['--no-reset']


def kernel_arguments(ctx):
    """Merge overrides by key and check the exact arguments used for this payload."""
    spec = ctx.board['payload']
    extra = list(getattr(ctx.args, 'kernel_arg', None) or [])
    # Run-specific switches take precedence and stay at the front of the line.
    names = {item.split('=', 1)[0] for item in extra}
    if ctx.name == 'cheeseburger' and 'sheng-vsync' in names:
        # Existing overrides use the older name. The driver reads vsync first.
        names.add('vsync')
    arguments = extra + [item for item in spec.get('kernel_args', []) if item.split('=', 1)[0] not in names]
    capacity = int(spec.get('command_line_length', 1001))
    line = check_args(arguments, capacity, cheeseburger=ctx.name == 'cheeseburger')
    return arguments, line, capacity


def build(ctx, kernel=None):
    log('payload')
    spec = ctx.board.get('payload')
    if not spec:
        raise Error('board.toml has no [payload]')
    args = ctx.args
    probe_spec = dict(spec)
    logging = logconfig.settings(ctx.board)
    debug_enabled = bool(logging and logging["debug"])
    for key, attribute in (
            ('entry_probe_reset_delay', 'entry_probe_reset_delay'),
            ('entry_probe_no_reset', 'entry_probe_no_reset'),
            ('entry_probe_reset_after', 'entry_probe_reset_after'),
            ('entry_probe_reset_after_address', 'entry_probe_reset_after_address'),
            ('entry_probe_reset_in', 'entry_probe_reset_in'),
            ('entry_probe_reset_occurrence', 'entry_probe_reset_occurrence'),
            ('entry_probe_reset_on_success', 'entry_probe_reset_on_success'),
            ('paint_framebuffer', 'entry_probe_paint_framebuffer'),
            ('paint_framebuffer_known', 'entry_probe_paint_framebuffer_known'),
            ('map_framebuffer_known', 'entry_probe_map_framebuffer_known'),
            ('write_framebuffer_known', 'entry_probe_write_framebuffer_known'),
            ('persist_record', 'entry_probe_persist_record'),
            ('persist_console', 'entry_probe_persist_console'),
            ('persist_console_message', 'entry_probe_persist_console_message'),
            ('record_build', 'entry_probe_record_build'),
            ('reboot_bootloader', 'entry_probe_reboot_bootloader'),
            ('panic_screen', 'entry_probe_panic_screen'),
            ('panic_after', 'entry_probe_panic_after'),
            ('panic_message', 'entry_probe_panic_message'),
            ('console_after', 'entry_probe_console_after'),
            ('console_message', 'entry_probe_console_message')):
        value = getattr(args, attribute, None)
        if value is not None:
            probe_spec[key] = value
    configure_debug_probe(probe_spec, debug_enabled)
    kernel = expand(kernel or getattr(args, 'kernel', None) or ctx.work / 'kernel/kernel.macho')
    if not kernel.is_file():
        raise Error(f'kernel not found: {kernel}; run "unixnu build kernel" or pass --kernel FILE')
    arguments, line, line_capacity = kernel_arguments(ctx)
    log(f'kernel args: {len(line.encode("ascii"))} bytes + NUL / {line_capacity} bytes: {line}')
    check_native_root(kernel, arguments, bool(ctx.board.get('adt', {}).get('defaults', {}).get('u32', {}).get('vmm-present')))
    owner_trust = getattr(args, 'owner_trust_cache', None)
    trust = expand(owner_trust or args.trust_cache) if (owner_trust or getattr(args, 'trust_cache', None)) else None
    if trust:
        allowed = spec.get('trust_cache_sha256')
        if not trust.is_file():
            raise Error(f'trust cache not found: {trust}')
        if allowed and not owner_trust and sha256_file(trust) not in allowed:
            raise Error(f'{trust} is not one of the trust caches this board accepts (board.toml [payload] trust_cache_sha256)')
    data = expand(args.data_ramdisk) if getattr(args, 'data_ramdisk', None) else None
    check_data_input(ctx, data)
    if data and not data.is_file():
        raise Error(f'Data ramdisk not found: {data}')
    if getattr(args, 'skip_setup', False):
        if not data:
            raise Error('--skip-setup edits the Data seed: pass the original one with --data-ramdisk FILE')
        if not spec.get('skip_setup_tool'):
            raise Error('board.toml [payload] has no skip_setup_tool')
        data = skip_setup_seed(ctx, data, spec['skip_setup_tool'], [str(arg) for arg in spec.get('skip_setup_args', [])])
    addon = expand(args.gpu_addon) if getattr(args, 'gpu_addon', None) else None
    if addon and (not addon.is_file() or addon.read_bytes()[:8] != b'NGPUADD2'):
        raise Error(f'GPU addon not found or not made by scripts/make-gpu-addon.py: {addon}')
    require_addon_materials(addon, owner_trust, arguments)
    policy_path = spec.get('root_policies')
    policies = expand(policy_path.format(tree=ctx.tree, out=ctx.work)) if policy_path else None
    if policies:
        if ctx.schema_version != 2:
            raise Error('Root-policy handoff requires a format 2 device tree')
        if not policies.is_file() or not 32 <= policies.stat().st_size <= 128 * 1024 * 1024:
            raise Error(f'Root-policy bundle missing or outside handoff bounds: {policies}')
        with policies.open('rb') as stream:
            policy_header = stream.read(32)
        if (policy_header[:8] != b'VROOTB01' or int.from_bytes(policy_header[8:16], 'little') != 1 or
                not 1 <= int.from_bytes(policy_header[16:24], 'little') <= 16 or
                int.from_bytes(policy_header[24:32], 'little') != policies.stat().st_size):
            raise Error(f'Invalid root-policy bundle header: {policies}')
    alias = getattr(args, 'device_identity', None)
    device_identity = None
    if alias is not None:
        from . import identity
        if ctx.schema_version != 2 or ctx.device.name != 'cheeseburger':
            raise Error('--device-identity requires the Cheeseburger schema v2 payload')
        device_identity = identity.load(ctx.root, alias)
    seed = getattr(args, 'unique_chip_id', None) or os.environ.get('UNIXNU_UNIQUE_CHIP_ID')
    adt = spec.get('adt', {})
    if adt.get('unique_chip_id') == 'required' and not seed:
        raise Error('the platform seed is not stored in any repository: pass --unique-chip-id HEX (or UNIXNU_UNIQUE_CHIP_ID)')
    out, image, report = paths(ctx)
    stage = out / 'stage'
    shutil.rmtree(stage, ignore_errors=True)
    payloads = stage / 'EFI/UniXNU/Payloads'
    payloads.mkdir(parents=True)
    shutil.copyfile(kernel, payloads / 'kernel.macho')
    # The entry probe (stage bars, optional reset) is wanted with either setting; the panic screen is only one part of it.
    if entry_probe_requested(probe_spec):
        probe = entry_probe_mode(probe_spec)
        screen = ['--panic-screen'] if probe_spec.get('panic_screen') or probe_spec.get('panic_after') else []
        if probe_spec.get('panic_after'):
            probe += ['--panic-after', probe_spec['panic_after'], '--in', probe_spec.get('entry_probe_reset_in', '_arm_init'),
                      '--occurrence', str(int(probe_spec.get('entry_probe_reset_occurrence', 1))),
                      '--panic-message', str(probe_spec.get('panic_message') or 'CHEESEBURGER CHECKPOINT')]
        if probe_spec.get('console_after'):
            probe += ['--console-after', probe_spec['console_after'], '--in', probe_spec.get('entry_probe_reset_in', '_arm_init'),
                      '--occurrence', str(int(probe_spec.get('entry_probe_reset_occurrence', 1))),
                      '--console-message', str(probe_spec.get('console_message') or 'CHEESEBURGER CONSOLE')]
        if probe_spec.get('entry_probe_reset_after_address') is not None:
            probe += ['--reset-after-address', hex(int(probe_spec['entry_probe_reset_after_address']))]
        if probe_spec.get('entry_probe_reset_delay') and probe_spec.get('entry_probe_reset_after'):
            # Stage 4 in place of stage 3: reset after the Nth call to SYMBOL in FUNCTION.
            probe += ['--reset-after', probe_spec['entry_probe_reset_after'], '--in', probe_spec.get('entry_probe_reset_in', '_arm_init'),
                      '--occurrence', str(int(probe_spec.get('entry_probe_reset_occurrence', 1)))]
            if probe_spec.get('entry_probe_reset_before'):
                # At the call site, without making the call (and without the delay).
                probe.append('--reset-before')
            if probe_spec.get('entry_probe_reset_on_success'):
                probe.append('--reset-on-success')
            if probe_spec.get('paint_framebuffer'):
                probe.append('--paint-framebuffer')
            if probe_spec.get('paint_framebuffer_known'):
                probe.append('--paint-framebuffer-known')
            if probe_spec.get('map_framebuffer_known'):
                probe.append('--map-framebuffer-known')
            if probe_spec.get('write_framebuffer_known'):
                probe.append('--write-framebuffer-known')
        if probe_spec.get('persist_record') is not None:
            probe += ['--persist-record', hex(int(probe_spec['persist_record']))]
            probe += ['--record-build', hex(int(probe_spec.get('record_build', 0)))]
        if probe_spec.get('persist_console') is not None:
            probe += ['--persist-console', hex(int(probe_spec['persist_console']))]
            probe += ['--persist-console-message', str(probe_spec.get('persist_console_message') or 'CHEESEBURGER CONSOLE CHECKPOINT')]
        if probe_spec.get('persist_record') is not None or probe_spec.get('persist_console') is not None:
            if probe_spec.get('reboot_bootloader'):
                probe.append('--reboot-bootloader')
        run(['python3', ctx.tree / 'scripts/patch-xnu-entry-probe.py', payloads / 'kernel.macho', *screen, *probe],
            cwd=ctx.tree, env=dict(os.environ, UNIXNU_UEFI=str(ctx.uefi or ctx.tree / 'scripts/data/uefi-font')), log_file=ctx.logs / 'payload-patch.log')
        # The probes rewrite instructions inside __text, which the source corecrypto POST hashes.
        if b'_source_corecrypto14_bootstrap\0' in Path(kernel).read_bytes():
            boot_args = ' '.join([line, *spec.get('install', {}).get('confirm_args', [])])
            run(['python3', ctx.tree / 'scripts/seal-source-crypto-kernel.py', payloads / 'kernel.macho', '--kernel-args', boot_args],
                cwd=ctx.tree, env=dict(os.environ, **kernel_step.version_env({}, ctx)), log_file=ctx.logs / 'payload-seal.log')
    if trust:
        shutil.copyfile(trust, payloads / 'kernel.macho.trustcache')
    if addon:
        shutil.copyfile(addon, payloads / 'kernel.macho.gpuaddon')
    if policies:
        shutil.copyfile(policies, payloads / 'kernel.macho.vroot')
    if data:
        shutil.copyfile(data, payloads / 'scratch-data.img')
    if ctx.schema_version == 2:
        from .devicetree import compile_hardware, generate
        dtb = compile_hardware(ctx)
        adt_path = payloads / 'kernel.macho.adt'
        adt_path.write_bytes(generate(
            dtb, ctx.board, unique_chip_id=seed, data=bool(data), trust=bool(trust), addon=bool(addon),
            root_policies=bool(policies), device_identity=device_identity))
        if device_identity is not None:
            identity.verify(adt_path.read_bytes(), device_identity)
            log(f'ADT identity verified (ending in {device_identity["device_serial"][-4:]})')
    else:
        command = ['python3', ctx.tree / adt['tool'], '--output', payloads / 'kernel.macho.adt', '--dram-size', str(spec['dram_size'])]
        for key, flag in (('owned_memory_size', '--owned-memory-size'), ('root_match_volume_uuid', '--root-match-volume-uuid'),
                          ('chip_id', '--chip-id'), ('cpu_regs', '--cpu-regs'), ('psci_method', '--psci-method')):
            if adt.get(key) is not None:
                command += [flag, str(adt[key])]
        if seed:
            command += ['--unique-chip-id', seed]
        if data:
            command.append('--packed-data-ramdisk' if adt.get('packed_data_ramdisk') else '--data-ramdisk')
        if trust:
            command.append('--trust-cache')
        if addon:
            command.append('--gpu-addon')
        if adt.get('ipad_identity'):
            command.append('--ipad-identity')
        if data and adt.get('persistent_data'):
            command.append('--persistent-data')
        # Fixups of signed text (patches/xnu/native-text-fixup.patch) travel in /chosen/text-fixups, outside the 1000-byte command line.
        for fixup in spec.get('text_fixups', []):
            if not re.fullmatch(r'[A-Za-z0-9_.\-]{1,63},[0-9a-fA-F]{1,16},(?:[0-9a-fA-F]{2}){1,16},(?:[0-9a-fA-F]{2}){1,16}', fixup) or len(fixup) >= 160:
                raise Error(f'malformed text fixup in board.toml [payload] text_fixups: {fixup}')
            command += ['--text-fixup', fixup]
        run(command, cwd=ctx.tree, env=dict(os.environ, UNIXNU_UEFI=str(ctx.uefi or '')), log_file=ctx.logs / 'payload-adt.log')
    theme = (getattr(args, 'boot_menu_theme', None) or os.environ.get('UNIXNU_BOOT_MENU_THEME') or spec.get('boot_menu_theme') or 'default').lower()
    if theme not in ('default', 'oc-like'):
        raise Error(f'boot_menu_theme must be default or oc-like, got {theme!r}')
    ui_block = f'[ui]\ntheme = "{theme}"\n' if theme != 'default' else ''
    logging_block = config_logging_block(ctx.board)
    initrd = 'initrd = "Payloads/scratch-data.img"\n' if data else ''
    loader = '' if spec.get('loader', 'firmware') == 'firmware' else '[[driver]]\npath = "Payloads/DarwinBoot.efi"\n'
    subtitle = f'subtitle = {json.dumps(spec["subtitle"])}\n' if spec.get('subtitle') else ''
    config = (f'version = 1\n{logging_block}[boot]\ntimeout = {spec.get("timeout", 3)}\ndefault = "xnu"\n{ui_block}[kits]\nautoload = false\n{loader}'
              f'[[entry]]\nid = "xnu"\ntitle = {json.dumps(spec.get("title", "UniXNU"))}\n{subtitle}type = "xnu"\npath = "Payloads/kernel.macho"\n{initrd}'
              f'args = "{line}"\n')
    install = spec.get('install')
    if install:
        if not data:
            # A bring-up OS may have no seed yet: the entry still boots with the confirmation's arguments.
            log('payload: [payload.install] without --data-ramdisk; the install entry carries no Data seed')
        titles, extra = install.get('confirm_titles', []), install.get('confirm_args', [])
        if not install.get('confirm') or not titles or len(titles) != len(extra):
            raise Error('board.toml [payload.install] needs confirm and equally long confirm_titles and confirm_args')
        # The second boot menu entry: the same kernel and seed behind a confirmation whose choices add a boot argument (for example the Data reset).
        config += (f'[[entry]]\nid = "install"\ntitle = {json.dumps(install.get("title", "Install and boot"))}\n'
                   f'confirm = {json.dumps(install["confirm"])}\nconfirm_titles = {json.dumps(titles)}\nconfirm_args = {json.dumps(extra)}\n'
                   f'type = "xnu"\npath = "Payloads/kernel.macho"\n{initrd}args = "{line}"\n')
    # A loaded configuration replaces the built-in menu (UniXNULib Config.c) and with it that menu's Restart and Power off.
    config += ('[[entry]]\nid = "reset"\ntitle = "Restart"\ntype = "action"\naction = "reset"\n'
               '[[entry]]\nid = "shutdown"\ntitle = "Power off"\ntype = "action"\naction = "shutdown"\n')
    if spec.get('tools'):
        config += ('[[entry]]\nid = "tools"\ntitle = "Tools"\ntype = "action"\naction = "tools"\n')
    (stage / 'EFI/UniXNU/unixnu.toml').write_text(config)
    for path in [stage, *stage.rglob('*')]:
        os.utime(path, (EPOCH, EPOCH))
    size = int(spec.get('size_mib', 192))
    content = sum(p.stat().st_size for p in stage.rglob('*') if p.is_file())
    if content > size * 1024 * 1024:
        raise Error(f'the payload files take {content >> 20} MiB; raise size_mib (now {size}) in board.toml [payload]')
    write_volume(stage, image, spec.get('volume', 'UNIXNU')[:11], size)
    data_report = {'kernel_sha256': sha256_file(kernel), 'payload_kernel_sha256': sha256_file(payloads / 'kernel.macho'),
                   'adt_sha256': sha256_file(payloads / 'kernel.macho.adt'), 'kernel_args': line, 'kernel_args_bytes_without_nul': len(line.encode('ascii')),
                   'kernel_args_bytes_with_nul': len(line.encode('ascii')) + 1, 'kernel_args_limit_bytes': line_capacity,
                   'trust_cache_sha256': sha256_file(trust) if trust else None, 'gpu_addon_sha256': sha256_file(addon) if addon else None,
                   'data_ramdisk_sha256': sha256_file(data) if data else None, 'skip_setup': bool(getattr(args, 'skip_setup', False)), 'panic_screen': bool(probe_spec.get('panic_screen')), 'panic_after': probe_spec.get('panic_after'), 'panic_message': probe_spec.get('panic_message'),
                   'payload_sha256': sha256_file(image), 'payload_bytes': image.stat().st_size, 'hardware_tested': False}
    report.write_text(json.dumps(data_report, indent=2) + '\n')
    shutil.rmtree(stage)
    log(f'payload: {image} ({image.stat().st_size >> 20} MiB)')
    log('next: run ./unixnu bootimg to pack this payload into the boot image')
    return image
