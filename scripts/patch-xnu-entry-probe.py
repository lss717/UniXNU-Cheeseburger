#!/usr/bin/env python3
"""Put boot-progress probes into a COPY of the source XNU kernel (never the original).

There is no serial console on the device and the kernel cannot draw before its
own video console exists, so the early boot stages are reported by side
channels. The stage code lives in the zero padding after the kernel entry
(_start is one `b`) and displaced instructions are re-executed there:

  stage 1 (kernel entry, MMU off)       blue bar, then continues
  stage 2 (just before the MMU is on)   magenta bar, then continues
  stage 3 (right after the MMU is on)   waits --reset-delay seconds, then PSCI
                                        SYSTEM_RESET. A reboot by itself after
                                        that time shows the CPU got through the
                                        MMU enable; the frame buffer is not
                                        mapped by then, so time is the signal.
  panic screen (--panic-screen)         panic() and its common panic funnel draw
                                        their format string on the
                                        kernel's own frame buffer mapping and
                                        stops (scripts/xnu-panic-screen.c).
                                        --no-reset leaves out stages 3 and 4.
  stage 4 (--reset-after SYMBOL)        the same wait and reset, but placed after
                                        the call to SYMBOL in --in FUNCTION (the
                                        Nth call, --occurrence). It replaces
                                        stage 3, so one run asks one question:
                                        did the kernel get past that call?
                                        With --reset-before --reset-before-delay, the
                                        same timed reset stops just before the call.
  stage 4 (--reset-after-address VA)    replay one instruction at VA in the cave,
                                        then run the same wait and reset. ADR/ADRP
                                        are relocated to preserve their target page;
                                        other PC-relative forms are rejected. This
                                        brackets straight-line code without calls.
  stage 4 (--reset-before-address VA)   run the same wait and reset immediately
                                        before VA, without executing that instruction.

The bars are the 1/16th bands of the frame buffer below the green one that
DarwinBoot paints (band index = stage). Each patch site is checked against its
expected original instruction first, and the tool refuses a kernel that does
not match. Offsets are specific to the kernel built by build-xnu-4k-baseline.sh.
"""
import argparse
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from unixnu.util import tool

ENTRY_VA = 0xFFFFFFF00B9D0488        # LC_UNIXTHREAD pc, `b start_first_cpu`
START_FIRST_CPU = 0xFFFFFFF00B9D205C
MMU_ENABLE_VA = 0xFFFFFFF00B9D2330   # msr SCTLR_EL1, x0
AFTER_MMU_VA = 0xFFFFFFF00B9D2350    # mov x0, #0x300000
PANIC_VA = 0xFFFFFFF00BF69B04      # _panic
VINFO_VA = 0xFFFFFFF00C0A2970      # _vinfo
PANIC_CAVE_END = 0xFFFFFFF00B9D0FF0
CAVE_SIZE = 0x60
CAVES = {1: 0xFFFFFFF00B9D0500, 2: 0xFFFFFFF00B9D0560, 3: 0xFFFFFFF00B9D05C0, 4: 0xFFFFFFF00B9D0620}
PAINT_CAVE = 0xFFFFFFF00B9D0680
PAINT_CAVE_SIZE = 0x200
TIMEBASE = 19200000

# 24x24 px status square in the bottom-right corner (12px gap, 24px edge margin):
# slot 0 (DarwinBoot green) at x=width-120, slot 1 (blue) at x=width-84, slot 2 (magenta) at x=width-48, y=height-48.
# Fits in 22 insns (stage 1 = 92 B, stage 2 = 96 B == CAVE_SIZE) and clobbers only x1-x4, w6.
PAINT = """
  ldr x1, [{args}, #0x28]
  cbz x1, 2f
  ldr x2, [{args}, #0x38]
  ldr x3, [{args}, #0x40]
  ldr x4, [{args}, #0x48]
  subs x3, x3, #{xoff}
  b.lo 2f
  subs x4, x4, #48
  b.lo 2f
  madd x1, x4, x2, x1
  add x1, x1, x3, lsl #2
  movz w6, #{lo}
  movk w6, #{hi}, lsl #16
  mov x4, #24
1:
  mov x3, #96
3:
  subs x3, x3, #4
  str w6, [x1, x3]
  b.ne 3b
  add x1, x1, x2
  subs x4, x4, #1
  b.ne 1b
  dsb sy
2:
"""

SOURCES = {
    1: ".text\n.global _start\n_start:\n" + PAINT.format(args='x0', xoff=84, lo='0x00FF', hi='0xFF00') + "  b target\n",
    2: ".text\n.global _start\n_start:\n" + PAINT.format(args='x20', xoff=48, lo='0x00FF', hi='0xFFFF')
       + "  msr SCTLR_EL1, x0\n  b target\n",
    3: """.text
.global _start
_start:
  mov x0, #0x300000
  mrs x1, cntpct_el0
  ldr x2, ={ticks}
  add x2, x1, x2
1:
  isb
  mrs x1, cntpct_el0
  cmp x1, x2
  b.lo 1b
{reboot}
  movz w0, #0x0009
  movk w0, #0x8400, lsl #16
  mov x1, xzr
  mov x2, xzr
  mov x3, xzr
  smc #0
2:
  wfe
  b 2b
""" + ".ltorg\n",
    4: """.text
.global _start
_start:
  bl callee
  mrs x1, cntpct_el0
  ldr x2, ={ticks}
  add x2, x1, x2
1:
  isb
  mrs x1, cntpct_el0
  cmp x1, x2
  b.lo 1b
  movz w0, #0x0009
  movk w0, #0x8400, lsl #16
  mov x1, xzr
  mov x2, xzr
  mov x3, xzr
  smc #0
2:
  wfe
  b 2b
""" + ".ltorg\n",
}

RESET_BEFORE_DELAY = """.text
.global _start
_start:
  mrs x1, cntpct_el0
  ldr x2, ={ticks}
  add x2, x1, x2
1:
  isb
  mrs x1, cntpct_el0
  cmp x1, x2
  b.lo 1b
  movz w0, #0x0009
  movk w0, #0x8400, lsl #16
  mov x1, xzr
  mov x2, xzr
  mov x3, xzr
  smc #0
2:
  wfe
  b 2b
""" + ".ltorg\n"

RESET_AFTER_INSTRUCTION = """.text
.global _start
_start:
  .word {instruction:#010x}
  mrs x1, cntpct_el0
  ldr x2, ={ticks}
  add x2, x1, x2
1:
  isb
  mrs x1, cntpct_el0
  cmp x1, x2
  b.lo 1b
  movz w0, #0x0009
  movk w0, #0x8400, lsl #16
  mov x1, xzr
  mov x2, xzr
  mov x3, xzr
  smc #0
2:
  wfe
  b 2b
""" + ".ltorg\n"

RESET_BEFORE = """.text
.global _start
_start:
  movz w0, #0x0009
  movk w0, #0x8400, lsl #16
  mov x1, xzr
  mov x2, xzr
  mov x3, xzr
  smc #0
1:
  wfe
  b 1b
"""

CONSOLE_AFTER = """.text
.global _start
_start:
  bl callee
  ldr x0, =message
  bl kprintf
2:
  wfe
  b 2b
.ltorg
.align 3
message:
  .asciz "{message}"
"""

PANIC_AFTER = """.text
.global _start
_start:
  bl callee
  ldr x0, =message
  bl panic
2:
  wfe
  b 2b
.ltorg
.align 3
message:
  .asciz "{message}"
"""


def kernel_symbols(kernel):
    """Address -> name for the kernel's symbols, from llvm-nm."""
    nm = tool('llvm-nm')
    table = {}
    for line in subprocess.run([nm, '-n', kernel], capture_output=True, text=True, check=True).stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            try:
                address = int(parts[0], 16)
            except ValueError:
                continue
            table.setdefault(address, parts[2])
    return table


def function_range(symbols, name):
    """Start and end (next symbol) of a function by its symbol name."""
    starts = sorted(symbols)
    for start, symbol in symbols.items():
        if symbol == name:
            return start, next(address for address in starts if address > start)
    raise SystemExit(f'No symbol {name} in the kernel')


def find_call(data, symbols, function, name, occurrence):
    """The VA and target of the Nth `bl name` inside FUNCTION."""
    hits = []
    low, high = function_range(symbols, function)
    for va in range(low, high, 4):
        word = struct.unpack_from('<I', data, file_offset(va))[0]
        if word >> 26 == 0b100101:
            delta = word & 0x3FFFFFF
            delta -= (1 << 26) if delta & (1 << 25) else 0
            target = va + delta * 4
            if symbols.get(target) == name:
                hits.append((va, target))
    if len(hits) < occurrence:
        raise SystemExit(f'{function} has {len(hits)} call(s) to {name}, not {occurrence}')
    return hits[occurrence - 1]


def assemble_c(source, va, workdir, symbols):
    """Build a freestanding C file for VA; returns (bytes, load address of the first byte, address of panic_screen).

    The linker may start .text a little after VA (it keeps the ELF headers in front), so the
    load address is read back from the ELF and is what the caller must write the bytes to."""
    clang = tool('clang')
    lld = tool('ld.lld')
    objcopy = tool('llvm-objcopy')
    nm = tool('llvm-nm')
    # UNIXNU_UEFI is the Mu-Silicium checkout when the unixnu driver runs this script.
    font_dir = Path(os.environ.get('UNIXNU_UEFI') or ROOT / 'uefi-sheng') / 'Silicon/Silicium/SiliciumPkg/Library/FrameBufferSerialPortLib'
    if not (font_dir / 'Font.h').is_file():
        raise SystemExit('Panic screen requires Mu-Silicium FrameBufferSerialPortLib/Font.h; '
                         'set --uefi PATH or [build] uefi in unixnu.local.toml '
                         '(UNIXNU_UEFI for direct script calls)')
    obj, elf, binary = (workdir / name for name in ('panic.o', 'panic.elf', 'panic.bin'))
    definitions = []
    for macro, name, width in (('MAX_MEM', '_max_mem', 8),
                               ('PAGE_TOTAL', '_vm_page_pages', 4),
                               ('PAGE_FREE', '_vm_page_free_count', 4),
                               ('PE_STATE', '_PE_state', 8),
                               # Function entry addresses only need instruction alignment (4 bytes); code-size
                               # changes can legitimately move this symbol to an address ending in 4 or c.
                               ('ML_IO_MAP', '_ml_io_map_unmappable', 4)):
        address = symbols.get(name)
        if address is None or address % width or not any(
                base <= address and address + width <= base + size
                for base, size, _, _ in SEGMENTS):
            raise SystemExit(f'Missing or invalid diagnostic symbol {name}')
        definitions.append(f'-D{macro}={address:#x}UL')
    # Optional: the board's banner buffer for the panic message (kits/sheng/BootProgress.c); kernels without it get 0 (no copy).
    text = symbols.get('_boot_progress_panic_text')
    if text is not None:
        if not any(base <= text and text + 256 <= base + size for base, size, _, _ in SEGMENTS):
            raise SystemExit('Invalid _boot_progress_panic_text')
        definitions.append(f'-DPANIC_TEXT={text:#x}UL')
    snapshot = symbols.get('_cheeseburger_usb_panic_snapshot')
    if snapshot is not None:
        if not any(base <= snapshot and snapshot + 64 <= base + size for base, size, _, _ in SEGMENTS):
            raise SystemExit('Invalid _cheeseburger_usb_panic_snapshot')
        definitions.append(f'-DUSB_PANIC_SNAPSHOT={snapshot:#x}UL')
    apfs_guard = symbols.get('_cb_apfs_panic_snapshot')
    if apfs_guard is not None:
        if not any(base <= apfs_guard and apfs_guard + 24 * 8 <= base + size for base, size, _, _ in SEGMENTS):
            raise SystemExit('Invalid _cb_apfs_panic_snapshot')
        definitions.append(f'-DAPFS_GUARD={apfs_guard:#x}UL')
    subprocess.run([clang, '--target=aarch64-none-elf', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
                    '-mno-outline-atomics', '-mgeneral-regs-only', '-fno-pic', '-mcmodel=tiny', '-Oz', f'-DVINFO={VINFO_VA:#x}UL',
                    *definitions, f'-I{font_dir}', '-c', source, '-o', obj], check=True)
    script = workdir / 'panic.ld'
    script.write_text('SECTIONS { . = %#x; .text : { *(.text.a_entry) *(.text.a_common) *(.text*) *(.rodata*) } /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.ARM.*) } }\n' % va)
    size = tool('llvm-size')
    sizes = subprocess.run([size, '--format=berkeley', obj], capture_output=True, text=True, check=True).stdout.splitlines()[-1].split()
    if int(sizes[1]) or int(sizes[2]):
        # The code runs from the kernel's read-only text: a global would fault on its first store.
        raise SystemExit(f'{source.name} has writable data (data {sizes[1]}, bss {sizes[2]}); use the stack')
    subprocess.run([lld, '-T', script, '-e', 'panic_screen', obj, '-o', elf], check=True)
    # Only .text: a plain binary dump would start at the ELF headers kept in front of it.
    subprocess.run([objcopy, '-O', 'binary', '-j', '.text', elf, binary], check=True)
    readelf = tool('llvm-readelf')
    load = None
    for line in subprocess.run([readelf, '-S', elf], capture_output=True, text=True, check=True).stdout.splitlines():
        parts = line.replace('[', ' ').replace(']', ' ').split()
        if len(parts) >= 4 and parts[1] == '.text':
            load = int(parts[3], 16)
    if load is None or load < va:
        raise SystemExit('Cannot find where the linker put .text')
    entry = None
    for line in subprocess.run([nm, elf], capture_output=True, text=True, check=True).stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == 'panic_screen':
            entry = int(parts[0], 16)
    if entry != load:
        raise SystemExit(f'panic_screen at {entry:#x} is not the first byte {load:#x}')
    return binary.read_bytes(), load, entry


def panic_common_entry(workdir, code, load):
    """Resolve the real alternate entry and verify its distinct argument ABI."""
    nm = tool('llvm-nm')
    names = {parts[2]: int(parts[0], 16)
             for line in subprocess.check_output([nm, workdir / 'panic.elf'], text=True).splitlines()
             if len(parts := line.split()) == 3}
    entry = names.get('panic_screen_common')
    main = names.get('panic_screen_main')
    if entry is None or main is None or not load <= entry <= load + len(code) - 8:
        raise SystemExit('Common panic renderer entry is missing or out of bounds')
    at = entry - load
    if code[at:at + 8] != struct.pack('<II', 0xf9400021, branch(entry + 4, main)):
        raise SystemExit('Common panic entry does not dereference the Darwin va_list pointer and branch to the renderer')
    return entry


ROOT = Path(__file__).resolve().parents[1]


SEGMENTS = []   # (vmaddr, vmsize, fileoff, filesize) of the kernel being patched


def load_segments(data):
    """Read the Mach-O segment table; the file layout differs between kernel builds."""
    magic, _, _, _, ncmds = struct.unpack_from('<IiiII', data, 0)
    if magic != 0xFEEDFACF:
        raise SystemExit('Not a 64-bit Mach-O')
    offset = 32
    SEGMENTS.clear()
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', data, offset)
        if cmd == 0x19:
            _, vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<16sQQQQ', data, offset + 8)
            if filesize:
                SEGMENTS.append((vmaddr, vmsize, fileoff, filesize))
        offset += size


def unixthread_pc(data):
    """LC_UNIXTHREAD entry pc (arm64 thread state: flavor, count, x0..x28, fp, lr, sp, pc)."""
    offset = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, offset)
        if cmd == 0x5:
            return struct.unpack_from('<Q', data, offset + 16 + 32 * 8)[0]
        offset += size
    raise SystemExit('No LC_UNIXTHREAD in kernel')


def rebase(kernel, data):
    """The probe sites are fixed offsets from the entry; shift them for another kernel build.

    _panic and _vinfo come from the symbol table when the kernel has one (the plain source
    kernel does); the retained candidate layout is the unshifted case.
    """
    global ENTRY_VA, START_FIRST_CPU, MMU_ENABLE_VA, AFTER_MMU_VA, PANIC_VA, VINFO_VA, PANIC_CAVE_END, CAVES, PAINT_CAVE
    delta = unixthread_pc(data) - ENTRY_VA
    if delta:
        ENTRY_VA += delta
        START_FIRST_CPU += delta
        MMU_ENABLE_VA += delta
        AFTER_MMU_VA += delta
        PANIC_CAVE_END += delta
        CAVES = {stage: va + delta for stage, va in CAVES.items()}
        PAINT_CAVE += delta
        PANIC_VA += delta
        VINFO_VA += delta
    names = {name: va for va, name in kernel_symbols(kernel).items()}
    if '_start_first_cpu' in names:
        START_FIRST_CPU = names['_start_first_cpu']
        # Native bootstrap table-capacity checks can grow before SCTLR setup.
        # Locate the unique instruction sequence in this bounded entry body;
        # do not assume a constant offset from the Mach-O entry point.
        matches = []
        for va in range(START_FIRST_CPU, START_FIRST_CPU + 0x1000, 4):
            def instruction(at):
                return struct.unpack_from('<I', data, file_offset(at))[0]
            if (instruction(va) == 0xD5181000 and
                    instruction(va + 4) == 0xD5033FDF and
                    instruction(va + 0x20) == 0xD2A00600 and
                    instruction(va + 0x24) == 0xD5181040):
                matches.append(va)
        if len(matches) != 1:
            raise SystemExit('Require one verified SCTLR/ISB/CPACR entry sequence')
        MMU_ENABLE_VA = matches[0]
        AFTER_MMU_VA = MMU_ENABLE_VA + 0x20
    # Native 4 KiB kernels can move or reuse the historical padding. The
    # assembler may align a cave's input section to eight bytes, so every cave
    # base must be eight-byte aligned; otherwise the linked BL target is four
    # bytes before the intended symbol. Choose an aligned zero run wide enough
    # for all four probes and never overwrite code.
    if (any(va % 8 for va in CAVES.values()) or
            any(any(data[file_offset(va):file_offset(va) + CAVE_SIZE]) for va in CAVES.values())):
        need = CAVE_SIZE * len(CAVES)
        low = (START_FIRST_CPU - 0x40000 + 7) & ~7
        high = START_FIRST_CPU + 0x40000
        start = None
        for candidate in range(low, high, 8):
            try:
                at = file_offset(candidate)
            except SystemExit:
                start = None
                continue
            if not any(data[at:at + CAVE_SIZE]):
                if start is None:
                    start = candidate
                if candidate + CAVE_SIZE - start >= need:
                    CAVES = {stage: start + (stage - 1) * CAVE_SIZE for stage in CAVES}
                    break
            else:
                start = None
        else:
            raise SystemExit('No nearby aligned empty padding for the entry probe caves')
    paint_start = max(va + CAVE_SIZE for va in CAVES.values())
    for candidate in range(paint_start, paint_start + 0x40000, 4):
        try:
            at = file_offset(candidate)
        except SystemExit:
            continue
        if not any(data[at:at + PAINT_CAVE_SIZE]) and all(
                candidate + PAINT_CAVE_SIZE <= lo or candidate >= hi
                for lo, hi in ((va, va + CAVE_SIZE) for va in CAVES.values())):
            PAINT_CAVE = candidate
            break
    else:
        raise SystemExit('No nearby empty padding for the framebuffer paint cave')
    if '_panic' in names and '_vinfo' in names:
        PANIC_VA = names['_panic']
        # Board diagnostics seed this ABI-compatible prefix from valid console
        # mappings, then pin it to their retained GOP mapping. Ordinary source
        # kernels without the observer retain the original vinfo path.
        VINFO_VA = names.get('_boot_progress_panic_vinfo', names['_vinfo'])
    return names


def file_offset(va):
    for vmaddr, vmsize, fileoff, filesize in SEGMENTS:
        if vmaddr <= va < vmaddr + min(vmsize, filesize):
            return fileoff + (va - vmaddr)
    raise SystemExit(f'{va:#x} is not in a file-backed segment of this kernel')


def branch(from_va, to_va):
    delta = (to_va - from_va) // 4
    if (to_va - from_va) % 4 or not -(1 << 25) <= delta < (1 << 25):
        raise SystemExit('Branch out of range')
    return 0x14000000 | (delta & 0x3FFFFFF)


def replayable_instruction(word):
    """Whether copying one instruction to the stage-4 cave preserves its meaning."""
    # Reject PC-relative branches and literal loads; ADR/ADRP use relocate_instruction.
    return not (
        (word & 0x7C000000) == 0x14000000 or  # B/BL
        (word & 0xFF000010) == 0x54000000 or  # B.cond
        (word & 0x7E000000) == 0x34000000 or  # CBZ/CBNZ
        (word & 0x7E000000) == 0x36000000 or  # TBZ/TBNZ
        (word & 0x3B000000) == 0x18000000     # LDR/PRFM literal
    )


def relocate_instruction(word, from_va, to_va):
    """Return a copy of an instruction that is valid at to_va, or None."""
    if (word & 0x1F000000) == 0x10000000:  # ADR/ADRP
        immlo = (word >> 29) & 0x3
        immhi = (word >> 5) & 0x7FFFF
        immediate = (immhi << 2) | immlo
        if immediate & (1 << 20):
            immediate -= 1 << 21
        is_page = bool(word & 0x80000000)
        if is_page:
            target = (from_va & ~0xFFF) + (immediate << 12)
            new_immediate = (target - (to_va & ~0xFFF)) >> 12
            if (target - (to_va & ~0xFFF)) & 0xFFF:
                return None
        else:
            target = from_va + immediate
            new_immediate = target - to_va
        if not -(1 << 20) <= new_immediate < (1 << 20):
            return None
        return ((word & ~(0x60000000 | 0x00FFFFE0)) |
                ((new_immediate & 0x3) << 29) |
                (((new_immediate >> 2) & 0x7FFFF) << 5))
    return word if replayable_instruction(word) else None


def assemble(source, va, symbols, workdir):
    asm, obj, elf, binary, script = (workdir / name for name in (
        'cave.S', 'cave.o', 'cave.elf', 'cave.bin', 'cave.ld'))
    asm.write_text(source)
    clang = tool('clang')
    lld = tool('ld.lld')
    objcopy = tool('llvm-objcopy')
    nm = tool('llvm-nm')
    # -Ttext may round _start up to a stronger section alignment. The caller
    # copies the returned binary at va, so an implicit four-byte shift would
    # retarget BL instructions to the preceding address. Pin the section VMA
    # exactly and verify the linked entry before returning any code.
    script.write_text(
        f'SECTIONS {{ . = {va:#x}; .text : {{ *(.text*) *(.rodata*) }} '
        '/DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.ARM.*) } }\n')
    subprocess.run([clang, '--target=aarch64-none-elf', '-c', asm, '-o', obj], check=True)
    subprocess.run([lld, '-T', script, *[f'--defsym={name}={value:#x}' for name, value in symbols.items()], '-e', '_start', obj, '-o', elf], check=True)
    starts = {}
    for line in subprocess.run([nm, '-n', elf], capture_output=True, text=True, check=True).stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            starts[parts[2]] = int(parts[0], 16)
    if starts.get('_start') != va:
        raise SystemExit(f'cave entry linked at {starts.get("_start", -1):#x}, expected {va:#x}')
    subprocess.run([objcopy, '-O', 'binary', elf, binary], check=True)
    return binary.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('kernel', type=Path, help='the COPY of the kernel to patch in place')
    parser.add_argument('--reset-delay', type=int, default=6, help='seconds before the reset')
    parser.add_argument('--reset-after', metavar='SYMBOL', help='place the reset after this call in arm_init instead of stage 3')
    parser.add_argument('--reset-after-address', metavar='VA', type=lambda value: int(value, 0), help='replay one instruction at VA (relocating ADR/ADRP), then place the same reset after it')
    parser.add_argument('--reset-before-address', metavar='VA', type=lambda value: int(value, 0), help='place the same timed reset immediately before the instruction at VA')
    parser.add_argument('--reset-before', action='store_true', help='reset at the call site before invoking SYMBOL (requires --reset-after)')
    parser.add_argument('--reset-before-delay', action='store_true', help='with --reset-before, keep --reset-delay and the normal reset implementation instead of resetting immediately')
    parser.add_argument('--panic-screen', action='store_true', help='draw panic() messages on the screen')
    parser.add_argument('--panic-after', metavar='SYMBOL', help='call panic() after this call in arm_init and park on the rendered message')
    parser.add_argument('--panic-message', default='CHEESEBURGER CHECKPOINT', help='message for --panic-after')
    parser.add_argument('--console-after', metavar='SYMBOL', help='print a message with kprintf after this call and park')
    parser.add_argument('--console-message', default='CHEESEBURGER CONSOLE', help='message for --console-after')
    parser.add_argument('--no-reset', action='store_true', help='no reset probe at all')
    parser.add_argument('--paint-framebuffer', action='store_true', help='with --reset-after: map and paint a cyan GOP framebuffer block')
    parser.add_argument('--paint-framebuffer-known', action='store_true', help='with --reset-after: map the known OnePlus 5 GOP framebuffer and paint a cyan block')
    parser.add_argument('--map-framebuffer-known', action='store_true', help='with --reset-after: map the known OnePlus 5 GOP framebuffer but do not write it')
    parser.add_argument('--write-framebuffer-known', action='store_true', help='with --reset-after: map the known OnePlus 5 GOP framebuffer and write one pixel')
    parser.add_argument('--persist-record', metavar='PA', type=lambda value: int(value, 0), help='write a boot checkpoint record at this physical address')
    parser.add_argument('--persist-console', metavar='PA', type=lambda value: int(value, 0), help='prime a Linux persistent-RAM console zone with a text checkpoint')
    parser.add_argument('--persist-console-message', default='CHEESEBURGER CONSOLE CHECKPOINT', help='text stored by --persist-console')
    parser.add_argument('--record-build', type=lambda value: int(value, 0), default=0, help='64-bit build marker stored in the persistent record')
    parser.add_argument('--reboot-bootloader', action='store_true', help='set the msm8998 IMEM restart reason to bootloader before the timed reset')
    parser.add_argument('--watchdog-wait', action='store_true', help='wait at kernel entry for the firmware watchdog, with a timed PSCI fallback')
    parser.add_argument('--occurrence', type=int, default=1, help='which call to SYMBOL (1 = first)')
    parser.add_argument('--reset-on-success', action='store_true', help='with --reset-after, reset only when the callee returns zero; park otherwise')
    parser.add_argument('--zero-x8', action='store_true', help='clear x8 immediately before the PSCI reset SMC to test reset-time register residue')
    parser.add_argument('--in', dest='function', default='_arm_init', help='function that makes the call (default _arm_init)')
    args = parser.parse_args()
    if args.reset_after and args.reset_after_address is not None:
        raise SystemExit('--reset-after and --reset-after-address are mutually exclusive')
    if ((args.reset_after_address is not None) + (args.reset_before_address is not None) > 1 or
            (args.reset_after is not None and args.reset_before_address is not None)):
        raise SystemExit('--reset-after, --reset-after-address and --reset-before-address are mutually exclusive')
    if args.reset_before_address is not None:
        if args.reset_before or args.reset_before_delay or args.reset_on_success or args.no_reset:
            raise SystemExit('--reset-before-address cannot be combined with reset-before, reset-on-success or no-reset')
        if (args.panic_after or args.console_after or args.watchdog_wait or args.reboot_bootloader or
                args.paint_framebuffer or args.paint_framebuffer_known or args.map_framebuffer_known or
                args.write_framebuffer_known or args.persist_record or args.persist_console):
            raise SystemExit('--reset-before-address cannot be combined with another probe type')
    if args.reset_after_address is not None:
        if args.reset_before or args.reset_before_delay or args.reset_on_success or args.no_reset:
            raise SystemExit('--reset-after-address cannot be combined with reset-before, reset-on-success or no-reset')
        if (args.panic_after or args.console_after or args.watchdog_wait or args.reboot_bootloader or
                args.paint_framebuffer or args.paint_framebuffer_known or args.map_framebuffer_known or
                args.write_framebuffer_known or args.persist_record or args.persist_console):
            raise SystemExit('--reset-after-address cannot be combined with another probe type')
    if args.zero_x8 and args.no_reset:
        raise SystemExit('--zero-x8 requires a reset probe')
    if args.reset_before and not args.reset_after:
        raise SystemExit('--reset-before requires --reset-after')
    if args.reset_before_delay and not args.reset_before:
        raise SystemExit('--reset-before-delay requires --reset-before')
    if args.panic_after and (args.reset_after or args.reset_after_address is not None or args.reset_before_address is not None or args.reset_before or args.paint_framebuffer or args.persist_record):
        raise SystemExit('--panic-after cannot be combined with reset, paint or persistent-record probes')
    if args.console_after and (args.reset_after or args.reset_after_address is not None or args.reset_before_address is not None or args.reset_before or any((args.paint_framebuffer, args.paint_framebuffer_known, args.map_framebuffer_known, args.write_framebuffer_known, args.persist_record, args.panic_after))):
        raise SystemExit('--console-after cannot be combined with another probe')
    if args.panic_after and not args.panic_screen:
        raise SystemExit('--panic-after requires --panic-screen')
    if len(args.panic_message.encode()) > 120:
        raise SystemExit('--panic-message is limited to 120 bytes')
    data = bytearray(args.kernel.read_bytes())
    load_segments(data)
    if args.watchdog_wait:
        if not 1 <= args.reset_delay <= 3600:
            parser.error('--watchdog-wait requires --reset-delay in 1..3600')
        entry = unixthread_pc(data)
        cave = entry + 4
        offset = file_offset(cave)
        if struct.unpack_from('<I', data, file_offset(entry))[0] >> 26 != 0b000101:
            raise SystemExit('Require the branch-only kernel entry')
        source = f'''.text
.global _start
_start:
  mrs x1, cntpct_el0
  mrs x2, cntfrq_el0
  mov x3, #{args.reset_delay}
  madd x2, x2, x3, x1
1:
  isb
  mrs x1, cntpct_el0
  cmp x1, x2
  b.lo 1b
  movz w0, #0x0009
  movk w0, #0x8400, lsl #16
  mov x1, xzr
  mov x2, xzr
  mov x3, xzr
  smc #0
2:
  wfe
  b 2b
'''
        with tempfile.TemporaryDirectory() as tmp:
            code = assemble(source, cave, {}, Path(tmp))
        if len(code) > 0x100:
            raise SystemExit('Watchdog probe exceeds the entry padding')
        if len(data[offset:offset + len(code)]) != len(code) or any(data[offset:offset + len(code)]):
            raise SystemExit('Kernel entry padding must be empty across the watchdog probe')
        data[offset:offset + len(code)] = code
        struct.pack_into('<I', data, file_offset(entry), branch(entry, cave))
        args.kernel.write_bytes(data)
        print(f'Watchdog wait at kernel entry; PSCI fallback after {args.reset_delay}s')
        return
    kernel_names = rebase(args.kernel, data)

    def word(va):
        return struct.unpack_from('<I', data, file_offset(va))[0]

    if args.persist_record and args.persist_console:
        parser.error('select only one persistent-record format')
    if (args.persist_record or args.persist_console) and (args.paint_framebuffer or args.paint_framebuffer_known):
        parser.error('persistent records and --paint-framebuffer select the same large cave; use separate diagnostic runs')
    if args.persist_console and len(args.persist_console_message.encode()) > 768:
        parser.error('--persist-console-message is limited to 768 bytes')
    framebuffer_probes = args.paint_framebuffer, args.paint_framebuffer_known, args.map_framebuffer_known, args.write_framebuffer_known
    if any(framebuffer_probes) and (args.no_reset or not args.reset_after or args.reset_before):
        parser.error('framebuffer probes require --reset-after without --no-reset/--reset-before')
    if sum(bool(item) for item in framebuffer_probes) > 1:
        parser.error('select only one framebuffer probe')
    if any(framebuffer_probes):
        CAVES[4] = PAINT_CAVE
    if args.persist_record or args.persist_console:
        CAVES[2] = PAINT_CAVE
    if args.reboot_bootloader:
        for candidate in range(PAINT_CAVE + PAINT_CAVE_SIZE, PAINT_CAVE + 0x40000, 4):
            try:
                at = file_offset(candidate)
            except SystemExit:
                continue
            if not any(data[at:at + PAINT_CAVE_SIZE]):
                CAVES[3] = candidate
                break
        else:
            raise SystemExit('No empty cave for the reboot-to-bootloader path')
    if args.panic_after:
        CAVES[5] = PAINT_CAVE
    if args.console_after:
        CAVES[6] = PAINT_CAVE

    def cave_size(stage):
        return PAINT_CAVE_SIZE if (((args.reboot_bootloader and stage == 3) or
                                   (any(framebuffer_probes) and stage == 4) or
                                   ((args.persist_record or args.persist_console) and stage == 2) or
                                   (args.panic_after and stage == 5) or
                                   (args.console_after and stage == 6))) else CAVE_SIZE

    expected = {ENTRY_VA: branch(ENTRY_VA, START_FIRST_CPU), MMU_ENABLE_VA: 0xD5181000, AFTER_MMU_VA: 0xD2A00600}
    for va, value in expected.items():
        if word(va) != value:
            raise SystemExit(f'{va:#x} holds {word(va):#010x}, expected {value:#010x}: not the kernel these probes are for')
    for stage, va in CAVES.items():
        if any(data[file_offset(va):file_offset(va) + cave_size(stage)]):
            raise SystemExit(f'Padding at {va:#x} is not empty')

    # (site, cave stage, symbols the cave is linked with)
    original_instruction = None
    displaced_instruction = None
    sites = [(ENTRY_VA, 1, {'target': START_FIRST_CPU}),
             (MMU_ENABLE_VA, 2, {'target': MMU_ENABLE_VA + 4})]
    if args.console_after:
        symbols = kernel_symbols(args.kernel)
        call_va, callee = find_call(data, symbols, args.function, args.console_after, args.occurrence)
        if '_kprintf' not in kernel_names:
            raise SystemExit('--console-after needs the kernel kprintf symbol')
        sites.append((call_va, 6, {'callee': callee, 'kprintf': kernel_names['_kprintf']}))
        description = f'kprintf after call #{args.occurrence} to {args.console_after} in {args.function} (at {call_va:#x})'
    elif args.panic_after:
        symbols = kernel_symbols(args.kernel)
        call_va, callee = find_call(data, symbols, args.function, args.panic_after, args.occurrence)
        if '_panic' not in kernel_names:
            raise SystemExit('--panic-after needs the kernel panic symbol')
        sites.append((call_va, 5, {'callee': callee, 'panic': kernel_names['_panic']}))
        description = f'panic after call #{args.occurrence} to {args.panic_after} in {args.function} (at {call_va:#x})'
    elif args.no_reset:
        description = 'no reset probe'
    elif args.reset_after:
        symbols = kernel_symbols(args.kernel)
        call_va, callee = find_call(data, symbols, args.function, args.reset_after, args.occurrence)
        stage4_symbols = {'callee': callee, 'target': call_va + 4}
        if any(framebuffer_probes):
            if args.paint_framebuffer:
                if ('_PE_state' not in kernel_names or '_ml_map_high_window' not in kernel_names or
                        '_pmap_map_bd_with_options' not in kernel_names):
                    raise SystemExit('Framebuffer paint needs PE_state, ml_map_high_window and pmap_map_bd_with_options')
                stage4_symbols['PE_STATE'] = kernel_names['_PE_state']
                stage4_symbols['ML_MAP_HIGH'] = kernel_names['_ml_map_high_window']
                stage4_symbols['PMAP_MAP_BD_WCOMB'] = kernel_names['_pmap_map_bd_with_options']
            if args.paint_framebuffer_known or args.map_framebuffer_known or args.write_framebuffer_known:
                if '_ml_map_high_window' not in kernel_names or '_pmap_map_bd_with_options' not in kernel_names:
                    raise SystemExit('Known framebuffer mapping needs ml_map_high_window and pmap_map_bd_with_options')
                stage4_symbols['ML_MAP_HIGH'] = kernel_names['_ml_map_high_window']
                stage4_symbols['PMAP_MAP_BD_WCOMB'] = kernel_names['_pmap_map_bd_with_options']
        sites.append((call_va, 4, stage4_symbols))
        description = f'stage 4 {"delayed reset before" if (args.reset_before and args.reset_before_delay) else ("reset before" if args.reset_before else "reset after")} call #{args.occurrence} to {args.reset_after} in {args.function} (at {call_va:#x})'
    elif args.reset_before_address is not None:
        instruction_va = args.reset_before_address
        if instruction_va % 4:
            raise SystemExit('--reset-before-address must be 4-byte aligned')
        original_instruction = word(instruction_va)
        sites.append((instruction_va, 4, {}))
        description = f'stage 4 delayed reset before instruction at {instruction_va:#x} ({original_instruction:#010x})'
    elif args.reset_after_address is not None:
        instruction_va = args.reset_after_address
        if instruction_va % 4:
            raise SystemExit('--reset-after-address must be 4-byte aligned')
        original_instruction = word(instruction_va)
        displaced_instruction = relocate_instruction(original_instruction, instruction_va, CAVES[4])
        if displaced_instruction is None:
            raise SystemExit(f'{instruction_va:#x} holds an instruction {original_instruction:#010x} that cannot be relocated safely')
        sites.append((instruction_va, 4, {}))
        if displaced_instruction == original_instruction:
            description = f'stage 4 delayed reset after replaying instruction at {instruction_va:#x} ({original_instruction:#010x})'
        else:
            description = (f'stage 4 delayed reset after relocating instruction at {instruction_va:#x} '
                           f'({original_instruction:#010x} -> {displaced_instruction:#010x})')
    else:
        stage3_symbols = {'target': AFTER_MMU_VA + 4}
        if args.reboot_bootloader:
            if '_ml_map_high_window' not in kernel_names or '_pmap_map_bd_with_options' not in kernel_names:
                raise SystemExit('--reboot-bootloader needs ml_map_high_window and pmap_map_bd_with_options')
            stage3_symbols['ML_MAP_HIGH'] = kernel_names['_ml_map_high_window']
            stage3_symbols['PMAP_MAP_BD_WCOMB'] = kernel_names['_pmap_map_bd_with_options']
        sites.append((AFTER_MMU_VA, 3, stage3_symbols))
        description = f'stage 3 reset {args.reset_delay} s after the MMU is on'

    with tempfile.TemporaryDirectory() as tmp:
        for site, stage, symbols in sites:
            if stage == 5:
                message = args.panic_message.replace('\\', '\\\\').replace('"', '\\"')
                source = PANIC_AFTER.format(message=message)
            elif stage == 6:
                message = args.console_message.replace('\\', '\\\\').replace('"', '\\"')
                source = CONSOLE_AFTER.format(message=message)
            else:
                reboot = ''
                if stage == 3 and args.reboot_bootloader:
                    reboot = '''
  movz x0, #0xf000
  movk x0, #0x146b, lsl #16
  mov x1, #0x1000
  bl ML_MAP_HIGH
  cbz x0, 9f
  mov x19, x0
  mov x1, x0
  movz x0, #0xf000
  movk x0, #0x146b, lsl #16
  mov x1, x0
  add x2, x1, #0x1000
  mov x0, x19
  mov w3, #3
  mov w4, #0
  bl PMAP_MAP_BD_WCOMB
  movz w1, #0x5500
  movk w1, #0x7766, lsl #16
  str w1, [x19, #0x65c]
  dsb sy
9:
'''
                if stage == 4 and args.reset_before_address is not None:
                    source = RESET_BEFORE_DELAY.format(ticks=TIMEBASE * args.reset_delay)
                elif stage == 4 and args.reset_after_address is not None:
                    source = RESET_AFTER_INSTRUCTION.format(instruction=displaced_instruction, ticks=TIMEBASE * args.reset_delay)
                elif stage == 4 and args.reset_before:
                    source = (RESET_BEFORE_DELAY if args.reset_before_delay else RESET_BEFORE).format(ticks=TIMEBASE * args.reset_delay)
                else:
                    source = SOURCES[stage].format(ticks=TIMEBASE * args.reset_delay, reboot=reboot)
                if args.zero_x8 and stage in (3, 4):
                    reset_tail = '  mov x3, xzr\n  smc #0\n'
                    if reset_tail not in source:
                        raise SystemExit('--zero-x8 cannot find the reset SMC sequence')
                    source = source.replace(reset_tail, '  mov x3, xzr\n  mov x8, xzr\n  smc #0\n', 1)
            if args.persist_record and stage == 2:
                argsreg = 'x20'
                record = f'''
  ldr x7, ={args.persist_record:#x}
  ldr x8, =0x3130474f4c5a4843
  str x8, [x7, #0]
  ldr x8, ={args.record_build:#x}
  str x8, [x7, #8]
  mov w8, #{stage}
  str w8, [x7, #16]
  ldr x8, [{argsreg}, #0x28]
  str x8, [x7, #24]
  ldr w8, [{argsreg}, #0x38]
  str w8, [x7, #32]
  ldr w8, [{argsreg}, #0x40]
  str w8, [x7, #36]
  ldr w8, [{argsreg}, #0x48]
  str w8, [x7, #40]
  ldr w8, [{argsreg}, #0x50]
  str w8, [x7, #44]
  dsb sy
'''
                source = source.replace('  msr SCTLR_EL1, x0\n', record + '  msr SCTLR_EL1, x0\n', 1)
            if args.persist_console and stage == 2:
                message = args.persist_console_message.encode() + b'\n'
                lines = [
                    f'  ldr x7, ={args.persist_console:#x}',
                    '  mov w8, #0x4244',
                    '  movk w8, #0x4347, lsl #16', # 0x43474244: persistent_ram signature
                    '  str w8, [x7, #0]',
                    '  str wzr, [x7, #4]',
                    f'  mov w8, #{len(message)}',
                    '  str w8, [x7, #8]',
                ]
                for offset in range(0, len(message), 8):
                    chunk = message[offset:offset + 8]
                    value = int.from_bytes(chunk.ljust(8, b'\0'), 'little')
                    lines.append(f'  ldr x8, ={value:#x}')
                    lines.append(f'  str x8, [x7, #{12 + offset}]')
                for offset in range(0, 12 + len(message), 64):
                    lines.append(f'  add x9, x7, #{offset}')
                    lines.append('  dc civac, x9')
                lines.extend(['  dsb sy'])
                record = '\n'.join(lines) + '\n'
                source = source.replace('  msr SCTLR_EL1, x0\n', record + '  msr SCTLR_EL1, x0\n', 1)
            if stage == 4 and args.reset_on_success and not args.reset_before:
                source = source.replace('  bl callee\n', '  bl callee\n  cbnz x0, 3f\n', 1)
                source = source.replace('2:\n  wfe\n  b 2b\n', '2:\n  wfe\n  b 2b\n3:\n  wfe\n  b 3b\n', 1)
            if stage == 4 and args.paint_framebuffer:
                paint = """
  ldr x9, =PE_STATE
  ldr x0, [x9, #8]
  cbz x0, 7f
  and x0, x0, #~3
  ldr x1, [x9, #16]
  ldr x2, [x9, #32]
  mul x1, x1, x2
  bl ML_MAP_HIGH
  cbz x0, 7f
  mov x19, x0
  ldr x9, =PE_STATE
  ldr x1, [x9, #8]
  and x1, x1, #~3
  ldr x2, [x9, #16]
  ldr x3, [x9, #32]
  mul x2, x2, x3
  add x2, x1, x2
  mov x0, x19
  mov w3, #3
  mov w4, #0
  bl PMAP_MAP_BD_WCOMB
  ldr x9, =PE_STATE
  ldr x2, [x9, #16]
  ldr x7, [x9, #24]
  ldr x8, [x9, #32]
  subs x7, x7, #156
  b.lo 7f
  subs x8, x8, #84
  b.lo 7f
  madd x0, x8, x2, x19
  add x0, x0, x7, lsl #2
  mov w6, #0xFFFF
  movk w6, #0xFF00, lsl #16
  mov x7, #24
8:
  mov x8, #96
9:
  subs x8, x8, #4
  str w6, [x0, x8]
  b.ne 9b
  add x0, x0, x2
  subs x7, x7, #1
  b.ne 8b
  dsb sy
7:
"""
                source = source.replace('  bl callee\n', '  bl callee\n' + paint, 1)
            if stage == 4 and (args.map_framebuffer_known or args.write_framebuffer_known):
                paint = """
  movz x0, #0x0000
  movk x0, #0x9d40, lsl #16
  ldr x0, =0x9d400000
  mov x1, x0
  movz x2, #0x7e90
  lsl x2, x2, #8
  bl ML_MAP_HIGH
  cbz x0, 6f
  mov x19, x0
  mov x1, x0
  movz x0, #0x0000
  movk x0, #0x9d40, lsl #16
  ldr x0, =0x9d400000
  mov x1, x0
  movz x2, #0x7e90
  lsl x2, x2, #8
  add x2, x1, x2
  mov x0, x19
  mov w3, #3
  mov w4, #0
  bl PMAP_MAP_BD_WCOMB
  {write}
  ldr x5, ={success_ticks}
  b 7f
6:
  wfe
  b 6b
7:
""".format(success_ticks=TIMEBASE * 20,
        write=('mov w6, #0xFFFF\n  movk w6, #0xFF00, lsl #16\n  ldr x9, =7935216\n  add x0, x19, x9\n  str w6, [x0]\n  dsb sy' if args.write_framebuffer_known else ''))
                source = source.replace('  bl callee\n', '  bl callee\n' + paint, 1)
                source = source.replace(f'  ldr x2, ={TIMEBASE * args.reset_delay}\n', f'  ldr x2, ={TIMEBASE * args.reset_delay}\n  mov x2, x5\n', 1)
            if stage == 4 and args.paint_framebuffer_known:
                paint = """
  movz x0, #0x0000
  movk x0, #0x9d40, lsl #16
  movz x1, #0x7e90
  lsl x1, x1, #8
  bl ML_MAP_HIGH
  cbz x0, 6f
  mov x19, x0
  movz x0, #0x0000
  movk x0, #0x9d40, lsl #16
  ldr x0, =0x9d400000
  mov x1, x0
  movz x2, #0x7e90
  lsl x2, x2, #8
  add x2, x1, x2
  mov x0, x19
  mov w3, #3
  mov w4, #0
  bl PMAP_MAP_BD_WCOMB
  mov x0, x19
  ldr x5, ={success_ticks}
  movz x2, #4320
  movz x7, #924
  movz x8, #1836
  madd x0, x8, x2, x0
  add x0, x0, x7, lsl #2
  mov w6, #0xFFFF
  movk w6, #0xFF00, lsl #16
  mov x7, #24
8:
  mov x8, #96
9:
  subs x8, x8, #4
  str w6, [x0, x8]
  b.ne 9b
  add x0, x0, x2
  subs x7, x7, #1
  b.ne 8b
  dsb sy
7:
  b 8f
6:
  wfe
  b 6b
8:
""".format(success_ticks=TIMEBASE * 20)
                source = source.replace('  bl callee\n', '  bl callee\n' + paint, 1)
                source = source.replace(f'  ldr x2, ={TIMEBASE * args.reset_delay}\n', f'  ldr x2, ={TIMEBASE * args.reset_delay}\n  mov x2, x5\n', 1)
            code = assemble(source, CAVES[stage], symbols, Path(tmp))
            if len(code) > cave_size(stage):
                raise SystemExit(f'Stage {stage} code is too large')
            data[file_offset(CAVES[stage]):file_offset(CAVES[stage]) + len(code)] = code
    for site, stage, _ in sites:
        struct.pack_into('<I', data, file_offset(site), branch(site, CAVES[stage]))
    if args.panic_screen:
        # Native 4 KiB kernels use different page-end padding. Select a separate
        # empty run near the entry that can hold the panic renderer.
        probe_caves = [(CAVES[stage], CAVES[stage] + cave_size(stage)) for _, stage, _ in sites]
        PANIC_CAVE = None
        best_size = 0
        branch_limit = (1 << 25) * 4
        for vmaddr, vmsize, fileoff, filesize in SEGMENTS:
            blob = data[fileoff:fileoff + filesize]
            start = None
            for offset in range(0, len(blob) + 4, 4):
                empty = offset + 4 <= len(blob) and not any(blob[offset:offset + 4])
                if empty:
                    if start is None:
                        start = offset
                    continue
                if start is not None:
                    lo, hi = vmaddr + start, vmaddr + offset
                    size = hi - lo
                    if (size > best_size and abs(PANIC_VA - lo) < branch_limit and
                            all(hi <= cave_lo or lo >= cave_hi for cave_lo, cave_hi in probe_caves)):
                        PANIC_CAVE, best_size = lo, size
                    start = None
        if PANIC_CAVE is None:
            raise SystemExit('No reachable empty padding for the panic screen')
        PANIC_CAVE_END = PANIC_CAVE + best_size
        if word(PANIC_VA) in (0, 0xFFFFFFFF) or any(data[file_offset(PANIC_CAVE):file_offset(PANIC_CAVE_END)]):
            raise SystemExit('panic() or the panic screen padding is not as expected')
        with tempfile.TemporaryDirectory() as tmp:
            code, load, entry = assemble_c(ROOT / 'scripts/xnu-panic-screen.c', PANIC_CAVE, Path(tmp), kernel_names)
            common_entry = panic_common_entry(Path(tmp), code, load)
        if load + len(code) > PANIC_CAVE_END:
            raise SystemExit(f'panic screen is {len(code):#x} bytes at {load:#x}, the padding ends at {PANIC_CAVE_END:#x}')
        if any(data[file_offset(load):file_offset(load) + len(code)]):
            raise SystemExit(f'Padding at {load:#x} is not empty')
        data[file_offset(load):file_offset(load) + len(code)] = code
        struct.pack_into('<I', data, file_offset(PANIC_VA), branch(PANIC_VA, entry))
        common = kernel_names.get('_panic_trap_to_debugger')
        if common is None or word(common) in (0, 0xFFFFFFFF):
            raise SystemExit('Common panic funnel is missing; refuse a partially covered panic screen')
        struct.pack_into('<I', data, file_offset(common), branch(common, common_entry))
        description += f', panic screen ({len(code):#x} bytes at {entry:#x}; common funnel at {common:#x})'
    args.kernel.write_bytes(data)
    print(f'patched {args.kernel.name}: stage 1 blue bar, stage 2 magenta bar, {description}')

if __name__ == '__main__':
    main()
