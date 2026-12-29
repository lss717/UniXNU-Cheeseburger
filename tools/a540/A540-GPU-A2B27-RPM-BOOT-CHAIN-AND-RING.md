# GPU-A2b.27: RPM observation delivery chain and same-ring ownership

Status: offline code/audit/compile verification only.  No boot image was built
or entered, no device was touched, no RPM/PMIC/voltage/clock/reset/Wi-Fi/Data
operation was performed, and neither global handoff gate was opened.

## 1. The A2b.26 capture was not on the real cheeseburger path

The actual chain is:

1. `devices/cheeseburger/board.toml` selects `payload.loader = "firmware"` and
   provides no entry `dtb` or payload `[[driver]]`.
2. `scripts/unixnu/payload.py:376` only emits a `DarwinBoot.efi` payload driver
   when the loader is not `firmware`.  On cheeseburger, DarwinBoot is in the
   firmware FD.
3. `UniXNULibrary/Inject.c:631` returns early when `Entry->Dtb == NULL`, so the
   A2b26 `CaptureRpmBootObservation()` call was never reached.
4. `UniXNULibrary/Boot.c:147` sets `Request.DeviceTree = Fdt` (NULL here), while
   `DarwinBoot.c:1059` explicitly rejects a non-null `Request->DeviceTree`.
5. DarwinBoot constructs `kernel.macho.adt` beside the kernel path, reads it
   (`DarwinBoot.c:1106-1108`), parses it with `AdtNode`, and copies it into the
   kernel window.  That `.adt` file is generated offline by
   `scripts/unixnu/payload.py` / `devicetree.py`.

Therefore the A2b26 code in the UniXNU application could never deliver the
observation, and the `gFdtTableGuid` FDT was not the tree given to XNU for this
loader.  The old image is concrete evidence: the A2b23 `payload-adt.bin`
(sha256 `53f2ad84…`) and `payload.img` contain no
`unixnu,rpm-boot-observation-v1` property and no `CB-GA2B26` marker.

## 2. Corrected handoff point

A2b27 removes `CaptureRpmBootObservation` from `UniXNULibrary/Inject.c`.
The actual paths are now:

- `devices/cheeseburger/board.toml` adds a 184-byte all-zero placeholder in
  `[adt.chosen.bytes]` named `unixnu,rpm-boot-observation-v1`.
- `DarwinBoot`'s `AdtNode` accepts exactly one such property under `/chosen`,
  requires length 184 and an all-zero initial value, and rejects duplicate,
  misplaced, short, long or non-zero values as a compromised tree.
- `RpmObservationGate` accepts capture only for the exact combination
  `cb-gpu-a2b26=1` plus `w1=0`, with no sibling GPU probe argument and no
  duplicate or alternate form.  With the gate off, DarwinBoot performs no
  observation `GetMemoryMap`, writes nothing, and emits no RPM-observation log.
- If enabled, `WriteRpmObservation` runs only after the final `GetMemoryMap`
  and before `ExitBootServices` in the retry loop.  It records descriptors that
  overlap the active `0x778000+0x7000` msgram, encodes the same 184-byte LE
  record with CRC32, and writes it into the final copied ADT.  If the
  placeholder is absent or the record cannot be written, the experiment fails
  closed (no synthetic owner proof; XNU sees missing/invalid data).
- XNU still checks magic, version, exact size, CRC, counts, target and descriptor
  coverage.  It never maps RPM MMIO and never opens the queue.

This is still only a same-boot **memory-map observation**.  It does not prove
who last wrote the TX/RX indices or that another AP-side writer is absent.

## 3. Active PVT1 ring geometry and FIFO ranges

The PVT1 vendor DTB and LineageOS 9932c9e3 agree on the active RPM native
transport:

- `qcom,glink-rpm-native-xprt` node `qcom,glink-smem-native-xprt-rpm@778000`
  - `reg-names = "msgram", "irq-reg-base"`
  - `reg = <0x778000 0x7000>, <0x17911008 0x4>`
  - `interrupts = <0 0xa8 1>`, `qcom,irq-mask = <1>`
- `qcom,smem@86000000` has `aux-mem1 = <0x778000 0x7000>`.

XBL's static UEFI memory map line reserves `0x778000 + 0x8000`.  The last
`0x1000` (`0x77f000..0x780000`) is outside the active PVT1 `msgram` resource and
outside the TOC.  It must not be used as the active FIFO window.

LineageOS `glink_smem_native_xprt.c` fixes:

- `RPM_TOC_ID = 0x67727430`, `RPM_TX_FIFO_ID = 0x61703272`,
  `RPM_RX_FIFO_ID = 0x72326170`, `RPM_TOC_SIZE = 256`
- TOC is read at `msgram + resource_size(msgram_r) - 256`, i.e. offset `0x6f00`
- TOC FIFO descriptor offsets point to the 8-byte `read_index`/`write_index`
  descriptor (`einfo->tx_fifo = tx_ch_desc + 1`); the TOC `size` is data-FIFO
  capacity and does not include those 8 bytes (so `0x6f8` occupies `0x700`)

The accepted A2b23 COM confirms on-device `CB-WV ... magic=67727430 count=12
tx=200/6f8 rx=900/6f8`, matching `CheeseburgerSmemProbe.h`:

| object | active offset | range |
| --- | ---: | ---: |
| TOC | `0x6f00` | `0x6f00..0x7000` |
| TX descriptor | `0x200` | `0x200..0x208` |
| TX data FIFO | `0x208` | `0x208..0x900` (`0x6f8` bytes) |
| RX descriptor | `0x900` | `0x900..0x908` |
| RX data FIFO | `0x908` | `0x908..0x1000` (`0x6f8` bytes) |

AP-side writers in the Linux driver target exactly the same two index words the
XNU W1 code targets:

- `tx_ch_desc->write_index`: **`0x778204`** (`r.tx + 4`)
- `rx_ch_desc->read_index`: **`0x778900`** (`r.rx`)

The peer-maintained words are `0x778200` (TX read index) and `0x778904`
(RX write index).  A competing AP-side client is only established if evidence
shows it acts on this same pair (or the TOC/TX/RX memory), not merely because
another binary contains the string `rpm_requests`.

## 4. Ownership conclusion

- TZ's `rpm`/`rpm_requests` references are real code references but do not prove
  it uses the same `tx=0x200/rx=0x900` FIFO pair or writes `0x778204`/
  `0x778900`.
- XBL's `0x8000` map coverage, UEFI descriptor coverage, and historical ACKs
  do not identify an AP-side index writer.
- `predecessor_handoff_proven = false`: no explicit release/quiescence record
  for the same AP index pair exists.
- `firmware_global_exclusion_proven = false`: no complete writer enumeration or
  protocol-level single-owner grant for `0x778204`/`0x778900` exists.

The next experiment must distinguish two cases that this observation cannot:

1. **Same-ring competitor**: another AP-side agent (predecessor/TZ) writes
   `0x778204` or `0x778900` (or the same TOC/FIFO memory) during the same boot.
2. **No same-ring competitor**: only XNU writes those two indices; any TZ
   `rpm_requests` path resolves to a different FIFO/transport or is dormant.

Distinguishing them requires writer-identity evidence (hardware/XPU access
trace, secure-world owner query, or an explicit release grant).  An index
snapshot alone cannot identify who changed an index, and memory-map coverage
alone cannot advance the gates.  Therefore no repeated snapshot image or
on-device run is justified by this round.

## 5. Reproducible artifacts

- `tools/a540/a2b27_rpm_boot_chain_audit.py`
- `tools/a540/evidence/20g81-a2b27-rpm-boot-chain-audit.json`
- `drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h`
- `drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c`
- `drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h`
- `tests/macos/cheeseburger_rpm_observation_core.cpp`
- `tests/a540/test_cheeseburger_gpu_a2b27.py`

## 6. Build and artifact checks

Mac independent GPU worktree at `bcf9c0aa` (the runtime code matches
`5d8156a3`):

- `scripts/build-cheeseburger-input.py` passed the arm64 iOS `-Werror` build
  and all host core tests; archive SHA-256
  `156036eb34cba76b443b58318696a08bb31f838d978d71f7500678dab8666d63`.
- `./unixnu build package` passed; `UniXNU.efi` SHA-256
  `697b9c9c082730852240275f305bd66ecbf9c9f08a18073e12c2c5bce90e50e6`, and it
  no longer contains the removed `CaptureRpmBootObservation` path.
- The default `./unixnu build firmware` attempt hit a pre-existing patch
  mismatch in feed `edk2-msm8998-186b2512` at
  `DefaultExceptionHandler.c:188` (not a source change in this round).  The
  verified fallback `./unixnu build firmware --uefi
  out/feeds/edk2-msm8998-563bfa6d` passed; produced `MSM8998PKG_UEFI.fd`
  SHA-256 `87f90866b536e126fe838a65854febfb25859af519a0337b3e2370ff8838deb6`
  and `DarwinBoot.efi` SHA-256
  `fa155a478f4e924229b911b1ff69c8e4a27b3c652ae4eb035882dd32f4a7cf93`.
  `DarwinBoot.efi` contains `unixnu,rpm-boot-observation-v1` and
  `cb-gpu-a2b26=1`.
- No boot image was packed and no device was contacted.  The A2b23 image
  remains the last actual image; it predates this capture and still has an ADT
  without the placeholder/property.
