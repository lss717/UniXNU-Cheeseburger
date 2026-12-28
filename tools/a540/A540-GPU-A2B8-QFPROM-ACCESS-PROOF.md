# GPU-A2b.8: evidence-backed QFPROM access qualification

Status: offline audit complete. No new hardware access, image, power vote, RPM
request, clock/reset write, SMMU/PAS action, firmware load or GPU submission was
performed. The A2b.7 five-read observation remains **blocked** for promotion to
CPR4 model input until the remaining independent proofs exist.

## 1. Why A2b.8 is needed

A2b.7 proved that a default-off kernel probe completed five reads at
`0x00784000+0x1000` with `writes=0` and no kernel fault on one authorized boot.
That is useful runtime evidence, but the previous capture contract represented
permission and ownership as two caller-supplied booleans:

```text
xpu_tz_read_permission_proven
single_owner_no_race
```

Those booleans were not auditable. A2b.8 replaces them at the COM bridge and
capture validator boundary with a typed evidence bundle. Bare booleans now fail
with `access-proof-not-evidence-backed`; they can no longer promote the model.

The evidence bundle schema is `a2b8-qfprom-access-v1`. It separates four
questions:

1. **Mapping contract** - does the exact pinned XNU source implement the
   requested read-only, cache-inhibited device mapping?
2. **Runtime observation** - does the recorded A2b.7 COM evidence bind to the
   expected image and five-read zero-write execution?
3. **Permission and side effects** - is there independently reviewable evidence
   for XPU/TZ read permission and for read side-effect freedom?
4. **Ownership** - is there independently reviewable evidence that no owner or
   boot agent can race or alter the fuse page during the read?

Only when all four are satisfied may `cpr4_fuse_capture.py` set
`accepted_for_model=true` and populate `model_input`.

## 2. Pinned XNU mapping contract

The 20G81 kernel feed used by the GPU worktree is XNU `8796.141.3` at commit
`1b191cb58250d0705d8a51287127505aa4bc0789`. The following source files are pinned
by SHA-256 in `qfprom_access_proof.py` and in
`evidence/20g81-a2b8-access-proof.json`:

| Source file | SHA-256 |
|---|---|
| `iokit/IOKit/IOMapTypes.h` | `b1f69f417aba9a7bb08b39299b907da369a0d224f23a25a167809227393770c7` |
| `iokit/IOKit/IOMemoryDescriptor.h` | `56988da525cc7fff243a910f98752d2b76949c5f2d07a3bde2f8f407f6c79cf2` |
| `iokit/Kernel/IODeviceMemory.cpp` | `56024e4d728732a9d8b43b93a1715a8915099e1aa3573200e4aa85b944eff02e` |
| `iokit/Kernel/IOMemoryDescriptor.cpp` | `9963ef1a82cfe5e1bfca797c17c686c54eeea6e631ed349babfc80ac8c824379` |
| `osfmk/arm/pmap/pmap.c` | `78cdd8a97fae341dd2b757c8def4799e824f56e79ccb8d1b654f92cd6c78e375` |
| `osfmk/mach/memory_object_types.h` | `3e9fb05c03b21dad311c952b1ca4e0d5ff6931bc9602b97bec31948a1030206f` |
| `osfmk/vm/vm_map.h` | `5d168bdc917dec6bd729fae6801046f3655e08280fca67b3f4f267469e72973e` |

The manifest digest over the sorted `(path, sha256)` list is:

```text
0c1ba7643a789e34dd50e2459640a5ee3948a4e568c2092a735c544f46571c29
```

The checked source chain is:

- `IODeviceMemory::withRange()` constructs an `IOMemoryDescriptor` with
  `kIODirectionNone | kIOMemoryMapperNone` (`IODeviceMemory.cpp:35-40`).
- A2b.7 calls `memory->map(kIOMapAnywhere | kIOMapReadOnly |
  kIOMapInhibitCache)` (`CheeseburgerGpuA2B7.h:87-100`).
- `IOMemoryDescriptor::map()` forwards to `createMappingInTask(kernel_task, ...)`
  (`IOMemoryDescriptor.cpp:5675-5680`).
- `memoryReferenceMap()` starts with `prot = VM_PROT_READ`; it adds
  `VM_PROT_WRITE` only when `kIOMapReadOnly` is absent, then intersects with the
  descriptor's original protection and passes that same `prot` as both current
  and maximum protection to `vm_map_enter_mem_object()`
  (`IOMemoryDescriptor.cpp:958-962`, `1182-1191`).
- `kIOInhibitCache` maps to `{VM_WIMG_IO, MAP_MEM_IO}`
  (`IOMemoryDescriptor.cpp:358-367`); `vm_prot_to_wimg()` converts
  `MAP_MEM_IO` to `VM_WIMG_IO` (`vm_map.h:1632-1636`).
- For the non-DRAM QFPROM address, `wimg_to_pte(VM_WIMG_IO)` selects
  `CACHE_ATTRINDX_DISABLE` (`pmap.c:5651-5662`), and the kernel PTE path uses
  `ARM_PTE_AP(AP_RONA)` whenever `VM_PROT_WRITE` is absent
  (`pmap.c:5762-5771`).

This closes the **source-contract** mapping question for these exact XNU files.
It does *not* inspect the live 20G81 PTE, prove EL1/XPU/TZ hardware permission,
or prove that the hardware ignores or faults writes. The evidence bundle records
`runtime_pte_inspected=false` and does not upgrade a runtime read into a write
permit.

## 3. Runtime evidence binding

`evidence/20g81-a2b8-access-proof.json` binds the A2b.7 observation to the following hashes; `evidence/20g81-a2b8-access-verification.json` is the CLI recheck report (`source_recheck=verified`, `status=blocked`):

- image SHA-256 `e817702e9197e5e00baf177925ec4b2499a29c8048bb431e6db50f62da31c57d`;
- COM `com.txt` SHA-256 `19eb53fa08255487aec75afd57f48e2bb6a4cc3dbb51c85cd910d7e829692806`;
- compact A2b.7 evidence canonical JSON SHA-256 `f8e5c7c126dc6373d7a9b273519cffa30d7833a8eb0916f02ddc3b01b128e909` (line-ending independent);
- exactly five reads, zero writes, zero captured kernel faults.

The verifier reports:

```text
mapping_contract=verified-source-contract
runtime_observation=observed-once
permission=runtime-observed-only
ownership=unproven
status=blocked
blockers:
  xpu-tz-read-policy-proof-missing
  read-side-effect-proof-missing
  single-owner-quiescence-proof-missing
```

A scan of the pinned XNU tree for `qfprom`, `qcom,cpr4`, `0x0*784000`,
`0x0*5061000`, `cpr4-msm8998`, and `fuse_base` returned zero hits. That supports
only the statement that XNU itself does not contain another QFPROM/CPR4 driver.
It does not prove that boot firmware or TrustZone is quiescent, and it does not
prove a global single-owner property.

## 4. Evidence required to unblock promotion

The bundle accepts only reviewable basis records, not boolean assertions. Each
record has `kind`, relative `artifact`, SHA-256, `scope`, and `reviewed=true`.

To clear the remaining blockers, three independent artifacts are still needed:

1. **XPU/TZ read policy** (`kind=xpu-tz-read-policy`): an authoritative
   20G81/MSM8998 access-policy or trusted-firmware audit showing that the AP's
   EL1 mapping of `0x00784000+0x1000` is authorized. A successful read or Linux
   precedent is useful corroboration but is not substituted for the policy.
2. **Read side-effect freedom** (`kind=read-side-effect-free`): an authoritative
   hardware/integration statement or reviewed contract proving reads of rows
   39, 41, 65, 66 and 100 have no destructive or security side effect. Linux
   `readq_relaxed` and Hakios `ml_io_map` are precedents, not the required
   statement.
3. **Owner/quiescence** (`kind=firmware-quiescence` or `exclusive-owner`):
   evidence that boot firmware, TrustZone and other CPU clients cannot mutate or
   race the fuse page while the five-read probe runs. A local `OnceGate` proves
   only that this adapter runs once.

Until those artifacts are supplied and independently reviewed, the observed
`offset raw=0/0/0/0` remains an observation on one authorized boot. It must not
be promoted to `offset_voltage_fuses_present=true`, a completed CPR4
calibration, or any PM8005/MX/GX power or write authority.

## 5. Commands and offline checks

```sh
python3 tools/a540/qfprom_access_proof.py verify \
  --proof tools/a540/evidence/20g81-a2b8-access-proof.json \
  --xnu-root /path/to/pinned/xnu-tree \
  --runtime-evidence tools/a540/evidence/20g81-a2b7-on-device.json \
  --output /path/outside/git/a2b8-access-verification.json
```

The command exits `2` for a blocked proof by design and still writes the report.
The committed bundle can also be re-derived from the pinned source tree:

```sh
python3 tools/a540/qfprom_access_proof.py derive \
  --xnu-root /path/to/pinned/xnu-tree \
  --runtime-evidence tools/a540/evidence/20g81-a2b7-on-device.json \
  --output /path/outside/git/a2b8-access-proof.json
```

`cpr4_fuse_capture.py` now delegates access checks to this module. The A2b.7 COM
sequence with the committed A2b.8 bundle still yields `model_input=null`; a
legacy proof object with only booleans is rejected as
`access-proof-not-evidence-backed`.
