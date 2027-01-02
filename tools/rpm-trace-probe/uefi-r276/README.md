# R2.76 isolated debug-calibration handoff prototype

R2.76 is an offline-only AArch64 debug calibration record path. It is compiled only in a disposable R2.72 A-main DxeCore tree and remains disabled by default (`RPM_DEBUG_CALIBRATION_ENABLE=0`). It does not touch GlinkDxe, the RPM FIFO, SCM/SSR, PMIC, GPIO or the normal boot path.

## Files

- `rpm_debug_calibration_core.h`: host-testable one-shot calibration state machine.
- `rpm_debug_calibration.h`: isolated AArch64 UEFI adapter. Unexpected synchronous exceptions preserve ELR and debug state and delegate to `DefaultExceptionHandler`; only an exact expected breakpoint/watchpoint is handled.
- `patch_debug_calibration.py`: copies the canonical record header and adapter into an isolated tree, exports the already-initialised R2.72 boot nonce and inserts `RpmDebugCalibrationRun()` immediately after `RpmEbsR239EarlyInit()`.
- `run_isolated_build.sh`: Mac isolated `CLANG38/DEBUG_CLANG38` build helper using EDK2's auto thread setting (`-n 0`).

The canonical record and envelope are `drivers/DarwinBoot/DarwinBootPkg/Driver/RpmDebugCalibrationRecord.h` (416 B record, 472 B envelope, inner and outer CRC32). DarwinBoot copies it after successful EBS into the independent zero placeholder `unixnu,aarch64-debug-cal-v1` only under `cb-dbgcal=1`. XNU emits `CB-DCAL` lines only under the same token; ordinary boots stay silent.

## Offline verification

```sh
python tests/build/test_cheeseburger_rpm_r276_debug_cal.py -v
python scripts/cheeseburger_rpm_r276_debug_cal_interpret.py --record path/to/record.bin
python scripts/cheeseburger_rpm_r276_debug_cal_interpret.py --text path/to/com.txt

python scripts/cheeseburger_rpm_r276_audit.py
```

The host tests cover exact/delegated exception semantics, ELR preservation, CRC/nonce/identity checks, DarwinBoot failure envelopes, console contradictions, cross-block separation, ASan/UBSan and the actual XNU reader formatting against platform stubs.

The isolated same-path off/on builds produce 81 modules in identical order and change only DxeCore. Final artifacts from the verified build are under `img/ab-runs/r276-debug-calibration-20270102/artifacts/`. No boot image is produced here. Hardware calibration, EL1 debug authentication and restore remain unmeasured until one separately authorised RAM-only boot.

