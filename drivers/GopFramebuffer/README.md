# GopFramebuffer

UEFI GOP framebuffer and MobileFramebuffer integration.

CPU and GPU scanout are supported. With `vsync=<Hz>`, a work-loop timer sends the MobileFramebuffer vsync message to the compositor.

Swaps carry one full-screen surface: 8-bit BGRA, plain or in the one-plane compressed spelling, or half-float RGBA. With `dpu-scanout=2` the display pipes fetch an 8-bit surface themselves. A half-float surface cannot be fetched: the GPU client converts it into the scanout memory (`fb-gpu=1`), or the CPU does when no client takes it. `fb-half=2` reads half-float values as already encoded. A render server that takes the device for a virtual machine presents half float. `native_legacy_formats` counts the swaps of each format, the swaps refused for their format and the frames on each path.

Direct display keeps the first successful GPU fence snapshot for each swap. Busy or unavailable queries retry after 200 microseconds. Reaching 250 milliseconds records a slow wait; the current frame stays on screen until the target completes or the display family cancels the swap. Cancellation clears the pending fence timer and snapshot.

Run the fence-wait regression check with `python3 Test/check-fence-wait.py`. It compiles the display's fence-wait and cancellation methods against a simulated GPU with AddressSanitizer and UndefinedBehaviorSanitizer.

On macOS the first accepted swap hands the panel over: the kernel's progress meter is stopped, then its console is paused. The meter is the bar the kernel draws low on the screen from the moment it takes the display; left running, its timer keeps drawing into the boot framebuffer for about 24 minutes, and a blank frame in that time (the display asleep) shows the pieces drawn after it. `sysctl kern.progressmeterenable` reads 0 once the compositor has the panel. Run the check with `python3 Test/check-console-handoff.py`.

Build and interface details: [documentation](https://unixnu.com/drivers/gop-framebuffer). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).

## Cheeseburger legacy CPU observations

The board-specific Cheeseburger legacy display path keeps large diagnostic text
and painted patterns off by default. Its only overlay is a compact top-left
block containing three rows of 2x glyph text (720x112 pixels) so the live
status remains legible in photographs without restoring the old full-page
diagnostic overlay:

- `HB` heartbeat seconds, `XF` transfer calls/successes and `FR` the sampled
  frame/retirement association;
- `S`/`D` non-black percentages from a 32x32 grid of the source and copied
  destination, `C` frame-to-frame sampled-content change counts and `U` status
  bits (`1` source sampled, `2` destination sampled, `4` blank frame, `8`
  source unavailable, `16` destination unavailable);
- `P` submitting PID plus the first eight name bytes and `M` MobileGestaltHelper
  exit count / raw `rv` / reason namespace / reason code.

The rotating stack pages keep fixed backboardd, SpringBoard and lsd TIDs across
samples. SpringBoard and lsd prefer the owner and waiter TIDs from the latest
recorded unfair-lock wait when both slots are free, and the `U0` page displays
the waiter, operation, owner, lock address and elapsed time. The backboardd
continuation page shows frames 8-15 of the first tracked worker.

The twenty-four-page rotation also retains raw `F0` frame counters and `M0`
memory/RamBlock state, and adds:

- `C0`: topology label masks (`CL E/P`), online CPU masks from each CPU's
  `cpu_running` state, scheduler-available and machine logical counts, active
  cluster counts, and actual managed/excluded page counts.
- `J0`: jetsam kill-attempt count, successful-victim count and dropped samples,
  with the first and latest successful victim's PID, eight-character name,
  cause, footprint and elapsed time.
- `I0`: per-core secondary-CPU step values, PSCI return codes, failure mask and
  the mask of cores that have taken SGI 0.
- `D0`: swap prepare and submit call/status counters, the last submit ID,
  validation calls/accepted/reason, retirement calls, `kickSwapQueue` calls and
  ready/activate failures, the queue-presence mask (`Q` bit 0 current, bit 1
  ready head, bit 2 pending head), and the 60 Hz timer tick / vsync notify
  counts. `@` is the last submit second, `N` the last nonblack sample second,
  `A` the last accepted second, `F`/`FB`/`L` the first surface, first blank and
  last surface seconds on the launchd-relative clock.
- `D1`: state-request call/status, display-zero and power-zero request counts,
  the latest request flags as `RQ` (skipDisplay, display, skipPower, power,
  suppressApply), live scheduling/power state before and after the latest
  request, logical PM calls/status, external-gate and user-client calls, and
  `RF` = `getRefreshAttributes` call/fixed-call/last-return counters.
- `T0`: SpringBoard (`SB`) and backboardd (`BB`) lifecycle summaries: PID,
  attempts/successes/exits, alive flag, first-success/last-exit seconds, and the
  last exit namespace/code.
- `T1`: Setup (`SU`) and runningboardd (`RB`) in the same lifecycle format.
  The 20G81 executable names were verified from the OS volume as `Setup`,
  `runningboardd`, `SpringBoard`, and `backboardd`.
- `E0`: rolling stdout/stderr tails captured from `backboardd` (`BB`), `SpringBoard`
  (`SB`) and `Setup` (`SU`); each row shows the last printable 33/43/43
  characters, with `none` when no write was observed.

A blank-state request (updated and disabled masks equal over an opaque black
background, no surface, matching display dimensions, zero options and no extra
surfaces) is presented as a solid black full frame even when its two rectangles
are zero. Partial-rectangle surface swaps remain rejected with reason 3.

`NativeLegacyRequest.h` samples before the CPU copy and the destination after a
successful copy, before any diagnostic paint. It uses each buffer's real stride
and four-byte pixel layout and omits the reserved overlay rectangle. The
sampling helper keeps a 64-bit FNV-1a digest for change counting without a
large stack frame. `NativeLegacyDisplayCheeseburger.cpp` gates sampling with the
in-flight transfer counter and a diagnostic draw epoch, so an overlapping
heartbeat marks the destination sample unavailable instead of contaminating it.
`Test/request-state.c` covers the sampler's grid, stride, exclusion, format and
failure cases.

## Frame diagnostics

`gpu-trace=1` records display arrival, fence and latch in the kernel GPU ring. Repeated pending display queries are coalesced. See [GPU frame diagnostics](https://unixnu.com/porting/gpu-diagnostics) for fields and decoding.

Display traces obtain physical addresses from prepared direct-display slots. Validation records use address zero until a slot is mapped; the flip record supplies the mapped address. Observers do not prepare memory or query unwired descriptors.

The macOS display attributes, the timing and color elements and the hot plug state follow the display driver of [macOS-DroidVM](https://github.com/Droid-VM/macOS-DroidVM), the DroidVM port booted with UniXNU.
