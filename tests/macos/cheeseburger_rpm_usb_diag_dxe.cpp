// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.95 host regression for the shared DxeCore/DarwinBoot USB diagnostic
// state machine.  It uses ordinary allocated memory, not hardware MMIO.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "RpmUsbDiagDxe.h"

alignas(4096) static uint8_t gImage[0x13000];

static void PrepareImage(RPM_USB_DIAG_DXE_STATE &state)
{
  std::memset(gImage, 0, sizeof(gImage));
  RpmUsbDiagDxeInit(&state);
  state.Enabled = 1u;
  state.ImageSeen = 1u;
  state.ImageValid = 1u;
  state.Image.Valid = 1u;
  state.Image.Handle = 0x1234u;
  state.Image.ImageBase = reinterpret_cast<uintptr_t>(gImage);
  state.Image.ImageSize = sizeof(gImage);
  state.Image.EntryPoint = state.Image.ImageBase + 0x1158u;
  state.Image.TextRva = 0x1000u;
  state.Image.TextSize = 0x10000u;
  RpmSha256(reinterpret_cast<const RPM_SHA_U8 *>(gImage + 0x1000u),
            0x10000u, state.Image.LoadedTextSha256);
  const uint64_t events[4] = {0x1111u, 0x2222u, 0x3333u, 0x4444u};
  const uint32_t offsets[4] = {0x114b0u, 0x114b8u, 0x114c0u, 0x114f0u};
  for (unsigned i = 0; i < 4; ++i) {
    *reinterpret_cast<volatile uint64_t *>(gImage + offsets[i]) = events[i];
  }
  *reinterpret_cast<volatile uint64_t *>(gImage + 0x112d8u) = 0x10003u;
  *reinterpret_cast<volatile uint64_t *>(gImage + 0x11208u) = 0x10003u;
  *reinterpret_cast<volatile uint64_t *>(gImage + 0x112d8u + 0x88u) =
      (uint64_t(1u) << 32) | 0x10000u;
  *reinterpret_cast<volatile uint64_t *>(gImage + 0x11208u + 0x88u) =
      0x10000u;
}

int main()
{
  RPM_USB_DIAG_DXE_STATE state{};
  PrepareImage(state);
  const uint64_t base = state.Image.ImageBase;
  assert(RpmUsbDiagDxeValidateImage(&state) != 0u);
  assert(RpmUsbDiagDxeIsTargetCallback(&state, base + RPM_USB_DIAG_EBS_CALLBACK_RVA) != 0u);
  assert(RpmUsbDiagDxeIsTargetCallback(&state, base + 0x2200u) == 0u);

  RpmUsbDiagDxeCallbackEnter(&state);
  assert(state.Callback.State == RPM_USB_DIAG_CALLBACK_ENTERED);
  assert(state.Callback.EnterCount == 1u);
  assert((state.Callback.Flags & RPM_USB_DIAG_CALLBACK_FLAG_BEFORE_CAPTURED) != 0u);
  assert(state.Callback.EventBefore[0] == 0x1111u);
  *reinterpret_cast<volatile uint64_t *>(gImage + 0x114b0u) = 0u;
  *reinterpret_cast<volatile uint64_t *>(gImage + 0x114b8u) = 0u;
  *reinterpret_cast<volatile uint64_t *>(gImage + 0x114f0u) = 0u;
  RpmUsbDiagDxeCallbackReturn(&state);
  assert(state.Callback.State == RPM_USB_DIAG_CALLBACK_RETURNED);
  assert(state.Callback.ReturnCount == 1u);
  assert(state.Callback.EventAfter[0] == 0u);
  assert(state.Callback.EventAfter[2] == 0x3333u);
  assert(state.Callback.EventAfter[3] == 0u);

  RPM_USB_DIAG_PHASE phase{};
  assert(RpmUsbDiagCapturePhase(&state.Image, &phase, 0u) != 0u);
  assert(phase.State == RPM_USB_DIAG_STATE_OBSERVED);
  assert(phase.ReadCount == RPM_USB_DIAG_PHASE_READ_COUNT);
  assert(phase.EventEbs == 0u);
  assert(phase.EventStart == 0x3333u);
  assert(phase.RootRevision == 0x10003u);
  assert((phase.RootCoreMode >> 32) == 1u);
  assert((phase.RootCoreMode & 0xffffffffu) == 0x10000u);

  RPM_USB_DIAG_PHASE mapped_phase{};
  assert(RpmUsbDiagCapturePhase(&state.Image, &mapped_phase,
                                RPM_USB_DIAG_PHASE_FLAG_MAP_VALID) != 0u);
  assert((mapped_phase.Flags & RPM_USB_DIAG_PHASE_FLAG_MAP_VALID) != 0u);
  assert((mapped_phase.Flags & RPM_USB_DIAG_PHASE_FLAG_CALLBACK_OBSERVED) == 0u);

  RpmUsbDiagDxeCallbackEnter(&state);
  assert(state.Callback.State == RPM_USB_DIAG_CALLBACK_INVALID);
  assert(state.Callback.Failure == RPM_USB_DIAG_FAIL_CALLBACK_DUPLICATE);

  RpmUsbDiagDxeInvalidateImage(&state, state.Image.Handle, state.Image.ImageBase);
  assert(state.ImageValid == 0u);
  assert(RpmUsbDiagDxeValidateImage(&state) == 0u);
  assert(RpmUsbDiagDxeIsTargetCallback(&state, base + RPM_USB_DIAG_EBS_CALLBACK_RVA) == 0u);
  assert(RpmUsbDiagCapturePhase(&state.Image, &phase, 0u) == 0u);

  std::puts("PASS: R2.95 USB diagnostic DxeCore state machine (host model only)");
  return 0;
}
