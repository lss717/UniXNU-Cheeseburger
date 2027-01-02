// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.122 default-off XNU adapter for the 640-byte CLQ1 record.
//
// This adapter is intended to be called only from inside the already-reviewed
// w1RpmDescDiagPhase() gate when exact cb-rebs=1 and exact cb-rpm-desc=1 are
// both present.  It does not read the RPM FIFO, write any index, change USB
// lifecycle, or authorize a VERSION/OPEN request.  A/B come from the existing
// preallocated RHE1 handoff record; C uses the caller's two fresh TOC reads,
// two fresh AP-descriptor samples, and a read-only RX-prefix callback strictly
// between those descriptor samples.  A missing RX-prefix provider stays unknown.
#pragma once

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSData.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

#include "../CheeseburgerUsb/CheeseburgerUsb.h"
#include "../CheeseburgerUsb/native/USBConsoleBridge.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmHandoffEvidence.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h"
#include "CheeseburgerRpmLocalQuiescenceCore.h"

namespace cheeseburger_rpm_local_quiescence_io {

using namespace cheeseburger_rpm_local_quiescence;

static constexpr uint32_t kChunkBytes = 64u;
static constexpr uint32_t kChunkCount = kRecordSize / kChunkBytes;

static Record gRecord;
static bool gHandoffPrepared = false;
static bool gHandoffValid = false;
static volatile uint32_t gPreLocalState = 0u; /* 0 none, 1 running, 2 captured */
static volatile uint32_t gReportStarted = 0u;

static inline bool exactOne(const char *name)
{
  uint32_t value = 0u;
  return RpmEbsBootArgIsOne(PE_boot_args(), name) &&
         (PE_parse_boot_argn(name, &value, sizeof(value)) != 0) &&
         (value == 1u);
}

/* This intentionally requires both upstream tokens.  cb-rebs=1 alone never
   activates this reader, and cb-rpm-desc=1 alone never activates it either.
   The outer w1RpmDescDiagPhase() gate remains the authority for the full
   conflict set. */
static inline bool selected()
{
  return exactOne("cb-rebs") && exactOne("cb-rpm-desc");
}

static inline bool readHandoff(RPM_HANDOFF_EVIDENCE_VIEW &view)
{
  RPM_EBS_U8 raw[RPM_HANDOFF_EVIDENCE_SIZE] = {};
  IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
  if (chosen == nullptr) return false;
  OSData *data = OSDynamicCast(
      OSData, chosen->getProperty(RPM_HANDOFF_EVIDENCE_PROPERTY));
  bool copied = false;
  if (data != nullptr && data->getBytesNoCopy() != nullptr &&
      data->getLength() == RPM_HANDOFF_EVIDENCE_SIZE) {
    memcpy(raw, data->getBytesNoCopy(), RPM_HANDOFF_EVIDENCE_SIZE);
    copied = !AllZero(raw, RPM_HANDOFF_EVIDENCE_SIZE);
  }
  chosen->release();
  return copied && (RpmHandoffEvidenceParse(
      raw, RPM_HANDOFF_EVIDENCE_SIZE, &view) != 0);
}

/* Read existing RHE1 A/B evidence.  If it is absent, malformed, has a
   different nonce, or fails the fixed image pin check, return false before any
   C-window read so callers can emit only a skip line / UNKNOWN. */
static inline bool prepareHandoff(uint64_t expectedNonce)
{
  if (gHandoffPrepared) return gHandoffValid;
  gHandoffPrepared = true;
  gHandoffValid = false;
  if (!selected()) {
    IOLog("CB-CLQ1 skip=1 reason=gate-disabled nonce=%016llx reads=0 writes=0\n",
          static_cast<unsigned long long>(expectedNonce));
    return false;
  }
  RPM_HANDOFF_EVIDENCE_VIEW view = {};
  if (!readHandoff(view)) {
    IOLog("CB-CLQ1 skip=1 reason=handoff-missing-or-invalid nonce=%016llx reads=0 writes=0\n",
          static_cast<unsigned long long>(expectedNonce));
    return false;
  }
  if ((expectedNonce == 0u) || (view.BootNonce != expectedNonce)) {
    IOLog("CB-CLQ1 skip=1 reason=nonce-mismatch expected=%016llx handoff=%016llx reads=0 writes=0\n",
          static_cast<unsigned long long>(expectedNonce),
          static_cast<unsigned long long>(view.BootNonce));
    return false;
  }
  Init(gRecord, (uint64_t)unixnu_log_boot_id(), view.BootNonce, view.Attempt);
  if (!ApplyHandoffEvidence(gRecord, view)) {
    IOLog("CB-CLQ1 skip=1 reason=handoff-rejected fail=%u nonce=%016llx reads=0 writes=0\n",
          Load32(gRecord.Bytes + kOffFailure),
          static_cast<unsigned long long>(view.BootNonce));
    return false;
  }
  Seal(gRecord);
  gHandoffValid = true;
  return true;
}

static inline void emitChunk(uint32_t offset)
{
  static const char digits[] = "0123456789abcdef";
  char text[kChunkBytes * 2u + 1u];
  for (uint32_t i = 0u; i < kChunkBytes; ++i) {
    const uint8_t byte = gRecord.Bytes[offset + i];
    text[i * 2u] = digits[(byte >> 4u) & 0x0fu];
    text[i * 2u + 1u] = digits[byte & 0x0fu];
  }
  text[kChunkBytes * 2u] = 0;
  IOLog("CB-CLQ1 chunk off=%u len=%u hex=%s\n",
        offset, kChunkBytes, text);
}

static inline void emitSummary()
{
  View view = {};
  const bool valid = Parse(gRecord.Bytes, kRecordSize, view) != false;
  const bool zero = AllZero(gRecord.Bytes, kRecordSize);
  const uint32_t toc0 = Load32(view.TocSha);
  const uint32_t toc1 = Load32(view.TocSecondSha);
  IOLog("CB-CLQ1 hdr chosen=1 present=1 len=%u zero=%u valid=%u fail=%u flags=%08x a=%08x b=%08x c=%08x nonce=%016llx bootid=%08x attempt=%u ebsret=%u handles=%u unique=%u imgsize=%u source=%08x toc=%08x/%08x prefix=%u crc=%08x/%08x\n",
        kRecordSize, zero ? 1u : 0u, valid ? 1u : 0u,
        view.Failure, view.Flags, view.AFlags, view.BFlags, view.CFlags,
        static_cast<unsigned long long>(view.BootNonce),
        static_cast<unsigned int>(view.BootId),
        view.Attempt, view.EbsStatus, view.ProtocolHandles,
        view.UniqueInterfaces, view.GlinkImageSize, view.SourceMask,
        toc0, toc1, view.PrefixLength,
        view.StoredCrc32, view.ActualCrc32);
  if (!valid) return;
  for (uint32_t i = 0u; i < kChunkCount; ++i) {
    emitChunk(i * kChunkBytes);
  }
  IOLog("CB-CLQ1 end admission=0 r3=0 stop=0 note=local-quiescence-evidence-only\n");
}

static void reportThread(void *, wait_result_t)
{
  for (uint32_t attempt = 0u; attempt < 600u; ++attempt) {
    if (__atomic_load_n(&cheeseburger_usb_console_tx_ready,
                        __ATOMIC_ACQUIRE) != 0u) {
      emitSummary();
      break;
    }
    IOSleep(100);
  }
  thread_terminate(current_thread());
}

static inline void offerReport()
{
  uint32_t expected = 0u;
  if (!__atomic_compare_exchange_n(&gReportStarted, &expected, 1u,
                                   false, __ATOMIC_ACQ_REL,
                                   __ATOMIC_ACQUIRE)) return;
  thread_t thread = nullptr;
  if (kernel_thread_start(reportThread, nullptr, &thread) == KERN_SUCCESS) {
    thread_deallocate(thread);
  }
}

/* The caller must be inside the already-verified W1 read-only access window.
   CaptureC() invokes readToc twice and readDesc twice, and invokes readPrefix
   only between the two real descriptor samples when a non-empty, aligned,
   bounded RX queue is derived.  None of these callbacks may write a FIFO or
   advance an index.  A no-op readPrefix callback records unavailable, not an
   observed empty payload. */
template <typename ReadLocalOps, typename ReadToc, typename ReadDesc,
          typename ReadPrefix>
static inline bool capturePreLocal(
    uint64_t nonce,
    uint64_t tick,
    ReadLocalOps readLocalOps,
    ReadToc readToc,
    ReadDesc readDesc,
    ReadPrefix readPrefix)
{
  if (!prepareHandoff(nonce)) return false;
  uint32_t expected = 0u;
  if (!__atomic_compare_exchange_n(&gPreLocalState, &expected, 1u,
                                   false, __ATOMIC_ACQ_REL,
                                   __ATOMIC_ACQUIRE)) {
    return false;
  }
  CWindowInput input = {};
  input.BootNonce = Load64(gRecord.Bytes + kOffBootNonce);
  input.Attempt = Load32(gRecord.Bytes + kOffAttempt);
  input.Tick = tick;
  const bool complete = CaptureC(
      gRecord, input, readLocalOps, readToc, readDesc, readPrefix);
  __atomic_store_n(&gPreLocalState, 2u, __ATOMIC_RELEASE);
  offerReport();
  View view = {};
  const bool parsed = Parse(gRecord.Bytes, kRecordSize, view) != false;
  const uint32_t prefixObserved = parsed &&
      ((view.CFlags & kCFlagPrefixObserved) != 0u) ? 1u : 0u;
  const uint32_t derivedZero = parsed &&
      ((view.CFlags & kCFlagRxDerivedZero) != 0u) ? 1u : 0u;
  IOLog("CB-CLQ1 captured complete=%u fail=%u cflags=%08x local_ops=%u prefix=%u/%u rxderivedzero=%u\n",
        complete ? 1u : 0u,
        Load32(gRecord.Bytes + kOffFailure),
        Load32(gRecord.Bytes + kOffCFlags),
        Load32(gRecord.Bytes + kOffLocalWriteOps),
        view.PrefixLength, prefixObserved, derivedZero);
  return complete;
}

}  // namespace cheeseburger_rpm_local_quiescence_io
