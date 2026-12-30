// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.39 same-boot NPA EBS capture reader. Read-only: parses the ADT slot
// filled by DarwinBoot after ExitBootServices and logs a bounded summary.
// Gated by cb-rebs=1 and silent when the slot is zero/unsealed (ordinary boot).
#pragma once

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "CheeseburgerGpuA1.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h"

namespace cheeseburger_rpm_ebs_io {

static constexpr uint8_t kNpaSha[32] = {
    0xc5,0xb1,0x54,0x9f,0xc0,0x43,0x06,0x71,0xbe,0xce,0x73,0xc5,0xd4,0xf0,0xf2,0xe0,
    0x61,0xaa,0x60,0x5f,0x7c,0x8b,0x6b,0x51,0xdb,0xdf,0xe4,0x7e,0x94,0xc7,0x3e,0xa5};
static constexpr uint8_t kGlinkSha[32] = {
    0x79,0x37,0xa8,0xbb,0xa8,0x72,0x76,0xff,0x7a,0x14,0xef,0x2f,0xaa,0x4f,0x0a,0xc9,
    0x48,0x65,0x52,0xc7,0x08,0xac,0x46,0x39,0xff,0x54,0xe1,0xcf,0xfe,0x8c,0x24,0xba};

static inline void runOnce()
{
    uint32_t enabled = 0U;
    if (PE_parse_boot_argn("cb-rebs", &enabled, sizeof(enabled)) == 0 ||
        enabled != 1U) {
        return;
    }
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (chosen == nullptr) {
        IOLog("CB-REBS no-chosen\n");
        return;
    }
    const cheeseburger_gpu_a1_io::PropertyBytes raw =
        cheeseburger_gpu_a1_io::readProperty(chosen, "unixnu,rpm-ebs-capture-v1");
    chosen->release();
    const uint32_t raw_len = raw.length > 0xffffffffU
        ? 0xffffffffU : static_cast<uint32_t>(raw.length);
    if (raw.bytes == nullptr || raw_len != RPM_EBS_CAPTURE_SIZE) {
        IOLog("CB-REBS slot len=%u\n", raw_len);
        return;
    }
    if (raw.bytes[0] != 'R' || raw.bytes[1] != 'E' ||
        raw.bytes[2] != 'B' || raw.bytes[3] != 'S') {
        // Ordinary boot: DarwinBoot left the placeholder zeroed.
        return;
    }
    RPM_EBS_HEADER h = {};
    if (!RpmEbsCaptureReadHeader(raw.bytes, &h)) {
        IOLog("CB-REBS header-invalid\n");
        return;
    }
    RPM_EBS_ASSESSMENT a = {};
    const uint32_t ok = RpmEbsCaptureAssess(
        raw.bytes, h.BootNonce, kNpaSha, kGlinkSha, &a);
    IOLog("CB-REBS hdr state=%u events=%u nonce=%08x%08x npa=%08x%08x glink=%08x%08x\n",
          unsigned(h.State), unsigned(h.EventCount),
          unsigned(h.BootNonce >> 32), unsigned(h.BootNonce & 0xffffffffU),
          unsigned(h.NpaImageBase >> 32), unsigned(h.NpaImageBase & 0xffffffffU),
          unsigned(h.GlinkImageBase >> 32), unsigned(h.GlinkImageBase & 0xffffffffU));
    IOLog("CB-REBS assess ok=%u fmt=%u sealed=%u crc=%u ident=%u complete=%u order=%u attempt=%u alloc=%u\n",
          unsigned(ok), unsigned(a.FormatValid), unsigned(a.Sealed), unsigned(a.CrcValid),
          unsigned(a.ImageIdentityValid), unsigned(a.CaptureComplete),
          unsigned(a.CallbackOrderNpaBeforeGlink), unsigned(a.SuccessAttempt),
          unsigned(a.NpaAllocationVerified));
    IOLog("CB-REBS npa pre=%u,%u,%u,%u post=%u,%u,%u,%u waiter=%u msg=%u preV=%u postV=%u ctx=%u\n",
          unsigned(a.NpaBeforeCounts[0]), unsigned(a.NpaBeforeCounts[1]),
          unsigned(a.NpaBeforeCounts[2]), unsigned(a.NpaBeforeCounts[3]),
          unsigned(a.NpaAfterCounts[0]), unsigned(a.NpaAfterCounts[1]),
          unsigned(a.NpaAfterCounts[2]), unsigned(a.NpaAfterCounts[3]),
          unsigned(a.NpaWaiterActivity), unsigned(a.NpaMessageIdNext),
          unsigned(a.NpaBeforeSnapshotValid), unsigned(a.NpaAfterSnapshotValid),
          unsigned(a.NpaContextStable));
    IOLog("CB-REBS verdict empty=%u unfinished=%u completed=%u waiter=%u blockers=%08x\n",
          unsigned(a.NpaQueuesEmptyObserved), unsigned(a.NpaUnfinishedObserved),
          unsigned(a.NpaCompletedUnretiredObserved), unsigned(a.NpaWaiterActiveObserved),
          unsigned(a.Blockers));
    for (uint32_t i = 0; i < h.EventCount && i < RPM_EBS_CAPTURE_MAX_EVENTS; i++) {
        RPM_EBS_EVENT ev = {};
        if (!RpmEbsCaptureReadEvent(raw.bytes, i, &ev)) break;
        IOLog("CB-REBS ev seq=%u att=%u stage=%u flags=%04x fail=%u c=%u,%u,%u,%u w=%u m=%u gen=%u seq2=%u\n",
              unsigned(ev.Sequence), unsigned(ev.Attempt), unsigned(ev.Stage),
              unsigned(ev.Flags), unsigned(ev.FailureReason),
              unsigned(ev.CountFirst[0]), unsigned(ev.CountFirst[1]),
              unsigned(ev.CountFirst[2]), unsigned(ev.CountFirst[3]),
              unsigned(ev.WaiterFirst), unsigned(ev.MessageIdFirst),
              unsigned(ev.AllocationGeneration), unsigned(ev.AllocationSequence));
    }
}

}  // namespace cheeseburger_rpm_ebs_io
