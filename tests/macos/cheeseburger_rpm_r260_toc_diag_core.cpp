// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-side R2.60 verification for the pure TOC diagnostic helpers.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "CheeseburgerRpmTocDiag.h"
#include "CheeseburgerRpmRingCore.h"

using namespace cheeseburger_rpm_toc_diag;
namespace ring = cheeseburger_rpm_ring;

static int failures = 0;

static void check(bool condition, const char *name)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        ++failures;
    }
}

static void putEntry(uint32_t *words, uint32_t index, uint32_t id,
                     uint32_t offset, uint32_t size)
{
    words[2u + index * 3u] = id;
    words[3u + index * 3u] = offset;
    words[4u + index * 3u] = size;
}

static void initTable(uint32_t *words, uint32_t count)
{
    memset(words, 0, sizeof(uint32_t) * 64u);
    words[0] = kTocMagic;
    words[1] = count;
}

static void fillApAndTz(uint32_t *words)
{
    initTable(words, 4u);
    putEntry(words, 0u, kApTxId, 0x200u, 0x6f8u);
    putEntry(words, 1u, kApRxId, 0x900u, 0x6f8u);
    putEntry(words, 2u, kTzTxId, 0x3a00u, 0x6f8u);
    putEntry(words, 3u, kTzRxId, 0x4100u, 0x6f8u);
}

struct FakeOps {
    const uint32_t *words;
    uint32_t reads;
    uint32_t writes;
    uint32_t barriers;
    uint32_t irqs;
};

static uint32_t fakeRead32(void *context, uint32_t offset)
{
    FakeOps *ops = static_cast<FakeOps *>(context);
    ++ops->reads;
    if ((offset & 3u) != 0u || offset < cb_smem::rpmTocOffset ||
        offset >= cb_smem::rpmRamBytes) return 0u;
    const uint32_t index = (offset - cb_smem::rpmTocOffset) / 4u;
    return index < 64u ? ops->words[index] : 0u;
}

static void fakeWrite32(void *context, uint32_t, uint32_t)
{
    ++static_cast<FakeOps *>(context)->writes;
}

static void fakeBarrier(void *context)
{
    ++static_cast<FakeOps *>(context)->barriers;
}

static bool fakeNotifyIrq(void *context)
{
    ++static_cast<FakeOps *>(context)->irqs;
    return true;
}

static void testGateZeroAccess(void)
{
    uint32_t words[64] = {};
    uint32_t calls = 0u;
    const auto countRead = [&](uint32_t (&dst)[64]) {
        ++calls;
        dst[0] = kTocMagic;
    };
    check(executeOneShot(GateInput{false, false, false, false}, words, countRead) ==
              GateDecision::Disabled && calls == 0u,
          "disabled gate zero read");
    check(executeOneShot(GateInput{true, true, true, true}, words, countRead) ==
              GateDecision::Conflict && calls == 0u,
          "conflict gate zero read");
    check(executeOneShot(GateInput{true, false, true, false}, words, countRead) ==
              GateDecision::MissingCbRebs && calls == 0u,
          "missing cb-rebs gate zero read");
    check(executeOneShot(GateInput{true, true, false, false}, words, countRead) ==
              GateDecision::MissingNonce && calls == 0u,
          "missing nonce gate zero read");
    check(executeOneShot(GateInput{true, true, true, false}, words, countRead) ==
              GateDecision::Run && calls == 1u && words[0] == kTocMagic,
          "run gate exactly one read");
}

static void testLayoutClassification(void)
{
    uint32_t words[64];

    fillApAndTz(words);
    Result result = analyze(words);
    check(result.table_status == TableStatus::Ok, "present-separate status");
    check(result.decision == Decision::TzPresentSeparate, "present-separate decision");
    check(result.structural_ok && result.ap_pair_present && result.tz_pair_present,
          "present-separate flags");

    initTable(words, 2u);
    putEntry(words, 0u, kApTxId, 0x200u, 0x6f8u);
    putEntry(words, 1u, kApRxId, 0x900u, 0x6f8u);
    result = analyze(words);
    check(result.table_status == TableStatus::Ok, "tz-not-listed status");
    check(result.decision == Decision::TzNotListed, "tz-not-listed decision");

    initTable(words, 3u);
    putEntry(words, 0u, kApTxId, 0x200u, 0x6f8u);
    putEntry(words, 1u, kApRxId, 0x900u, 0x6f8u);
    putEntry(words, 2u, kTzTxId, 0x3a00u, 0x6f8u);
    result = analyze(words);
    check(result.decision == Decision::TzPartial, "tz-partial decision");

    fillApAndTz(words);
    putEntry(words, 2u, kTzTxId, 0x200u, 0x6f8u);
    result = analyze(words);
    check(result.table_status == TableStatus::Overlap, "tz-ap overlap status");
    check(result.decision == Decision::TzConflictAp, "tz-ap overlap decision");

    initTable(words, 5u);
    putEntry(words, 0u, kApTxId, 0x200u, 0x6f8u);
    putEntry(words, 1u, kApRxId, 0x900u, 0x6f8u);
    putEntry(words, 2u, 0x6d703272u, 0x1000u, 0x6f8u);
    putEntry(words, 3u, kTzTxId, 0x1000u, 0x6f8u);
    putEntry(words, 4u, kTzRxId, 0x4100u, 0x6f8u);
    result = analyze(words);
    check(result.table_status == TableStatus::Overlap, "tz-other overlap status");
    check(result.decision == Decision::TzConflictOther, "tz-other overlap decision");

    initTable(words, 5u);
    putEntry(words, 0u, kApTxId, 0x200u, 0x6f8u);
    putEntry(words, 1u, kApRxId, 0x900u, 0x6f8u);
    putEntry(words, 2u, 0x11111111u, 0x1000u, 0x6f8u);
    putEntry(words, 3u, 0x22222222u, 0x1000u, 0x6f8u);
    putEntry(words, 4u, 0x33333333u, 0x3000u, 0x6f8u);
    result = analyze(words);
    check(result.table_status == TableStatus::Overlap, "generic overlap status");
    check(result.decision == Decision::InvalidTable, "generic overlap decision");

    initTable(words, 4u);
    putEntry(words, 0u, 0u, 0x200u, 0x10u);
    putEntry(words, 1u, 0x12345678u, 0x300u, 0u);
    putEntry(words, 2u, 0x23456789u, 0x400u, 0x10u);
    putEntry(words, 3u, 0x3456789au, 0x500u, 0x10u);
    result = analyze(words);
    check(result.table_status == TableStatus::BadEntry, "bad entry status");

    initTable(words, 4u);
    putEntry(words, 0u, kApTxId, 0x201u, 0x10u);
    putEntry(words, 1u, kApRxId, 0x900u, 0x10u);
    putEntry(words, 2u, 0x12345678u, 0x300u, 0x10u);
    putEntry(words, 3u, 0x23456789u, 0x400u, 0x10u);
    result = analyze(words);
    check(result.table_status == TableStatus::Misaligned, "misaligned status");

    initTable(words, 4u);
    putEntry(words, 0u, kApTxId, 0x200u, 0x6f8u);
    putEntry(words, 1u, kApRxId, 0x900u, 0x6f8u);
    putEntry(words, 2u, 0x12345678u, 0xffffff00u, 0x200u);
    putEntry(words, 3u, 0x23456789u, 0x400u, 0x10u);
    result = analyze(words);
    check(result.table_status == TableStatus::Overflow, "overflow status");

    initTable(words, 4u);
    putEntry(words, 0u, kApTxId, 0x200u, 0x6f8u);
    putEntry(words, 1u, kApRxId, 0x900u, 0x6f8u);
    putEntry(words, 2u, 0x12345678u, 0x6ef8u, 0x10u);
    putEntry(words, 3u, 0x23456789u, 0x400u, 0x10u);
    result = analyze(words);
    check(result.table_status == TableStatus::OutOfBounds, "out-of-bounds status");

    initTable(words, 5u);
    putEntry(words, 0u, kApTxId, 0x200u, 0x10u);
    putEntry(words, 1u, kApRxId, 0x300u, 0x10u);
    putEntry(words, 2u, 0x12345678u, 0x400u, 0x10u);
    putEntry(words, 3u, 0x12345678u, 0x500u, 0x10u);
    putEntry(words, 4u, 0x23456789u, 0x600u, 0x10u);
    result = analyze(words);
    check(result.table_status == TableStatus::DuplicateId, "duplicate status");

    initTable(words, 4u);
    words[0] = 0x12345678u;
    result = analyze(words);
    check(result.table_status == TableStatus::BadMagic && result.rows == 0u,
          "bad magic status");

    initTable(words, 0u);
    result = analyze(words);
    check(result.table_status == TableStatus::BadCount && result.rows == 0u,
          "zero count status");
    initTable(words, 21u);
    result = analyze(words);
    check(result.table_status == TableStatus::BadCount && result.rows == 0u,
          "over max count status");
}

static void testSingleReadNoWriteOrIrq(void)
{
    uint32_t words[64];
    fillApAndTz(words);
    FakeOps fake = {words, 0u, 0u, 0u, 0u};
    ring::RpmRingOps ops = {&fake, fakeRead32, fakeWrite32, fakeBarrier, fakeNotifyIrq};
    uint32_t snapshot[64] = {};
    cb_smem::RpmLayout layout = {};
    const unsigned rc = ring::readDirectory(ops, snapshot, layout);
    check(rc == 0u, "readDirectory valid rc");
    check(fake.reads == 64u, "exactly 64 TOC word reads");
    check(fake.writes == 0u && fake.barriers == 0u && fake.irqs == 0u,
          "no write/barrier/irq during TOC read");
    const Result result = analyze(snapshot);
    check(result.table_status == TableStatus::Ok, "snapshot parse status");
    check(result.decision == Decision::TzPresentSeparate, "snapshot parse decision");

    FakeOps gateFake = {words, 0u, 0u, 0u, 0u};
    ring::RpmRingOps gateOps = {&gateFake, fakeRead32, fakeWrite32,
                                fakeBarrier, fakeNotifyIrq};
    uint32_t gated[64] = {};
    cb_smem::RpmLayout gatedLayout = {};
    const GateDecision skipped = executeOneShot(
        GateInput{true, true, true, true}, gated,
        [&](uint32_t (&dst)[64]) { (void)ring::readDirectory(gateOps, dst, gatedLayout); });
    check(skipped == GateDecision::Conflict, "mixed diagnostic gate conflict");
    check(gateFake.reads == 0u && gateFake.writes == 0u && gateFake.barriers == 0u &&
              gateFake.irqs == 0u,
          "mixed diagnostic gate performs zero access");
    const GateDecision allowed = executeOneShot(
        GateInput{true, true, true, false}, gated,
        [&](uint32_t (&dst)[64]) { (void)ring::readDirectory(gateOps, dst, gatedLayout); });
    check(allowed == GateDecision::Run, "valid diagnostic gate run");
    check(gateFake.reads == 64u && gateFake.writes == 0u && gateFake.barriers == 0u &&
              gateFake.irqs == 0u,
          "valid diagnostic one TOC read and no write/IRQ");
}

static void testMax20EntriesNoHardcodedTwelve(void)
{
    uint32_t words[64];
    initTable(words, 20u);
    for (uint32_t i = 0; i < 20u; ++i) {
        uint32_t id = 0x50000000u + i;
        if (i == 0u) id = kApTxId;
        if (i == 1u) id = kApRxId;
        if (i == 2u) id = kTzTxId;
        if (i == 3u) id = kTzRxId;
        putEntry(words, i, id, 0x100u + i * 0x20u, 0x10u);
    }
    const Result result = analyze(words);
    check(result.rows == 20u, "twenty rows accepted dynamically");
    check(result.table_status == TableStatus::Ok, "twenty-entry table status");
    check(result.decision == Decision::TzPresentSeparate, "twenty-entry decision");
}

int main()
{
    testGateZeroAccess();
    testLayoutClassification();
    testSingleReadNoWriteOrIrq();
    testMax20EntriesNoHardcodedTwelve();
    if (failures != 0) {
        fprintf(stderr, "R2.60 host test failed: %d\n", failures);
        return 1;
    }
    printf("PASS: R2.60 TOC diagnostic host verification\n");
    return 0;
}