// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-side R2.61 bounded AP descriptor diagnostic verification.
#include <stdint.h>
#include <stdio.h>

#include "CheeseburgerRpmApDescDiag.h"
#include "CheeseburgerRpmTocDiag.h"

using namespace cheeseburger_rpm_ap_desc_diag;
using namespace cheeseburger_rpm_toc_diag;

static int failures = 0;

static void check(bool condition, const char *name)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        ++failures;
    }
}

struct FakeRead {
    uint32_t tx_read;
    uint32_t tx_write;
    uint32_t rx_read;
    uint32_t rx_write;
    uint32_t reads;
    uint32_t wrong;
    bool unstable_tx_write;
    uint32_t tx_write_reads;
};

static uint32_t fakeRead32(void *context, uint32_t offset)
{
    FakeRead *f = static_cast<FakeRead *>(context);
    ++f->reads;
    switch (offset) {
    case 0x200u:
        return f->tx_read;
    case 0x204u:
        ++f->tx_write_reads;
        if (f->unstable_tx_write && f->tx_write_reads > 1u)
            return f->tx_write + 8u;
        return f->tx_write;
    case 0x900u:
        return f->rx_read;
    case 0x904u:
        return f->rx_write;
    default:
        ++f->wrong;
        return 0xffffffffu;
    }
}

static Sample sampleOf(const FakeRead &f, uint32_t local_ops)
{
    cb_smem::RpmLayout layout = {0x200u, 0x6f8u, 0x900u, 0x6f8u};
    ReadOps ops = {const_cast<FakeRead *>(&f), fakeRead32};
    return readSample(ops, layout, local_ops);
}

static void testGateAndReadCount(void)
{
    FakeRead f = {0u, 0x18u, 0u, 0u, 0u, 0u, false, 0u};
    Sample sample = {};
    uint32_t calls = 0u;
    const GateDecision disabled = executeSample(
        GateInput{false, false, false, false}, sample,
        [&]() -> Sample { ++calls; return sampleOf(f, 0u); });
    check(disabled == GateDecision::Disabled && calls == 0u,
          "disabled gate zero access");
    const GateDecision conflict = executeSample(
        GateInput{true, true, true, true}, sample,
        [&]() -> Sample { ++calls; return sampleOf(f, 0u); });
    check(conflict == GateDecision::Conflict && calls == 0u,
          "conflict gate zero access");
    const GateDecision missing_rebs = executeSample(
        GateInput{true, false, true, false}, sample,
        [&]() -> Sample { ++calls; return sampleOf(f, 0u); });
    check(missing_rebs == GateDecision::MissingCbRebs && calls == 0u,
          "missing cb-rebs gate zero access");
    const GateDecision missing_nonce = executeSample(
        GateInput{true, true, false, false}, sample,
        [&]() -> Sample { ++calls; return sampleOf(f, 0u); });
    check(missing_nonce == GateDecision::MissingNonce && calls == 0u,
          "missing nonce gate zero access");
    const GateDecision run = executeSample(
        GateInput{true, true, true, false}, sample,
        [&]() -> Sample { ++calls; return sampleOf(f, 0u); });
    check(run == GateDecision::Run && calls == 1u, "run gate one sample");
    check(sample.valid && sample.reads == 8u && f.reads == 8u,
          "descriptor read exactly eight words");
    check(f.wrong == 0u, "descriptor offset whitelist");
}

static void testUnstableAndBounds(void)
{
    FakeRead unstable = {0u, 0x18u, 0u, 0u, 0u, 0u, true, 0u};
    Sample s = sampleOf(unstable, 0u);
    check(!s.valid && !s.tx_stable && s.tx_valid == false,
          "unstable descriptor rejected");
    check(s.tx_write == 0x18u && s.tx_write2 == 0x20u,
          "unstable raw values retained");

    FakeRead bad = {0x6f8u, 0u, 0u, 0u, 0u, 0u, false, 0u};
    s = sampleOf(bad, 0u);
    check(!s.valid && !s.tx_valid, "out-of-range descriptor rejected");

    FakeRead misaligned = {0x4u, 0u, 0u, 0u, 0u, 0u, false, 0u};
    s = sampleOf(misaligned, 0u);
    check(!s.valid && !s.tx_valid, "misaligned descriptor rejected");
}

static void testComparisons(void)
{
    FakeRead base = {0u, 0x18u, 0u, 0u, 0u, 0u, false, 0u};
    Sample first = sampleOf(base, 0u);

    FakeRead stable = base;
    Delta d = compareSamples(first, sampleOf(stable, 0u));
    check(d.valid && d.same && d.change_class == ChangeClass::Stable,
          "stable comparison");

    FakeRead peer = base;
    peer.tx_read = 0x20u;
    peer.rx_write = 0x20u;
    d = compareSamples(first, sampleOf(peer, 0u));
    check(d.valid && d.mask == (ChangeBit::TxRead | ChangeBit::RxWrite) &&
              d.change_class == ChangeClass::PeerOnly,
          "peer-only comparison");

    FakeRead local = base;
    local.tx_write = 0x20u;
    d = compareSamples(first, sampleOf(local, 1u));
    check(d.valid && d.mask == (ChangeBit::TxWrite | ChangeBit::LocalOps) &&
              d.change_class == ChangeClass::ApOwnedWithLocalOps,
          "AP owned change with local operation count");

    d = compareSamples(first, sampleOf(local, 0u));
    check(d.valid && d.mask == ChangeBit::TxWrite &&
              d.change_class == ChangeClass::ApOwnedWithoutLocalOps,
          "AP owned change without local operation count");

    FakeRead rxr = base;
    rxr.rx_read = 0x20u;
    d = compareSamples(first, sampleOf(rxr, 0u));
    check(d.valid && d.mask == ChangeBit::RxRead &&
              d.change_class == ChangeClass::ApOwnedWithoutLocalOps,
          "RX read change classified as AP owned");

    FakeRead ops = base;
    d = compareSamples(first, sampleOf(ops, 2u));
    check(d.valid && d.mask == ChangeBit::LocalOps &&
              d.change_class == ChangeClass::LocalOpsOnly,
          "local operation count only");

    FakeRead unstable = {0u, 0x18u, 0u, 0u, 0u, 0u, true, 0u};
    d = compareSamples(first, sampleOf(unstable, 0u));
    check(!d.valid && d.change_class == ChangeClass::Invalid,
          "invalid comparison rejected");
}

int main()
{
    testGateAndReadCount();
    testUnstableAndBounds();
    testComparisons();
    if (failures != 0) {
        fprintf(stderr, "R2.61 host test failed: %d\n", failures);
        return 1;
    }
    printf("PASS: R2.61 AP descriptor diagnostic host verification\n");
    return 0;
}
