// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerRpmRingCore.h"
#include "CheeseburgerRpmFakeMmio.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_rpm_ring;
using namespace cheeseburger_rpm_test;

static void putToc(FakeRpmRing &fake)
{
    uint32_t toc[64] = {};
    toc[0] = 0x67727430u;
    toc[1] = 2u;
    toc[2] = 0x61703272u;  // tx
    toc[3] = fake.layout.tx;
    toc[4] = fake.layout.txBytes;
    toc[5] = 0x72326170u;  // rx
    toc[6] = fake.layout.rx;
    toc[7] = fake.layout.rxBytes;
    for (uint32_t i = 0u; i < 64u; ++i)
        fake.put(cb_smem::rpmTocOffset + i * 4u, toc[i]);
}

static void putRingWords(FakeRpmRing &fake, uint32_t fifoBase,
                         uint32_t start, const uint32_t *words,
                         uint32_t count, uint32_t ringBytes)
{
    for (uint32_t i = 0u; i < count; ++i)
        fake.put(fifoBase + wrapOffset(start, i * 4u, ringBytes), words[i]);
}

int main()
{
    // The same callback boundary reads the RPM TOC and produces the exact PVT1
    // layout without dereferencing a hardware address.
    {
        FakeRpmRing fake;
        putToc(fake);
        const RpmRingOps ops = fake.ops();
        uint32_t words[64] = {};
        cb_smem::RpmLayout layout = {};
        assert(readDirectory(ops, words, layout) == 0u);
        assert(words[0] == 0x67727430u && words[1] == 2u);
        assert(cb_smem::rpmPvt1(layout));
        assert(layout.tx == 0x200u && layout.rx == 0x900u);

        const RpmQueueState q = readQueues(ops, layout);
        assert(q.tx_valid && q.rx_valid && q.stable);
        assert(q.tx_pending == 0u && q.rx_pending == 0u);
        assert(readGate(ops, layout) == 0u);
        fake.put(layout.tx + 4u, 8u);
        assert(readQueues(ops, layout).tx_pending == 8u);
        assert(readGate(ops, layout) == 2u);
    }

    // TX publication copies a complete frame across the wrap, publishes the
    // head once and performs one IRQ notification.
    {
        FakeRpmRing fake;
        const RpmRingOps ops = fake.ops();
        fake.put(fake.layout.tx, 0x6f0u);
        fake.put(fake.layout.tx + 4u, 0x6f0u);
        const uint32_t frame[6] = {
            0x00030002u, 13u, 0x5f6d7072u, 0x75716572u, 0x73747365u, 0u
        };
        const RpmTxResult r = appendTxFrame(
            ops, fake.layout, frame, sizeof(frame), 0x6f0u);
        assert(r.reason == RpmTxReason::Published);
        assert(r.legacy_code == 3u);
        assert(r.head_before == 0x6f0u && r.new_head == 0x10u);
        assert(r.head_attempted && r.head_published && r.irq_ok &&
               !r.publish_unknown);
        assert(r.irq_attempted && fake.irq_calls == 1u);
        uint32_t copied[8] = {};
        uint32_t count = 0u;
        assert(fake.readTxTailFrame(copied, 8u, &count));
        assert(count == 6u && std::memcmp(copied, frame, sizeof(frame)) == 0);
    }

    // Full, verify failure, post-publish readback failure and IRQ failure are
    // distinct outcomes.  The latter two are explicitly non-retryable.
    {
        FakeRpmRing fake;
        const RpmRingOps ops = fake.ops();
        const uint32_t frame[2] = {0x00010000u, 0u};
        fake.put(fake.layout.tx, 0u);
        fake.put(fake.layout.tx + 4u, 0x6f0u);
        RpmTxResult r = appendTxFrame(ops, fake.layout, frame, sizeof(frame));
        assert(r.reason == RpmTxReason::Full && r.legacy_code == 0u);
        assert(!r.head_attempted && fake.irq_calls == 0u);
    }
    {
        FakeRpmRing fake;
        const RpmRingOps ops = fake.ops();
        const uint32_t frame[2] = {0x00010000u, 0u};
        fake.fail_tx_fifo_verify = true;
        const RpmTxResult r =
            appendTxFrame(ops, fake.layout, frame, sizeof(frame), 0u);
        assert(r.reason == RpmTxReason::WriteVerifyFailed &&
               r.legacy_code == 1u);
        assert(!r.head_attempted && fake.raw(fake.layout.tx + 4u) == 0u);
        assert(fake.irq_calls == 0u);
    }
    {
        FakeRpmRing fake;
        const RpmRingOps ops = fake.ops();
        const uint32_t frame[2] = {0x00010000u, 0u};
        fake.fail_tx_head_readback = true;
        const RpmTxResult r =
            appendTxFrame(ops, fake.layout, frame, sizeof(frame), 0u);
        assert(r.reason == RpmTxReason::PublishReadbackFailed &&
               r.legacy_code == 2u);
        assert(r.head_attempted && !r.head_published && r.publish_unknown);
        assert(txHeadPossiblyPublished(r));
        assert(fake.irq_calls == 0u && fake.raw(fake.layout.tx + 4u) == 8u);
    }
    {
        FakeRpmRing fake;
        fake.irq_ok = false;
        const RpmRingOps ops = fake.ops();
        const uint32_t frame[2] = {0x00010000u, 0u};
        const RpmTxResult r =
            appendTxFrame(ops, fake.layout, frame, sizeof(frame), 0u);
        assert(r.reason == RpmTxReason::PublishedIrqFailed &&
               r.legacy_code == 4u);
        assert(r.head_published && r.head_attempted && !r.irq_ok);
        assert(!txPublished(r) && txHeadPossiblyPublished(r));
        assert(fake.irq_calls == 1u && fake.raw(fake.layout.tx + 4u) == 8u);
    }

    // RX owner copies the complete frame across the ring without changing the
    // tail.  Both a 24-byte open frame and the exact 272-byte maximum frame
    // wrap cleanly.
    {
        FakeRpmRing fake;
        const RpmRingOps ops = fake.ops();
        fake.put(fake.layout.rx, 0x6f0u);
        const uint32_t open[6] = {
            0x00030002u, 13u, 0x5f6d7072u, 0x75716572u, 0x73747365u, 0u
        };
        putRingWords(fake, fake.layout.rx + 8u, 0x6f0u, open, 6u,
                     fake.layout.rxBytes);
        RpmRingFrame out = {};
        assert(readFrameAt(ops, fake.layout, 0x6f0u, 24u, out) ==
               RpmFrameReadStatus::Ok);
        assert(out.bytes == 24u && out.word_count == 6u);
        assert(out.cmd == 2u && out.p1 == 3u && out.p2 == 13u);
        assert(std::memcmp(out.words, open, sizeof(open)) == 0);
        assert(fake.raw(fake.layout.rx) == 0x6f0u);

        const uint32_t start = 0x5f0u;
        std::vector<uint32_t> big(68u, 0x11111111u);
        big[0] = (3u << 16u) | 9u;
        big[1] = 0u;
        big[2] = 256u;
        big[3] = 0u;
        putRingWords(fake, fake.layout.rx + 8u, start, big.data(),
                     static_cast<uint32_t>(big.size()), fake.layout.rxBytes);
        RpmRingFrame maxFrame = {};
        assert(readFrameAt(ops, fake.layout, start, 272u, maxFrame) ==
               RpmFrameReadStatus::Ok);
        assert(maxFrame.bytes == 272u && maxFrame.word_count == 68u);
        assert(maxFrame.words[0] == big[0] && maxFrame.words[67] == big[67]);
    }

    // Invalid and oversized RX frames fail closed before a partial copy is
    // exposed; the tail remains untouched on every read error.
    {
        FakeRpmRing fake;
        const RpmRingOps ops = fake.ops();
        RpmRingFrame out = {};
        assert(readFrameAt(ops, fake.layout, 0u, 0u, out) ==
               RpmFrameReadStatus::NoFrame);
        assert(readFrameAt(ops, fake.layout, 0u, 4u, out) ==
               RpmFrameReadStatus::InvalidIndices);
        fake.put(fake.layout.rx + 8u, 0x00030009u);
        assert(readFrameAt(ops, fake.layout, 0u, 8u, out) ==
               RpmFrameReadStatus::TruncatedHeader);
        const uint32_t shortFrame[4] = {0x00030009u, 0u, 24u, 0u};
        putRingWords(fake, fake.layout.rx + 8u, 0u, shortFrame, 4u,
                     fake.layout.rxBytes);
        assert(readFrameAt(ops, fake.layout, 0u, 32u, out) ==
               RpmFrameReadStatus::TruncatedFrame);
        const uint32_t tooLarge[4] = {0x00030009u, 0u, 300u, 0u};
        putRingWords(fake, fake.layout.rx + 8u, 0u, tooLarge, 4u,
                     fake.layout.rxBytes);
        assert(readFrameAt(ops, fake.layout, 0u, 320u, out) ==
               RpmFrameReadStatus::FrameTooLarge);
    }

    // Tail commit is a single checked write; wrap, stale tail and uncertain
    // readback are distinct and the uncertain case is marked for stop/retry
    // prohibition by the caller.
    {
        FakeRpmRing fake;
        const RpmRingOps ops = fake.ops();
        fake.put(fake.layout.rx, 0x6f0u);
        const RpmRxCommitResult r = commitRxTail(
            ops, fake.layout, 0x6f0u, 24u);
        assert(r.status == RpmRxCommitStatus::Committed);
        assert(r.new_tail == 0x10u && fake.raw(fake.layout.rx) == 0x10u);

        fake.put(fake.layout.rx, 0x18u);
        const RpmRxCommitResult stale = commitRxTail(
            ops, fake.layout, 0x10u, 24u);
        assert(stale.status == RpmRxCommitStatus::StaleTail);
        assert(fake.raw(fake.layout.rx) == 0x18u);

        fake.put(fake.layout.rx, 0u);
        fake.fail_rx_tail_readback = true;
        const RpmRxCommitResult unknown = commitRxTail(
            ops, fake.layout, 0u, 24u);
        assert(unknown.status == RpmRxCommitStatus::ReadbackFailed);
        assert(unknown.tail_attempted && unknown.tail_unknown);
        assert(fake.raw(fake.layout.rx) == 24u);
    }

    std::puts("PASS: GPU-A2b.21 RPM ring boundary regressions");
    return 0;
}