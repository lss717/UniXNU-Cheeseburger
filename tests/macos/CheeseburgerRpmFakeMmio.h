// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stdint.h>
#include <string.h>
#include <vector>

#include "CheeseburgerRpmRingCore.h"

namespace cheeseburger_rpm_test {

struct FakeRpmRing {
    static constexpr uint32_t kWords = cb_smem::rpmRamBytes / 4u;
    std::vector<uint32_t> mem;
    bool irq_ok = true;
    bool fail_tx_fifo_verify = false;
    bool fail_tx_head_readback = false;
    bool fail_rx_tail_readback = false;
    uint32_t read_calls = 0u;
    uint32_t write_calls = 0u;
    uint32_t irq_calls = 0u;
    uint32_t corrupt_tx_fifo_reads = 0u;
    bool tx_head_override = false;
    uint32_t tx_head_override_value = 0u;
    bool rx_tail_override = false;
    uint32_t rx_tail_override_value = 0u;
    cb_smem::RpmLayout layout = {0x200u, 0x6f8u, 0x900u, 0x6f8u};

    FakeRpmRing() : mem(kWords, 0u) {}

    uint32_t raw(uint32_t offset) const { return mem[offset / 4u]; }
    void put(uint32_t offset, uint32_t value) { mem[offset / 4u] = value; }

    static uint32_t txDataOffset(const FakeRpmRing *self, uint32_t offset)
    {
        const uint32_t base = self->layout.tx + 8u;
        if (offset < base || offset >= base + self->layout.txBytes) return 0u;
        return offset - base;
    }

    static uint32_t read32(void *context, uint32_t offset)
    {
        FakeRpmRing *self = static_cast<FakeRpmRing *>(context);
        ++self->read_calls;
        if (offset == self->layout.tx + 4u && self->tx_head_override) {
            self->tx_head_override = false;
            return self->tx_head_override_value;
        }
        if (offset == self->layout.rx && self->rx_tail_override) {
            self->rx_tail_override = false;
            return self->rx_tail_override_value;
        }
        if (self->corrupt_tx_fifo_reads != 0u && txDataOffset(self, offset) != 0u) {
            --self->corrupt_tx_fifo_reads;
            return self->mem[offset / 4u] ^ 1u;
        }
        return self->mem[offset / 4u];
    }

    static void write32(void *context, uint32_t offset, uint32_t value)
    {
        FakeRpmRing *self = static_cast<FakeRpmRing *>(context);
        ++self->write_calls;
        const uint32_t old = self->mem[offset / 4u];
        self->mem[offset / 4u] = value;
        if (offset == self->layout.tx + 4u && self->fail_tx_head_readback) {
            self->fail_tx_head_readback = false;
            self->tx_head_override = true;
            self->tx_head_override_value = old;
        }
        if (offset == self->layout.rx && self->fail_rx_tail_readback) {
            self->fail_rx_tail_readback = false;
            self->rx_tail_override = true;
            self->rx_tail_override_value = old;
        }
        if (self->fail_tx_fifo_verify &&
            txDataOffset(self, offset) != 0u) {
            self->fail_tx_fifo_verify = false;
            self->corrupt_tx_fifo_reads = 1u;
        }
    }

    static void barrier(void *) {}
    static bool notifyIrq(void *context)
    {
        FakeRpmRing *self = static_cast<FakeRpmRing *>(context);
        ++self->irq_calls;
        return self->irq_ok;
    }

    cheeseburger_rpm_ring::RpmRingOps ops()
    {
        return {this, &FakeRpmRing::read32, &FakeRpmRing::write32,
                &FakeRpmRing::barrier, &FakeRpmRing::notifyIrq};
    }

    void writeRingWords(uint32_t fifoDataBase, uint32_t start,
                        const uint32_t *words, uint32_t word_count)
    {
        for (uint32_t i = 0u; i < word_count; ++i) {
            const uint32_t at = cheeseburger_rpm_ring::wrapOffset(
                start, i * 4u, layout.txBytes);
            put(fifoDataBase + at, words[i]);
        }
    }

    uint32_t pushRx(const uint32_t *words, uint32_t word_count)
    {
        const uint32_t tail = raw(layout.rx);
        const uint32_t head = raw(layout.rx + 4u);
        (void)tail;
        writeRingWords(layout.rx + 8u, head, words, word_count);
        const uint32_t new_head = cheeseburger_rpm_ring::wrapOffset(
            head, word_count * 4u, layout.rxBytes);
        put(layout.rx + 4u, new_head);
        return head;
    }

    bool readTxTailFrame(uint32_t *out, uint32_t capacity_words,
                         uint32_t *word_count) const
    {
        const uint32_t tail = raw(layout.tx);
        const uint32_t head = raw(layout.tx + 4u);
        const uint32_t bytes = head >= tail ? head - tail
                                            : layout.txBytes - tail + head;
        if (out == nullptr || word_count == nullptr || (bytes & 3u) != 0u ||
            bytes / 4u > capacity_words)
            return false;
        const uint32_t count = bytes / 4u;
        for (uint32_t i = 0u; i < count; ++i) {
            const uint32_t at = cheeseburger_rpm_ring::wrapOffset(
                tail, i * 4u, layout.txBytes);
            out[i] = mem[(layout.tx + 8u + at) / 4u];
        }
        *word_count = count;
        return true;
    }
};

}  // namespace cheeseburger_rpm_test