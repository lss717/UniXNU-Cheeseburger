// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.61 bounded, read-only AP descriptor observation helpers.
//
// The AP TX descriptor is at r.tx: word 0 is the RPM/peer read index and
// word 1 is the AP-owned TX write index.  The AP RX descriptor is at r.rx:
// word 0 is the AP-owned RX read index and word 1 is the RPM/peer RX write
// index.  No FIFO payload or write path is represented here.
#pragma once

#include <stdint.h>
#include "CheeseburgerRpmTocDiag.h"
#include "CheeseburgerSmemProbe.h"

namespace cheeseburger_rpm_ap_desc_diag {

constexpr uint32_t kTag = 261u;

enum ChangeBit : uint32_t {
    TxWrite = 1u << 0,
    RxRead = 1u << 1,
    TxRead = 1u << 2,
    RxWrite = 1u << 3,
    LocalOps = 1u << 4,
};

enum class ChangeClass : uint8_t {
    Invalid = 0,
    Stable = 1,
    PeerOnly = 2,
    ApOwnedWithLocalOps = 3,
    ApOwnedWithoutLocalOps = 4,
    MixedWithLocalOps = 5,
    MixedWithoutLocalOps = 6,
    LocalOpsOnly = 7,
};

struct ReadOps {
    void *context;
    uint32_t (*read32)(void *context, uint32_t offset);
};

struct Sample {
    uint32_t tx_read;
    uint32_t tx_write;
    uint32_t rx_read;
    uint32_t rx_write;
    uint32_t tx_read2;
    uint32_t tx_write2;
    uint32_t rx_read2;
    uint32_t rx_write2;
    uint32_t local_ops;
    uint32_t reads;
    bool tx_stable;
    bool rx_stable;
    bool tx_valid;
    bool rx_valid;
    bool valid;
};

struct Delta {
    bool valid;
    bool same;
    uint32_t mask;
    bool local_ops_changed;
    bool ap_owned_changed;
    bool peer_owned_changed;
    ChangeClass change_class;
};

static inline bool validIndex(uint32_t value, uint32_t bytes)
{
    return value < bytes && (value & 7u) == 0u;
}

static inline Sample readSample(const ReadOps &ops,
                                const cb_smem::RpmLayout &layout,
                                uint32_t local_ops)
{
    Sample out = {};
    out.local_ops = local_ops;
    if (ops.read32 == nullptr) return out;
    const uint32_t tx0 = ops.read32(ops.context, layout.tx);
    const uint32_t txw0 = ops.read32(ops.context, layout.tx + 4u);
    const uint32_t rx0 = ops.read32(ops.context, layout.rx);
    const uint32_t rxw0 = ops.read32(ops.context, layout.rx + 4u);
    const uint32_t tx1 = ops.read32(ops.context, layout.tx);
    const uint32_t txw1 = ops.read32(ops.context, layout.tx + 4u);
    const uint32_t rx1 = ops.read32(ops.context, layout.rx);
    const uint32_t rxw1 = ops.read32(ops.context, layout.rx + 4u);
    out.tx_read = tx0;
    out.tx_write = txw0;
    out.rx_read = rx0;
    out.rx_write = rxw0;
    out.tx_read2 = tx1;
    out.tx_write2 = txw1;
    out.rx_read2 = rx1;
    out.rx_write2 = rxw1;
    out.reads = 8u;
    out.tx_stable = tx0 == tx1 && txw0 == txw1;
    out.rx_stable = rx0 == rx1 && rxw0 == rxw1;
    out.tx_valid = out.tx_stable && cb_smem::rpmPvt1(layout) &&
                   validIndex(tx0, layout.txBytes) &&
                   validIndex(txw0, layout.txBytes);
    out.rx_valid = out.rx_stable && cb_smem::rpmPvt1(layout) &&
                   validIndex(rx0, layout.rxBytes) &&
                   validIndex(rxw0, layout.rxBytes);
    out.valid = out.tx_valid && out.rx_valid;
    return out;
}

static inline Delta compareSamples(const Sample &first, const Sample &second)
{
    Delta out = {};
    out.valid = first.valid && second.valid;
    if (!out.valid) {
        out.change_class = ChangeClass::Invalid;
        return out;
    }
    if (second.tx_write != first.tx_write) out.mask |= ChangeBit::TxWrite;
    if (second.rx_read != first.rx_read) out.mask |= ChangeBit::RxRead;
    if (second.tx_read != first.tx_read) out.mask |= ChangeBit::TxRead;
    if (second.rx_write != first.rx_write) out.mask |= ChangeBit::RxWrite;
    if (second.local_ops != first.local_ops) out.mask |= ChangeBit::LocalOps;
    out.same = out.mask == 0u;
    out.local_ops_changed = (out.mask & ChangeBit::LocalOps) != 0u;
    out.ap_owned_changed =
        (out.mask & (ChangeBit::TxWrite | ChangeBit::RxRead)) != 0u;
    out.peer_owned_changed =
        (out.mask & (ChangeBit::TxRead | ChangeBit::RxWrite)) != 0u;
    if (!out.ap_owned_changed && !out.peer_owned_changed && !out.local_ops_changed)
        out.change_class = ChangeClass::Stable;
    else if (!out.ap_owned_changed && !out.peer_owned_changed)
        out.change_class = ChangeClass::LocalOpsOnly;
    else if (!out.ap_owned_changed)
        out.change_class = ChangeClass::PeerOnly;
    else if (out.local_ops_changed)
        out.change_class = out.peer_owned_changed
            ? ChangeClass::MixedWithLocalOps
            : ChangeClass::ApOwnedWithLocalOps;
    else
        out.change_class = out.peer_owned_changed
            ? ChangeClass::MixedWithoutLocalOps
            : ChangeClass::ApOwnedWithoutLocalOps;
    return out;
}

template <typename ReadFn>
static inline cheeseburger_rpm_toc_diag::GateDecision executeSample(
    const cheeseburger_rpm_toc_diag::GateInput &input, Sample &out,
    ReadFn readFn)
{
    const cheeseburger_rpm_toc_diag::GateDecision gate =
        cheeseburger_rpm_toc_diag::evaluateGate(input);
    if (gate == cheeseburger_rpm_toc_diag::GateDecision::Run)
        out = readFn();
    return gate;
}

}  // namespace cheeseburger_rpm_ap_desc_diag
