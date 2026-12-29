// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-side, non-production adapter between the B3e Bluetooth transaction
// model and RpmSharedEntry's explicit v0 policy boundary.  It never adds a
// second owner, never changes the MX-only RpmSharedEntry::submit() policy,
// and is not included by NativeCheeseburgerInput.cpp or the shipping build.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerRpmSharedEntryCore.h"
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#endif
extern "C" {
#include "../../drivers/Bluetooth/wcn_bt_power.h"
}
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

namespace wcn_bt_rpm_shared_adapter {

namespace rpmshared = cheeseburger_rpm_shared_entry;
namespace rpmv0 = cheeseburger_rpm_v0;

constexpr uint32_t kMaxB3eRequestWords = 24u;

static inline bool isAllowedB3eKey(uint32_t key)
{
    return key == WCN_BT_B3D_KEY_SWEN || key == WCN_BT_B3D_KEY_UV ||
           key == WCN_BT_B3D_KEY_MA || key == WCN_BT_B3D_KEY_SSMD ||
           key == WCN_BT_B3D_KEY_LSMD || key == WCN_BT_B3D_KEY_PCMD ||
           key == WCN_BT_B3D_KEY_BOBM || key == WCN_BT_B3D_KEY_PCV1 ||
           key == WCN_BT_B3D_KEY_PCCB;
}

static inline bool isB3eResource(uint32_t type, uint32_t id)
{
    for (unsigned r = 0u; r < WCN_BT_B3D_RESOURCE_COUNT; ++r) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(r);
        if (desc != nullptr && desc->resource_type == type &&
            desc->resource_id == id)
            return true;
    }
    return false;
}

// Strict structural + B3e resource/key allowlist for the explicit policy
// boundary.  It intentionally does not authorize MX/GPU/Wi-Fi traffic and
// does not replace isValidOwnerMxRequest() in the production submit path.
static inline bool validateB3eRequest(const uint32_t *words,
                                      uint32_t word_count)
{
    if (words == nullptr || word_count < 14u ||
        word_count > kMaxB3eRequestWords ||
        words[0] != rpmv0::kTxDataHeader0 || words[1] != 0u ||
        words[3] != 0u || words[4] != rpmv0::kRequestMagic ||
        !rpmv0::isValidWireMessageId(words[6]) || words[7] > 1u ||
        !isB3eResource(words[8], words[9]))
        return false;
    const uint32_t data_len = words[10];
    if (data_len == 0u || (data_len % 12u) != 0u ||
        data_len / 12u > WCN_BT_B3E_MAX_KVP ||
        words[2] != data_len + rpmv0::kRpmHeaderBytes ||
        words[5] != data_len + rpmv0::kRequestOverheadBytes)
        return false;
    const uint32_t msg_size = words[2];
    const uint32_t payload = msg_size + rpmv0::kGlkPrefixBytes;
    const uint32_t frame_bytes =
        (payload + rpmv0::kFifoAlignmentBytes - 1u) &
        ~(rpmv0::kFifoAlignmentBytes - 1u);
    if (frame_bytes / 4u != word_count)
        return false;
    uint32_t at = 11u;
    for (uint32_t i = 0u; i < data_len / 12u; ++i) {
        if (at + 3u > word_count || !isAllowedB3eKey(words[at]) ||
            words[at + 1u] != 4u)
            return false;
        at += 3u;
    }
    for (; at < word_count; ++at) {
        if (words[at] != 0u)
            return false;
    }
    return true;
}

// Encode one B3e transaction using the shared v0 encoder.  The wire id is
// allocated/claimed by RpmSharedEntry from its session-wide high-water mark.
static inline uint32_t encodeB3eRequest(const struct wcn_bt_b3e_txn &txn,
                                        uint32_t wire_message_id,
                                        uint32_t *out,
                                        uint32_t out_capacity_words)
{
    if (out == nullptr || txn.kvp_count == 0u ||
        txn.kvp_count > WCN_BT_B3E_MAX_KVP ||
        !rpmv0::isValidWireMessageId(wire_message_id))
        return 0u;
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(txn.resource);
    if (desc == nullptr)
        return 0u;
    rpmv0::RpmV0Kvp kvps[WCN_BT_B3E_MAX_KVP] = {};
    for (uint32_t i = 0u; i < txn.kvp_count; ++i) {
        if (!isAllowedB3eKey(txn.kvp[i].key))
            return 0u;
        kvps[i].key = txn.kvp[i].key;
        kvps[i].value = txn.kvp[i].value;
        kvps[i].nbytes = 4u;
    }
    const rpmv0::RpmV0Request request = {
        desc->resource_type, desc->resource_id, txn.set, wire_message_id,
        kvps, txn.kvp_count
    };
    return rpmv0::buildRpmV0GlinkRequest(request, out, out_capacity_words);
}

using PublishedFn = bool (*)(void *context, rpmshared::RpmSharedEntry &entry,
                             const struct wcn_bt_b3e_txn &txn,
                             uint32_t wire_message_id);
using WaitAckFn = bool (*)(void *context, rpmshared::RpmSharedEntry &entry,
                           const struct wcn_bt_b3e_txn &txn,
                           uint32_t wire_message_id,
                           struct wcn_bt_b3e_delivery *delivery);

struct AdapterHooks {
    void *context = nullptr;
    PublishedFn published = nullptr;
    WaitAckFn wait_ack = nullptr;
};

class HostAdapter final {
public:
    HostAdapter(rpmshared::RpmSharedEntry &entry,
                rpmshared::RpmConsumer consumer,
                AdapterHooks hooks)
        : entry_(&entry), consumer_(consumer), hooks_(hooks)
    {
    }

    static int submitCallback(void *context,
                              const struct wcn_bt_b3e_txn *txn,
                              struct wcn_bt_b3e_delivery *delivery)
    {
        HostAdapter *self = static_cast<HostAdapter *>(context);
        if (self == nullptr)
            return -1;
        return self->submit(txn, delivery);
    }

    int submit(const struct wcn_bt_b3e_txn *txn,
               struct wcn_bt_b3e_delivery *delivery)
    {
        if (entry_ == nullptr || txn == nullptr || delivery == nullptr)
            return -1;
        memset(delivery, 0, sizeof(*delivery));
        delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
        if (!entry_->open()) {
            delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
            return 0;
        }
        if (txn->owner_session != entry_->sessionGeneration() ||
            txn->owner_generation != entry_->sessionBindingEpoch()) {
            // A stale B3e caller is refused before any write and gets no
            // false ACK identity.
            delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
            return 0;
        }
        if (txn->buffered_sleep) {
            if (txn->ack_required)
                return -1;
            // Sleep coalescing is local to the owner and has no wire id.
            delivery->status = WCN_BT_B3E_DELIVERY_BUFFERED_SLEEP;
            return 0;
        }
        const uint32_t wire_id = entry_->nextWireMessageId();
        if (!rpmv0::isValidWireMessageId(wire_id)) {
            delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
            return 0;
        }
        uint32_t frame[kMaxB3eRequestWords] = {};
        const uint32_t bytes = encodeB3eRequest(
            *txn, wire_id, frame, kMaxB3eRequestWords);
        if (bytes == 0u) {
            delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
            return 0;
        }
        const rpmv0::RpmV0WaitMode mode =
            txn->ack_required ? rpmv0::RpmV0WaitMode::WaitAck
                              : rpmv0::RpmV0WaitMode::NoWait;
        if (!entry_->submitV0WithPolicy(consumer_, frame, bytes / 4u, mode,
                                        &validateB3eRequest)) {
            const rpmshared::RpmSharedBlocker blocker =
                entry_->lastBlocker();
            if (blocker == rpmshared::RpmSharedBlocker::RequestInvalid ||
                blocker == rpmshared::RpmSharedBlocker::NotOpen ||
                blocker == rpmshared::RpmSharedBlocker::ConsumerInvalid ||
                blocker == rpmshared::RpmSharedBlocker::ConsumerPending ||
                blocker == rpmshared::RpmSharedBlocker::WireLedgerFull ||
                blocker == rpmshared::RpmSharedBlocker::Stopped) {
                delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
                return 0;
            }
            delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
            return -1;
        }
        if (hooks_.published != nullptr &&
            !hooks_.published(hooks_.context, *entry_, *txn, wire_id)) {
            // The frame may already be on the wire; caller must not treat this
            // as a definite failure or retry the same id.
            delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
            return -1;
        }
        if (mode == rpmv0::RpmV0WaitMode::NoWait) {
            // Local publish success is the entire NoWait contract.
            delivery->status = WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK;
            return 0;
        }
        if (hooks_.wait_ack == nullptr ||
            !hooks_.wait_ack(hooks_.context, *entry_, *txn, wire_id,
                             delivery)) {
            delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
            return -1;
        }
        if (delivery->status == WCN_BT_B3E_DELIVERY_ACKED) {
            delivery->owner_session = entry_->sessionGeneration();
            delivery->owner_generation = entry_->sessionBindingEpoch();
            delivery->request_id = txn->request_id;
        }
        return 0;
    }

private:
    rpmshared::RpmSharedEntry *entry_ = nullptr;
    rpmshared::RpmConsumer consumer_ = rpmshared::RpmConsumer::None;
    AdapterHooks hooks_ = {};
};

}  // namespace wcn_bt_rpm_shared_adapter