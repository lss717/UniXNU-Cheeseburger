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
#include "../../drivers/Bluetooth/wcn_bt_shared_rails.h"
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

// Shared-rail protection is the default for HostAdapter.  The only unprotected
// mode is an explicit test-control mode used by historical frame-order
// comparisons; protected code must never silently omit the shared model.
enum class SharedRailPolicy : uint8_t {
    Required = 0,
    TestControlUnprotected = 1
};

enum class B3ePowerOp : uint8_t {
    Acquire = 0,
    Release = 1,
};

// Provenance of a host-supplied B3e cell observation.  Only the independent
// owner runtime cell readback is eligible to confirm a pending cell; the
// other values exist so callers/tests cannot accidentally treat local cache,
// a rail aggregate, or a late protocol reply as that evidence.  This adapter
// never performs a hardware read itself.
enum class BtReadbackSource : uint8_t {
    OwnerRuntimeCell = 0,
    LocalCache = 1,
    OtherConsumerAggregate = 2,
    LateReply = 3,
};

// The warm B3e capture shape used by this host adapter: one Release emits
// eight persistent NoWait requests plus two sequential WaitAck requests; one
// Acquire emits ten sequential WaitAck requests and may roll back through the
// OFF sequence on a definite failure.  A sequence reservation includes one
// WaitAck temporary slot as well as the OFF/rollback persistent NoWait peak.
static inline uint32_t plannedPeakExtraSlots(const B3ePowerOp *ops,
                                             uint32_t op_count)
{
    constexpr uint32_t kReleasePersistentNoWait = 8u;
    constexpr uint32_t kAcquireRollbackPersistentNoWait = 8u;
    uint32_t persistent = 0u;
    uint32_t peak = 0u;
    if (ops == nullptr)
        return 0u;
    for (uint32_t i = 0u; i < op_count; ++i) {
        if (ops[i] == B3ePowerOp::Release) {
            persistent += kReleasePersistentNoWait;
            if (persistent > peak) peak = persistent;
        } else if (ops[i] == B3ePowerOp::Acquire) {
            // Normal ON needs one temporary WaitAck slot while preserving
            // existing NoWait entries; a definite failure can roll back via
            // the OFF sequence and add up to eight more unretired NoWait
            // entries before stopping.
            const uint32_t normal_peak = persistent + 1u;
            const uint32_t rollback_peak =
                persistent + kAcquireRollbackPersistentNoWait;
            if (normal_peak > peak) peak = normal_peak;
            if (rollback_peak > peak) peak = rollback_peak;
        }
    }
    return peak;
}

class HostAdapter final {
public:
    HostAdapter(rpmshared::RpmSharedEntry &entry,
                rpmshared::RpmConsumer consumer,
                AdapterHooks hooks,
                wcn_shared_rail_model *shared_rails = nullptr,
                SharedRailPolicy shared_policy = SharedRailPolicy::Required)
        : entry_(&entry), consumer_(consumer), hooks_(hooks),
          shared_rails_(shared_rails), shared_policy_(shared_policy)
    {
    }

    void setSharedRails(wcn_shared_rail_model *shared_rails,
                        SharedRailPolicy shared_policy =
                            SharedRailPolicy::Required)
    {
        shared_rails_ = shared_rails;
        shared_policy_ = shared_policy;
        last_shared_ = {};
    }

    SharedRailPolicy sharedPolicy() const { return shared_policy_; }

    const wcn_shared_bt_check &lastSharedBlocker() const
    {
        return last_shared_;
    }

    wcn_shared_rail_model *sharedRails() const { return shared_rails_; }

    // Synchronize only the Bluetooth slot of one active rail from B3e cells
    // that are already explicitly confirmed for this owner/session/generation.
    // The shared-rail struct cannot represent partial field knowledge, so an
    // ON result requires the state-defining fields to be confirmed; an OFF
    // result requires every pending active cell on this rail to be resolved.
    // No other consumer slot is ever changed.  MODE is intentionally not a
    // shared-rail input (the aggregate model stores enable/voltage/load only).
    int syncConfirmedBtActiveRail(
        const struct wcn_bt_b3e_model &model, unsigned resource) const
    {
        if (entry_ == nullptr || shared_rails_ == nullptr || !entry_->open())
            return WCN_BT_B3E_ERR_UNKNOWN_STATE;
        if (model.owner_session == 0u ||
            model.owner_session != entry_->sessionGeneration())
            return WCN_BT_B3E_ERR_SESSION;
        if (model.owner_generation == 0u ||
            model.owner_generation != entry_->sessionBindingEpoch())
            return WCN_BT_B3E_ERR_GENERATION;
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        if (desc == nullptr)
            return WCN_BT_B3E_ERR_ARG;

        uint64_t active_cells = 0u;
        for (unsigned field = 0u; field < WCN_BT_B3D_FIELD_COUNT; ++field) {
            active_cells |= wcn_bt_b3e_cell_bit(
                resource, WCN_BT_B3D_SET_ACTIVE, field);
        }
        if (model.unknown_mask & active_cells)
            return WCN_BT_B3E_ERR_UNKNOWN_STATE;
        if (model.unconfirmed_mask & active_cells)
            return WCN_BT_B3E_ERR_UNCONFIRMED;

        const uint8_t confirmed =
            model.confirmed_mask[resource][WCN_BT_B3D_SET_ACTIVE];
        if (!(confirmed & WCN_BT_B3D_MASK_ENABLE) ||
            !model.current[resource][WCN_BT_B3D_SET_ACTIVE]
                          [WCN_BT_B3D_FIELD_ENABLE].known)
            return WCN_BT_B3E_ERR_UNCONFIRMED;
        const uint32_t enable =
            model.current[resource][WCN_BT_B3D_SET_ACTIVE]
                         [WCN_BT_B3D_FIELD_ENABLE].wire;
        if (enable > 1u)
            return WCN_BT_B3E_ERR_INVALID;
        if (enable == 0u) {
            return wcn_shared_set_bt(shared_rails_, resource,
                                     WCN_SHARED_RAIL_OFF, 0u, 0u) == 0 ?
                WCN_BT_B3E_OK : WCN_BT_B3E_ERR_INVALID;
        }

        uint32_t voltage_uv = 0u;
        if (desc->supported_mask & WCN_BT_B3D_MASK_VOLTAGE) {
            if (!(confirmed & WCN_BT_B3D_MASK_VOLTAGE) ||
                !model.current[resource][WCN_BT_B3D_SET_ACTIVE]
                              [WCN_BT_B3D_FIELD_VOLTAGE].known)
                return WCN_BT_B3E_ERR_UNCONFIRMED;
            voltage_uv = model.current[resource][WCN_BT_B3D_SET_ACTIVE]
                                       [WCN_BT_B3D_FIELD_VOLTAGE].wire;
        }
        uint32_t load_ua = 0u;
        if ((desc->supported_mask & WCN_BT_B3D_MASK_CURRENT) &&
            desc->bt_has_load) {
            if (!(confirmed & WCN_BT_B3D_MASK_CURRENT) ||
                !model.current[resource][WCN_BT_B3D_SET_ACTIVE]
                              [WCN_BT_B3D_FIELD_CURRENT].known)
                return WCN_BT_B3E_ERR_UNCONFIRMED;
            const uint32_t current_ma =
                model.current[resource][WCN_BT_B3D_SET_ACTIVE]
                             [WCN_BT_B3D_FIELD_CURRENT].wire;
            if (current_ma > 0x1fffu)
                return WCN_BT_B3E_ERR_INVALID;
            load_ua = current_ma * 1000u;
        }
        return wcn_shared_set_bt(shared_rails_, resource,
                                 WCN_SHARED_RAIL_ON, voltage_uv,
                                 load_ua) == 0 ?
            WCN_BT_B3E_OK : WCN_BT_B3E_ERR_INVALID;
    }

    // Apply one explicit readback observation through the existing B3e
    // confirm_cell() gate, then opportunistically synchronize the matching
    // active rail slot when all evidence for that rail is sufficient.  A
    // partial readback may confirm its own cell while leaving shared_synced
    // false and the shared BT slot UNKNOWN.  Sleep observations never update
    // the active shared slot.  The caller supplies the simulated/real owner
    // observation; this host adapter does not manufacture one.
    int applyBtReadback(
        struct wcn_bt_b3e_model &model, unsigned resource, unsigned set,
        unsigned field, uint32_t observed_wire, uint32_t observed_session,
        uint32_t observed_generation, uint64_t observed_after_request_id,
        BtReadbackSource source, bool *shared_synced = nullptr) const
    {
        if (shared_synced != nullptr)
            *shared_synced = false;
        if (entry_ == nullptr || shared_rails_ == nullptr || !entry_->open())
            return WCN_BT_B3E_ERR_UNKNOWN_STATE;
        if (model.owner_session == 0u ||
            model.owner_session != entry_->sessionGeneration())
            return WCN_BT_B3E_ERR_SESSION;
        if (model.owner_generation == 0u ||
            model.owner_generation != entry_->sessionBindingEpoch())
            return WCN_BT_B3E_ERR_GENERATION;
        if (observed_session != entry_->sessionGeneration())
            return WCN_BT_B3E_ERR_SESSION;
        if (observed_generation != entry_->sessionBindingEpoch())
            return WCN_BT_B3E_ERR_GENERATION;

        unsigned core_source = WCN_BT_B3E_OBS_UNKNOWN;
        if (source == BtReadbackSource::OwnerRuntimeCell) {
            core_source = WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK;
        } else if (source == BtReadbackSource::LocalCache) {
            core_source = WCN_BT_B3E_OBS_LOCAL_CACHE;
        }
        const int rc = wcn_bt_power_b3e_confirm_cell(
            &model, resource, set, field, observed_wire, observed_session,
            observed_generation, observed_after_request_id, core_source);
        if (rc != WCN_BT_B3E_OK || set != WCN_BT_B3D_SET_ACTIVE)
            return rc;

        const int sync_rc = syncConfirmedBtActiveRail(model, resource);
        if (shared_synced != nullptr)
            *shared_synced = sync_rc == WCN_BT_B3E_OK;
        return WCN_BT_B3E_OK;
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

    bool reserveSequence(const B3ePowerOp *ops, uint32_t op_count,
                         uint32_t other_consumer_headroom)
    {
        if (entry_ == nullptr || reservation_token_ != 0u)
            return false;
        if (shared_rails_ == nullptr &&
            shared_policy_ != SharedRailPolicy::TestControlUnprotected) {
            last_shared_ = {};
            last_shared_.blocker = WCN_SHARED_BLOCK_MODEL_MISSING;
            return false;
        }
        const uint32_t slots = plannedPeakExtraSlots(ops, op_count);
        if (slots == 0u)
            return false;
        // Shared consumer admission happens before reserveWireGroup so a
        // refused sequence leaks no reservation, wire id, TX or IRQ.
        if (!sharedSequenceAllowed(ops, op_count))
            return false;
        uint32_t token = 0u;
        if (!entry_->reserveWireGroup(consumer_, slots, other_consumer_headroom,
                                      &token))
            return false;
        reservation_token_ = token;
        reservation_slots_ = slots;
        return true;
    }

    bool releaseSequence()
    {
        if (entry_ == nullptr || reservation_token_ == 0u)
            return false;
        const bool released = entry_->releaseWireGroup(consumer_, reservation_token_);
        reservation_token_ = 0u;
        reservation_slots_ = 0u;
        return released;
    }

    uint32_t reservationToken() const { return reservation_token_; }
    uint32_t reservationSlots() const { return reservation_slots_; }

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
        if (shared_rails_ == nullptr &&
            shared_policy_ != SharedRailPolicy::TestControlUnprotected) {
            last_shared_ = {};
            last_shared_.blocker = WCN_SHARED_BLOCK_MODEL_MISSING;
            delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
            return 0;
        }
        if (shared_rails_ != nullptr) {
            wcn_shared_bt_check check;
            if (wcn_shared_check_bt_txn(shared_rails_, txn, &check) != 0) {
                last_shared_ = check;
                delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
                return 0;
            }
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
                                        &validateB3eRequest,
                                        reservation_token_)) {
            const rpmshared::RpmSharedBlocker blocker =
                entry_->lastBlocker();
            if (blocker == rpmshared::RpmSharedBlocker::RequestInvalid ||
                blocker == rpmshared::RpmSharedBlocker::NotOpen ||
                blocker == rpmshared::RpmSharedBlocker::ConsumerInvalid ||
                blocker == rpmshared::RpmSharedBlocker::ConsumerPending ||
                blocker == rpmshared::RpmSharedBlocker::WireLedgerFull ||
                blocker == rpmshared::RpmSharedBlocker::ReservationInvalid ||
                blocker == rpmshared::RpmSharedBlocker::Stopped) {
                delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
                return 0;
            }
            if (shared_rails_ != nullptr)
                (void)wcn_shared_apply_bt_txn(shared_rails_, txn, 0);
            delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
            return -1;
        }
        const bool wait_ack_mode =
            mode == rpmv0::RpmV0WaitMode::WaitAck;
        if (wait_ack_mode) {
            if (!ownerMatchesTxn(*txn) || !entry_->hasPending() ||
                entry_->pendingMessageId() != wire_id ||
                entry_->pendingConsumer() != consumer_) {
                markSharedUncertain(txn);
                delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
                return -1;
            }
        }
        if (hooks_.published != nullptr &&
            !hooks_.published(hooks_.context, *entry_, *txn, wire_id)) {
            // The frame may already be on the wire; caller must not treat this
            // as a definite failure or retry the same id.
            markSharedUncertain(txn);
            delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
            return -1;
        }
        if (!ownerMatchesTxn(*txn)) {
            markSharedUncertain(txn);
            delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
            return -1;
        }
        if (mode == rpmv0::RpmV0WaitMode::NoWait) {
            // Local publish success is the entire NoWait contract.  It is not
            // a confirmed remote state; shared-rail model records UNKNOWN,
            // never a synthetic OFF.
            markSharedUncertain(txn);
            delivery->status = WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK;
            return 0;
        }
        if (!entry_->hasPending() || entry_->pendingMessageId() != wire_id ||
            entry_->pendingConsumer() != consumer_) {
            markSharedUncertain(txn);
            delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
            return -1;
        }
        if (hooks_.wait_ack == nullptr ||
            !hooks_.wait_ack(hooks_.context, *entry_, *txn, wire_id,
                             delivery)) {
            markSharedUncertain(txn);
            delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
            return -1;
        }
        if (delivery->status == WCN_BT_B3E_DELIVERY_ACKED) {
            // Commit shared-rail state only after the actual pending wire id,
            // consumer and the original session/binding are still consistent
            // and the reply was consumed.  A changed owner or stale/fake ACK
            // must remain UNKNOWN and must not update the shared model.
            if (!ownerMatchesTxn(*txn) || entry_->hasPending() ||
                entry_->replyReady() || !deliveryOwnerMatches(*txn, *delivery)) {
                markSharedUncertain(txn);
                delivery->owner_session = 0u;
                delivery->owner_generation = 0u;
                delivery->request_id = 0u;
                delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
                return -1;
            }
            if (shared_rails_ != nullptr)
                (void)wcn_shared_apply_bt_txn(shared_rails_, txn, 1);
            delivery->owner_session = txn->owner_session;
            delivery->owner_generation = txn->owner_generation;
            delivery->request_id = txn->request_id;
        } else if (delivery->status != WCN_BT_B3E_DELIVERY_FAILED) {
            markSharedUncertain(txn);
        }
        return 0;
    }

private:
    bool ownerMatchesTxn(const struct wcn_bt_b3e_txn &txn) const
    {
        return entry_ != nullptr &&
               entry_->sessionGeneration() == txn.owner_session &&
               entry_->sessionBindingEpoch() == txn.owner_generation;
    }

    static bool deliveryOwnerMatches(const struct wcn_bt_b3e_txn &txn,
                                     const struct wcn_bt_b3e_delivery &delivery)
    {
        return (delivery.owner_session == 0u ||
                delivery.owner_session == txn.owner_session) &&
               (delivery.owner_generation == 0u ||
                delivery.owner_generation == txn.owner_generation) &&
               (delivery.request_id == 0u ||
                delivery.request_id == txn.request_id);
    }

    void markSharedUncertain(const struct wcn_bt_b3e_txn *txn)
    {
        if (shared_rails_ != nullptr && txn != nullptr)
            (void)wcn_shared_apply_bt_txn(shared_rails_, txn, 0);
    }

    bool sharedSequenceAllowed(const B3ePowerOp *ops, uint32_t op_count)
    {
        if (shared_rails_ == nullptr) {
            if (shared_policy_ == SharedRailPolicy::TestControlUnprotected)
                return true;
            last_shared_ = {};
            last_shared_.blocker = WCN_SHARED_BLOCK_MODEL_MISSING;
            return false;
        }
        if (ops == nullptr || op_count == 0u) {
            last_shared_ = {};
            last_shared_.blocker = WCN_SHARED_BLOCK_RESOURCE_INVALID;
            return false;
        }
        for (uint32_t i = 0u; i < op_count; ++i) {
            for (unsigned resource = 0u;
                 resource < WCN_BT_B3D_RESOURCE_COUNT; ++resource) {
                wcn_shared_bt_check check;
                int rc = (ops[i] == B3ePowerOp::Acquire)
                             ? wcn_shared_check_bt_acquire(
                                   shared_rails_, resource, &check)
                             : wcn_shared_check_bt_release(
                                   shared_rails_, resource, &check);
                if (rc != 0) {
                    last_shared_ = check;
                    return false;
                }
            }
        }
        last_shared_ = {};
        last_shared_.allowed = 1u;
        return true;
    }

    rpmshared::RpmSharedEntry *entry_ = nullptr;
    rpmshared::RpmConsumer consumer_ = rpmshared::RpmConsumer::None;
    AdapterHooks hooks_ = {};
    wcn_shared_rail_model *shared_rails_ = nullptr;
    SharedRailPolicy shared_policy_ = SharedRailPolicy::Required;
    wcn_shared_bt_check last_shared_ = {};
    uint32_t reservation_token_ = 0u;
    uint32_t reservation_slots_ = 0u;
};

}  // namespace wcn_bt_rpm_shared_adapter