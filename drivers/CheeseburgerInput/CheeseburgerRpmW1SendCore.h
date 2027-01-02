// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.25 restricted W1 diagnostic send entry.
//
// This is deliberately NOT a generic RPM raw-send API and does not route W1
// through the production RpmSharedEntry submission path or its resource
// submission gate.  It accepts only the exact 14-word legacy W1 probe requests already
// emitted by NativeCheeseburgerInput.cpp, validates the frame before any
// registration or I/O, binds the existing W1 session, rechecks the owner role
// and identity, and classifies the actual RpmTxResult with the shared ring
// helpers txPublished()/txHeadPossiblyPublished().
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmSessionSlot.h"
#include "CheeseburgerRpmW1CorrelationCore.h"

namespace cheeseburger_rpm_w1 {

constexpr uint32_t kRpmW1ProbeFrameBytes = 56u;  // exactly 14 words
constexpr uint32_t kRpmW1ProbeRequestWords = 14u;
constexpr uint32_t kRpmW1GlkHeader0 = 0x00010009u;  // lcid=1, TX_DATA_CMD=9
constexpr uint32_t kRpmW1GlkMsgSize = 40u;
constexpr uint32_t kRpmW1RequestMagic = 0x00716572u;
constexpr uint32_t kRpmW1RequestLen = 32u;
constexpr uint32_t kRpmW1DataLen = 12u;
constexpr uint32_t kRpmW1KvpBytes = 4u;

// Exact legacy W1 probe request shapes present in NativeCheeseburgerInput.cpp.
// The table is the allowlist: a structurally valid v0 request outside these
// rows is refused before registration or ring I/O.
struct RpmW1ProbeSpec {
    uint32_t message_id;
    uint32_t state;
    uint32_t resource_type;
    uint32_t resource_id;
    uint32_t key;
    uint32_t value;
};

static inline const RpmW1ProbeSpec *w1ProbeSpecTable(uint32_t *count_out)
{
    static const RpmW1ProbeSpec kSpecs[] = {
        // w1RpmRequest: type zzzz, key lvlv, value 0 (probe 19).
        {1u, 0u, 0x7a7a7a7au, 0u, 0x6c766c76u, 0u},
        // w1RpmVote first CX: rwcx id0 lvlv=384.
        {1u, 0u, 0x78637772u, 0u, 0x6c766c76u, 384u},
        // w1RpmVote MX: rwmx id0 lvlv=384.
        {2u, 0u, 0x786d7772u, 0u, 0x6c766c76u, 384u},
        // w1RpmSwen: rwcx ma=100, rwcx swen=1, rwmx swen=1.
        {3u, 0u, 0x78637772u, 0u, 0x0000616du, 100u},
        {4u, 0u, 0x78637772u, 0u, 0x6e657773u, 1u},
        {5u, 0u, 0x786d7772u, 0u, 0x6e657773u, 1u},
        // w1MssProxyClockVotes: clk0 xo/qdss active/sleep.
        {6u, 0u, 0x306b6c63u, 0u, 0x62616e45u, 1u},
        {7u, 1u, 0x306b6c63u, 0u, 0x62616e45u, 1u},
        {8u, 0u, 0x306b6c63u, 1u, 0x54415453u, 2147484u},
        {9u, 1u, 0x306b6c63u, 1u, 0x54415453u, 2147484u},
    };
    if (count_out != nullptr) {
        *count_out = static_cast<uint32_t>(
            sizeof(kSpecs) / sizeof(kSpecs[0]));
    }
    return kSpecs;
}

enum class RpmW1FrameReject : uint8_t {
    Ok = 0,
    NullFrame,
    WrongByteLength,
    WrongGlkHeader,
    WrongRpmHeader,
    MessageIdMismatch,
    UnsupportedProbe,
};

static inline const char *rpmW1FrameRejectName(RpmW1FrameReject reject)
{
    switch (reject) {
    case RpmW1FrameReject::Ok: return "ok";
    case RpmW1FrameReject::NullFrame: return "null-frame";
    case RpmW1FrameReject::WrongByteLength: return "wrong-byte-length";
    case RpmW1FrameReject::WrongGlkHeader: return "wrong-glk-header";
    case RpmW1FrameReject::WrongRpmHeader: return "wrong-rpm-header";
    case RpmW1FrameReject::MessageIdMismatch: return "message-id-mismatch";
    case RpmW1FrameReject::UnsupportedProbe: return "unsupported-probe";
    default: return "invalid";
    }
}

enum class RpmW1SendOutcome : uint8_t {
    Published = 0,
    Unpublished,
    PossiblyPublished,
    PublishedUncorrelated,
    Rejected,
    RoleConflict,
    BindingChanged,
    SessionBindFailed,
    CorrelatorRejected,
};

static inline const char *rpmW1SendOutcomeName(RpmW1SendOutcome outcome)
{
    switch (outcome) {
    case RpmW1SendOutcome::Published: return "published";
    case RpmW1SendOutcome::Unpublished: return "unpublished";
    case RpmW1SendOutcome::PossiblyPublished: return "possibly-published";
    case RpmW1SendOutcome::PublishedUncorrelated:
        return "published-uncorrelated";
    case RpmW1SendOutcome::Rejected: return "rejected";
    case RpmW1SendOutcome::RoleConflict: return "role-conflict";
    case RpmW1SendOutcome::BindingChanged: return "binding-changed";
    case RpmW1SendOutcome::SessionBindFailed: return "session-bind-failed";
    case RpmW1SendOutcome::CorrelatorRejected:
        return "correlator-rejected";
    default: return "invalid";
    }
}

struct RpmW1SendResult {
    RpmW1SendOutcome outcome;
    RpmW1FrameReject frame_status;
    RpmW1CorrelationStatus correlation_status;
    cheeseburger_rpm_ring::RpmTxResult tx;
    uint64_t local_request_id;
    uint32_t ledger_key;
    bool request_registered;
    bool frame_published;
    bool possible_publish;
    bool binding_changed;
};

// Validate the exact 14-word frame emitted by the current W1 probes.  This is
// intentionally stricter than the shared v0 decoder: it binds the request
// message id to the actual frame bytes and rejects any shape not already used
// by NativeCheeseburgerInput.cpp before the correlator is touched.
static inline RpmW1FrameReject validateW1RequestFrame(
    const uint32_t *words, uint32_t bytes, uint32_t expected_message_id)
{
    if (words == nullptr)
        return RpmW1FrameReject::NullFrame;
    if (bytes != kRpmW1ProbeFrameBytes)
        return RpmW1FrameReject::WrongByteLength;
    if (words[0] != kRpmW1GlkHeader0 || words[1] != 0u ||
        words[2] != kRpmW1GlkMsgSize || words[3] != 0u)
        return RpmW1FrameReject::WrongGlkHeader;
    if (words[4] != kRpmW1RequestMagic ||
        words[5] != kRpmW1RequestLen || words[7] > 1u ||
        words[10] != kRpmW1DataLen || words[12] != kRpmW1KvpBytes)
        return RpmW1FrameReject::WrongRpmHeader;
    const uint32_t message_id = words[6];
    if (!isLegacyW1WireMessageId(message_id) ||
        message_id != expected_message_id)
        return RpmW1FrameReject::MessageIdMismatch;
    uint32_t count = 0u;
    const RpmW1ProbeSpec *specs = w1ProbeSpecTable(&count);
    for (uint32_t i = 0u; i < count; ++i) {
        const RpmW1ProbeSpec &spec = specs[i];
        if (spec.message_id == message_id &&
            spec.state == words[7] &&
            spec.resource_type == words[8] &&
            spec.resource_id == words[9] &&
            spec.key == words[11] &&
            spec.value == words[13])
            return RpmW1FrameReject::Ok;
    }
    return RpmW1FrameReject::UnsupportedProbe;
}

static inline bool w1LegacySlotValid(
    const cheeseburger_rpm_session::RpmSessionSlot &slot)
{
    return slot.validFor(
        cheeseburger_rpm_session::RpmSessionRole::W1Diagnostic);
}

static inline bool w1SessionIsW1(
    const cheeseburger_rpm_owner_session::RpmOwnerSessionCore &session)
{
    return session.bound() &&
           session.role() ==
               cheeseburger_rpm_owner_session::RpmSessionRole::W1Diagnostic;
}

static inline RpmW1OwnerIdentity w1BoundIdentity(
    const cheeseburger_rpm_session::RpmSessionSlot &slot,
    const cheeseburger_rpm_owner_session::RpmOwnerSessionCore &session)
{
    RpmW1OwnerIdentity identity = {};
    identity.role = w1LegacySlotValid(slot)
                        ? cheeseburger_rpm_session::RpmSessionRole::W1Diagnostic
                        : cheeseburger_rpm_session::RpmSessionRole::None;
    identity.session = slot.ownerGeneration();
    identity.owner_generation = session.ownerGeneration();
    identity.binding_epoch = session.bindingEpoch();
    return identity;
}

// Restricted W1 diagnostic data send entry.  The caller supplies only the
// existing single slot/session/correlator and an IoContext whose ops preserve
// the existing W1 write/IRQ role gate.  The function:
//   1. validates the exact legacy frame (message id bound to the bytes);
//   2. requires the legacy W1Diagnostic slot before any bind/registration/I/O;
//   3. binds only through the existing RpmDiagnosticSessionScope;
//   4. rechecks role/session identity after bind and immediately before send;
//   5. sends through the existing session.sendFrame and classifies the actual
//      RpmTxResult via txPublished()/txHeadPossiblyPublished();
//   6. updates the single RpmW1RequestCorrelator state.  A publish/correlation
//      failure remains unresolved and can never be reported as safe to retry.
template <typename IoContext>
static inline RpmW1SendResult sendW1ProbeRequest(
    RpmW1RequestCorrelator &correlator,
    cheeseburger_rpm_session::RpmSessionSlot &slot,
    cheeseburger_rpm_owner_session::RpmOwnerSessionCore &session,
    const IoContext &io,
    const cb_smem::RpmLayout &layout,
    cheeseburger_rpm_owner_session::RpmRingOps (*make_ops)(IoContext *),
    uint32_t expected_message_id,
    const uint32_t *words, uint32_t bytes)
{
    RpmW1SendResult out = {};
    out.outcome = RpmW1SendOutcome::Rejected;
    out.frame_status = validateW1RequestFrame(words, bytes,
                                              expected_message_id);
    if (out.frame_status != RpmW1FrameReject::Ok)
        return out;

    // Legacy W1 only: an exclusive W1 grant or the Production role is not
    // allowed to use this restricted entry.  Reject before bind or begin.
    if (!w1LegacySlotValid(slot)) {
        out.outcome = RpmW1SendOutcome::RoleConflict;
        out.correlation_status = RpmW1CorrelationStatus::RoleConflict;
        return out;
    }

    cheeseburger_rpm_owner_session::RpmDiagnosticSessionScope<IoContext>
        scope(session, io, layout, make_ops);
    if (!scope.ok()) {
        out.outcome = RpmW1SendOutcome::SessionBindFailed;
        out.correlation_status = RpmW1CorrelationStatus::InvalidOwnerIdentity;
        return out;
    }
    if (!w1LegacySlotValid(slot) || !w1SessionIsW1(session)) {
        out.outcome = RpmW1SendOutcome::RoleConflict;
        out.correlation_status = RpmW1CorrelationStatus::RoleConflict;
        return out;
    }

    const RpmW1OwnerIdentity at_bind = w1BoundIdentity(slot, session);
    if (at_bind.session == 0u || at_bind.owner_generation == 0u ||
        at_bind.binding_epoch == 0u) {
        out.outcome = RpmW1SendOutcome::SessionBindFailed;
        out.correlation_status = RpmW1CorrelationStatus::InvalidOwnerIdentity;
        return out;
    }

    const RpmW1BeginResult begin =
        correlator.begin(expected_message_id, at_bind);
    if (begin.status != RpmW1CorrelationStatus::Ok) {
        out.outcome = RpmW1SendOutcome::CorrelatorRejected;
        out.correlation_status = begin.status;
        return out;
    }
    out.request_registered = true;
    out.local_request_id = begin.local_request_id;

    // Recheck the exact bound identity immediately before the first write.
    const RpmW1OwnerIdentity before_send = w1BoundIdentity(slot, session);
    if (!w1LegacySlotValid(slot) || !w1SessionIsW1(session)) {
        out.outcome = RpmW1SendOutcome::RoleConflict;
        out.correlation_status = RpmW1CorrelationStatus::RoleConflict;
        return out;
    }
    if (before_send.session != at_bind.session ||
        before_send.owner_generation != at_bind.owner_generation ||
        before_send.binding_epoch != at_bind.binding_epoch) {
        out.outcome = RpmW1SendOutcome::BindingChanged;
        out.binding_changed = true;
        out.correlation_status = RpmW1CorrelationStatus::BindingEpochRegressed;
        return out;
    }

    out.tx = session.sendFrame(words, bytes);
    out.frame_published = cheeseburger_rpm_ring::txPublished(out.tx);
    out.possible_publish =
        !out.frame_published &&
        cheeseburger_rpm_ring::txHeadPossiblyPublished(out.tx);

    const RpmW1OwnerIdentity after_send = w1BoundIdentity(slot, session);
    const bool identity_stable =
        w1LegacySlotValid(slot) && w1SessionIsW1(session) &&
        after_send.session == at_bind.session &&
        after_send.owner_generation == at_bind.owner_generation &&
        after_send.binding_epoch == at_bind.binding_epoch;
    if (!identity_stable)
        out.binding_changed = true;

    if (out.frame_published) {
        if (!identity_stable) {
            // The frame was published but authority/identity changed before
            // the correlator could record it.  Leave the Prepared record
            // unresolved and never report this as safe to retry.
            out.outcome = RpmW1SendOutcome::PublishedUncorrelated;
            out.correlation_status = RpmW1CorrelationStatus::RoleConflict;
            return out;
        }
        out.correlation_status =
            correlator.markPublished(out.local_request_id, after_send);
        if (out.correlation_status != RpmW1CorrelationStatus::Ok) {
            out.outcome = RpmW1SendOutcome::PublishedUncorrelated;
            return out;
        }
        const RpmW1RequestRecord *record =
            correlator.findByLegacy(expected_message_id);
        out.ledger_key = record != nullptr ? record->ledger_key : 0u;
        out.outcome = RpmW1SendOutcome::Published;
        return out;
    }

    if (out.possible_publish) {
        // Publish unknown or IRQ failure: the remote may have observed the
        // frame.  Keep the transaction unresolved; never retry or advance the
        // next vote.
        if (identity_stable) {
            out.correlation_status =
                correlator.markSendUncertain(out.local_request_id,
                                             after_send);
        } else {
            out.outcome = RpmW1SendOutcome::RoleConflict;
            out.correlation_status = RpmW1CorrelationStatus::RoleConflict;
            return out;
        }
        out.outcome = RpmW1SendOutcome::PossiblyPublished;
        return out;
    }

    // The shared ring result says the head was not possibly published.  This
    // is the only class that can be recorded as a clean unpublished refusal.
    if (!identity_stable) {
        out.outcome = RpmW1SendOutcome::RoleConflict;
        out.correlation_status = RpmW1CorrelationStatus::RoleConflict;
        return out;
    }
    out.correlation_status =
        correlator.markSendRefused(out.local_request_id, after_send);
    if (out.correlation_status != RpmW1CorrelationStatus::Ok) {
        out.outcome = RpmW1SendOutcome::PublishedUncorrelated;
        return out;
    }
    out.outcome = RpmW1SendOutcome::Unpublished;
    return out;
}

}  // namespace cheeseburger_rpm_w1
