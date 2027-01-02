// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.78 host tests for compact UXNL1 debug-calibration first-frame priority.
#include "CheeseburgerUsbDebugCal.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

static RPM_DEBUG_CALIBRATION_ENVELOPE MakeEnvelope(uint64_t nonce = 0x27800000000000a1ULL)
{
    RPM_DEBUG_CALIBRATION_ENVELOPE envelope{};
    envelope.BootNonce = nonce;
    envelope.State = RPM_DEBUG_CALIBRATION_STATE_COPIED;
    envelope.DarwinResult = RPM_DEBUG_CALIBRATION_DARWIN_COPIED;
    envelope.Record.Magic = RPM_DEBUG_CALIBRATION_RECORD_MAGIC;
    envelope.Record.Version = RPM_DEBUG_CALIBRATION_RECORD_VERSION;
    envelope.Record.Completed = 1u;
    envelope.Record.Overall = RPM_DEBUG_OVERALL_PASS;
    envelope.Record.ExecResult = RPM_DEBUG_RESULT_PASS;
    envelope.Record.WriteResult = RPM_DEBUG_RESULT_PASS;
    envelope.Record.RestoreResult = RPM_DEBUG_RESULT_PASS;
    envelope.Record.ExecBaselineCount = 1u;
    envelope.Record.ExecArmedCount = 1u;
    envelope.Record.ExecHitCount = 1u;
    envelope.Record.WriteBaselineCount = 1u;
    envelope.Record.WriteArmedCount = 1u;
    envelope.Record.WriteHitCount = 1u;
    (void)RpmDebugCalibrationEnvelopeSeal(&envelope);
    return envelope;
}

static uint16_t Read16(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

static uint32_t Read32(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static uint64_t Read64(const uint8_t *p)
{
    uint64_t v = 0u;
    for (unsigned i = 0u; i < 8u; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (i * 8u);
    }
    return v;
}

static void TestCompleteFirstAndOnce()
{
    CheeseburgerUsbDebugCalCore core{};
    CheeseburgerUsbDebugCalReset(&core, 1u);
    const auto envelope = MakeEnvelope();
    assert(CheeseburgerUsbDebugCalOffer(&core, 1u, &envelope, sizeof(envelope)) == 1);
    uint8_t payload[2048]{};
    size_t length = 0u;
    assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 1);
    assert(length == CHEESEBURGER_USB_DEBUG_CAL_COMPLETE_BYTES);
    assert(std::memcmp(payload, "DCAL", 4u) == 0);
    assert(Read16(payload + 4) == CHEESEBURGER_USB_DEBUG_CAL_VERSION);
    assert(Read16(payload + 6) == kCheeseburgerUsbDebugCalStatusComplete);
    assert(Read16(payload + 8) == sizeof(envelope));
    assert(Read16(payload + 10) == 0u);
    assert(Read64(payload + 12) == envelope.BootNonce);
    assert(Read32(payload + 20) == static_cast<uint32_t>(envelope.RecordCrc32));
    assert(Read32(payload + 24) == static_cast<uint32_t>(envelope.EnvelopeCrc32));
    assert(std::memcmp(payload + CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES,
                       &envelope, sizeof(envelope)) == 0);
    size_t second = 0u;
    assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &second) == 0);
    assert(second == 0u);
    assert(CheeseburgerUsbDebugCalOffer(&core, 0u, nullptr, 0u) == 0);
    std::printf("PASS: complete record is first and consumed once\n");
}

static void TestAbsentAndLateOfferInShortWindow()
{
    {
        CheeseburgerUsbDebugCalCore core{};
        CheeseburgerUsbDebugCalReset(&core, 1u);
        assert(CheeseburgerUsbDebugCalOffer(&core, 0u, nullptr, 0u) == 1);
        uint8_t payload[2048]{};
        size_t length = 0u;
        assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 1);
        assert(length == CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES);
        assert(Read16(payload + 6) == kCheeseburgerUsbDebugCalStatusAbsent);
        assert(Read16(payload + 8) == 0u);
    }
    {
        CheeseburgerUsbDebugCalCore core{};
        CheeseburgerUsbDebugCalReset(&core, 1u);
        uint8_t payload[2048]{};
        size_t length = 0u;
        assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == -1);
        const auto envelope = MakeEnvelope();
        assert(CheeseburgerUsbDebugCalOffer(&core, 1u, &envelope, sizeof(envelope)) == 1);
        assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 1);
        assert(length == CHEESEBURGER_USB_DEBUG_CAL_COMPLETE_BYTES);
    }
    {
        CheeseburgerUsbDebugCalCore core{};
        CheeseburgerUsbDebugCalReset(&core, 1u);
        uint8_t payload[2048]{};
        size_t length = 0u;
        assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == -1);
        assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 1);
        assert(length == CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES);
        assert(Read16(payload + 6) == kCheeseburgerUsbDebugCalStatusInvalid);
        assert(Read16(payload + 10) == kCheeseburgerUsbDebugCalFailNotOffered);
    }
    std::printf("PASS: short-window offer and bounded missing marker\n");
}

static void TestNormalPathUnchanged()
{
    CheeseburgerUsbDebugCalCore core{};
    CheeseburgerUsbDebugCalReset(&core, 0u);
    uint8_t payload[2048]{};
    size_t length = 0u;
    assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 0);
    const auto envelope = MakeEnvelope();
    assert(CheeseburgerUsbDebugCalOffer(&core, 1u, &envelope, sizeof(envelope)) == 1);
    assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 0);
    std::printf("PASS: ordinary mode never emits calibration record\n");
}

static void TestOfferBeforeArmStillWins()
{
    CheeseburgerUsbDebugCalCore core{};
    CheeseburgerUsbDebugCalReset(&core, 0u);
    const auto envelope = MakeEnvelope();
    assert(CheeseburgerUsbDebugCalOffer(&core, 1u, &envelope, sizeof(envelope)) == 1);
    CheeseburgerUsbDebugCalSetRequired(&core, 1u);
    uint8_t payload[2048]{};
    size_t length = 0u;
    assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 1);
    assert(length == CHEESEBURGER_USB_DEBUG_CAL_COMPLETE_BYTES);
    std::printf("PASS: offer-before-arm ordering preserved\n");
}

static void TestInvalidEnvelopeAndCapacity()
{
    {
        CheeseburgerUsbDebugCalCore core{};
        CheeseburgerUsbDebugCalReset(&core, 1u);
        auto envelope = MakeEnvelope();
        envelope.EnvelopeCrc32 ^= 1u;
        assert(CheeseburgerUsbDebugCalOffer(&core, 1u, &envelope, sizeof(envelope)) == 1);
        uint8_t payload[2048]{};
        size_t length = 0u;
        assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 1);
        assert(length == CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES);
        assert(Read16(payload + 6) == kCheeseburgerUsbDebugCalStatusInvalid);
        assert(Read16(payload + 10) == RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_ENVELOPE_CRC);
    }
    {
        CheeseburgerUsbDebugCalCore core{};
        CheeseburgerUsbDebugCalReset(&core, 1u);
        auto envelope = MakeEnvelope(0u);
        (void)RpmDebugCalibrationEnvelopeSeal(&envelope);
        assert(CheeseburgerUsbDebugCalOffer(&core, 1u, &envelope, sizeof(envelope)) == 1);
        uint8_t payload[2048]{};
        size_t length = 0u;
        assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 1);
        assert(length == CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES);
        assert(Read16(payload + 10) == RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONCE);
    }
    {
        CheeseburgerUsbDebugCalCore core{};
        CheeseburgerUsbDebugCalReset(&core, 1u);
        const auto envelope = MakeEnvelope();
        assert(CheeseburgerUsbDebugCalOffer(&core, 1u, &envelope, sizeof(envelope) - 1u) == 1);
        uint8_t payload[2048]{};
        size_t length = 0u;
        assert(CheeseburgerUsbDebugCalBuildNext(&core, payload, sizeof(payload), &length) == 1);
        assert(Read16(payload + 10) == kCheeseburgerUsbDebugCalFailLength);
    }
    {
        CheeseburgerUsbDebugCalPrepared prepared{};
        const auto envelope = MakeEnvelope();
        CheeseburgerUsbDebugCalClassify(1u, &envelope, sizeof(envelope), &prepared);
        uint8_t small[256]{};
        size_t no_truncation = CheeseburgerUsbDebugCalBuildPayload(
            small, sizeof(small), &prepared, &envelope, sizeof(envelope));
        assert(no_truncation == CHEESEBURGER_USB_DEBUG_CAL_HEADER_BYTES);
        assert(Read16(small + 6) == kCheeseburgerUsbDebugCalStatusInvalid);
        assert(Read16(small + 8) == 0u);
        assert(Read16(small + 10) == kCheeseburgerUsbDebugCalFailCapacity);
        uint8_t exact[CHEESEBURGER_USB_DEBUG_CAL_COMPLETE_BYTES]{};
        assert(CheeseburgerUsbDebugCalBuildPayload(
                   exact, sizeof(exact), &prepared, &envelope, sizeof(envelope)) ==
               sizeof(exact));
    }
    std::printf("PASS: invalid/truncated/no-capacity are explicit and never truncated\n");
}

int main()
{
    TestCompleteFirstAndOnce();
    TestAbsentAndLateOfferInShortWindow();
    TestNormalPathUnchanged();
    TestOfferBeforeArmStillWins();
    TestInvalidEnvelopeAndCapacity();
    return 0;
}
