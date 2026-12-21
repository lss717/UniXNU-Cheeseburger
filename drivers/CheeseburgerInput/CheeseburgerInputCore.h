// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure protocol helpers for the cheeseburger S3320/PM8998 input driver.
// This header has no IOKit dependencies so the same logic can be host-tested.
#pragma once
#include <stdint.h>
#include <stddef.h>

namespace cheeseburger_input {

constexpr uint32_t kMaxTouchSlots = 10;
constexpr uint8_t kQuPStart = 0x81;
constexpr uint8_t kQuPDataWrite = 0x82;
constexpr uint8_t kQuPDataWriteStop = 0x83;
constexpr uint8_t kQuPDataRead = 0x85;
constexpr uint8_t kQuPDataReadNack = 0x86;
constexpr uint8_t kQuPDataReadStop = 0x87;

struct QuPTransferPlan {
    uint8_t tags[4];
    uint8_t tags_length;
    uint8_t payload_length;
    uint16_t tx_length;
    uint16_t rx_length;
};

static inline void planQuPTransfer(bool read, uint8_t address8, uint8_t payload_length,
                                   QuPTransferPlan *out)
{
    if (out == nullptr) return;
    out->tags[0] = kQuPStart;
    out->tags[1] = address8;
    out->tags[2] = read ? kQuPDataReadStop : kQuPDataWriteStop;
    out->tags[3] = payload_length;
    out->tags_length = 4;
    out->payload_length = payload_length;
    out->tx_length = read ? 4U : static_cast<uint16_t>(4U + payload_length);
    out->rx_length = read ? static_cast<uint16_t>(2U + payload_length) : 0U;
}

static inline uint8_t clampByteStatus(uint8_t status)
{
    return status & 0x03U;
}

constexpr uint8_t kReportPowerBit = 1U << 0;
constexpr uint8_t kReportVolumeUpBit = 1U << 1;
constexpr uint8_t kReportVolumeDownBit = 1U << 2;
constexpr uint8_t kReportHomeBit = 1U << 3;
constexpr uint8_t kReportVolumeMask = kReportVolumeUpBit | kReportVolumeDownBit;

// Physical volume-up + volume-down chord.  A lone volume key is held back
// for a short window so the second finger can arrive before any volume event;
// when both are stable the report bit changes to Consumer Menu (0x40),
// which iOS treats as Home.  The
// chord is one-shot until both volume keys are released, so releasing one
// finger cannot leave a residual volume key pressed.
struct KeyChordTracker {
    bool latched;
    uint8_t pending_volume;
    uint8_t pending_ticks;
};

static inline uint8_t updateKeyChordReport(KeyChordTracker *tracker,
                                           uint8_t physical_mask,
                                           uint8_t chord_window_ticks)
{
    if (tracker == nullptr) return physical_mask & kReportPowerBit;
    const uint8_t power = physical_mask & kReportPowerBit;
    const uint8_t volume = physical_mask & kReportVolumeMask;

    if ((volume & kReportVolumeMask) == kReportVolumeMask) {
        tracker->latched = true;
        tracker->pending_volume = 0;
        tracker->pending_ticks = 0;
        return static_cast<uint8_t>(power | kReportHomeBit);
    }
    if (tracker->latched) {
        tracker->pending_volume = 0;
        tracker->pending_ticks = 0;
        if (volume == 0U) tracker->latched = false;
        return power;
    }
    if (volume != 0U) {
        if (tracker->pending_volume != volume) {
            tracker->pending_volume = volume;
            tracker->pending_ticks = 0;
        }
        if (tracker->pending_ticks < chord_window_ticks) {
            ++tracker->pending_ticks;
            return power;
        }
        return static_cast<uint8_t>(power | volume);
    }
    tracker->pending_volume = 0;
    tracker->pending_ticks = 0;
    return power;
}


struct TouchRecord {
    uint8_t raw_status;
    uint16_t x;
    uint16_t y;
    uint8_t z;
    uint8_t wx;
    uint8_t wy;
    bool valid;
};

struct DecodedTouchFrame {
    uint16_t bitmap;
    uint8_t highest_slot;
    uint8_t active_count;
    uint8_t tail_byte;
    TouchRecord slots[kMaxTouchSlots];
};

// Decode the F12 Data1 fixed slots.  data15 is a bitmap of slots which were
// present in this attention interval.  Only slots selected by the bitmap are
// interpreted; holes in the bitmap are never reported as contacts.  The
// caller supplies bytes from Data1 through the trailing byte after the
// highest selected object.  A short frame is rejected without creating
// contacts.
static inline int decodeTouchFrame(uint8_t slots_supported, uint16_t bitmap,
                                   const uint8_t *data, size_t length,
                                   DecodedTouchFrame *out)
{
    if (out == nullptr) return -1;
    *out = DecodedTouchFrame{};
    if (slots_supported == 0U || slots_supported > kMaxTouchSlots) return -2;
    const uint16_t valid_mask = static_cast<uint16_t>((1U << slots_supported) - 1U);
    bitmap &= valid_mask;
    out->bitmap = bitmap;
    if (bitmap == 0U) return 0;

    uint8_t highest = 0;
    for (uint8_t i = 0; i < slots_supported; ++i) {
        if (bitmap & (1U << i)) highest = i;
    }
    out->highest_slot = highest;
    const size_t object_bytes = (static_cast<size_t>(highest) + 1U) * 8U;
    if (data == nullptr || length < object_bytes) return -3;

    for (uint8_t i = 0; i <= highest; ++i) {
        TouchRecord &record = out->slots[i];
        if ((bitmap & (1U << i)) == 0U) continue;
        const uint8_t *raw = data + static_cast<size_t>(i) * 8U;
        record.raw_status = raw[0];
        record.x = static_cast<uint16_t>((raw[2] & 0x0fU) << 8 | raw[1]);
        record.y = static_cast<uint16_t>((raw[4] & 0x0fU) << 8 | raw[3]);
        record.z = raw[5];
        record.wx = raw[6];
        record.wy = raw[7];
        record.valid = clampByteStatus(record.raw_status) != 0U;
        if (record.valid) ++out->active_count;
        else out->bitmap &= static_cast<uint16_t>(~(1U << i));
    }
    out->tail_byte = 0U;
    return 0;
}

static inline uint16_t normalizeAxis(uint16_t value, uint16_t maximum)
{
    if (maximum <= 1U) return 0U;
    if (value >= maximum) value = static_cast<uint16_t>(maximum - 1U);
    return static_cast<uint16_t>((static_cast<uint32_t>(value) * 32767U) / (maximum - 1U));
}

struct DebouncedButton {
    bool initialized;
    bool raw;
    bool stable;
    bool candidate;
    bool suppressed;
    uint8_t candidate_samples;
    uint8_t failure_samples;
};

static inline void resetDebouncedButton(DebouncedButton *button)
{
    if (button != nullptr) *button = DebouncedButton{};
}

// Sample one active-high button.  A valid sample is debounced for
// debounce_samples consecutive timer periods.  A button already held at
// initialization is suppressed until it is released.  Three consecutive
// failed reads force an asserted key to release so a broken bus cannot leave
// a key stuck down.
static inline bool sampleDebouncedButton(DebouncedButton *button, bool success,
                                         bool active, uint8_t debounce_samples,
                                         bool *released_by_failure = nullptr)
{
    if (released_by_failure != nullptr) *released_by_failure = false;
    if (button == nullptr) return false;
    if (debounce_samples == 0U) debounce_samples = 1U;

    if (!success) {
        if (button->failure_samples < 255U) ++button->failure_samples;
        if (button->failure_samples >= 3U && button->stable) {
            button->stable = false;
            button->candidate = false;
            button->candidate_samples = 0U;
            if (released_by_failure != nullptr) *released_by_failure = true;
            return true;
        }
        return false;
    }
    button->failure_samples = 0U;

    if (!button->initialized) {
        button->initialized = true;
        button->raw = active;
        button->candidate = active;
        button->candidate_samples = debounce_samples;
        button->stable = false;
        if (active) button->suppressed = true;
        return false;
    }

    button->raw = active;
    if (button->suppressed) {
        if (!active) {
            button->suppressed = false;
            button->candidate = false;
            button->candidate_samples = debounce_samples;
            button->stable = false;
        }
        return false;
    }

    if (active != button->candidate) {
        button->candidate = active;
        button->candidate_samples = 1U;
    } else if (button->candidate_samples < debounce_samples) {
        ++button->candidate_samples;
    }
    if (button->candidate_samples >= debounce_samples &&
        button->stable != button->candidate) {
        button->stable = button->candidate;
        return true;
    }
    return false;
}

static inline size_t packQuPWords(const uint8_t *bytes, size_t length, uint32_t *words)
{
    if (words == nullptr) return 0U;
    const size_t word_count = (length + 3U) / 4U;
    for (size_t i = 0; i < word_count; ++i) {
        uint32_t value = 0U;
        for (size_t j = 0; j < 4U; ++j) {
            const size_t index = i * 4U + j;
            if (index < length) value |= static_cast<uint32_t>(bytes[index]) << (j * 8U);
        }
        words[i] = value;
    }
    return word_count;
}

}  // namespace cheeseburger_input
