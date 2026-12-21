// Host regression for cheeseburger_input:: pure protocol helpers.
#include <cassert>
#include <cstdio>
#include <cstring>
#include "CheeseburgerInputCore.h"

using namespace cheeseburger_input;

static void put_record(uint8_t *record, uint8_t status, uint16_t x, uint16_t y,
                       uint8_t z, uint8_t wx, uint8_t wy)
{
    record[0] = status;
    record[1] = static_cast<uint8_t>(x & 0xff);
    record[2] = static_cast<uint8_t>((x >> 8) & 0x0f);
    record[3] = static_cast<uint8_t>(y & 0xff);
    record[4] = static_cast<uint8_t>((y >> 8) & 0x0f);
    record[5] = z;
    record[6] = wx;
    record[7] = wy;
}

int main()
{
    // QUP v2 tag/length plan for a single write and a read.
    QuPTransferPlan p = {};
    planQuPTransfer(false, 0x40, 3, &p);
    assert(p.tags_length == 4 && p.tags[0] == 0x81 && p.tags[1] == 0x40 &&
           p.tags[2] == 0x83 && p.tags[3] == 3 && p.tx_length == 7 && p.rx_length == 0);
    planQuPTransfer(true, 0x41, 8, &p);
    assert(p.tags[2] == 0x87 && p.tx_length == 4 && p.rx_length == 10);

    // Packed FIFO words are little endian and the final word is zero padded.
    const uint8_t bytes[] = {0x81, 0x40, 0x83, 0x01, 0xaa, 0xbb};
    uint32_t words[2] = {};
    assert(packQuPWords(bytes, sizeof(bytes), words) == 2);
    assert(words[0] == 0x01834081U && words[1] == 0x0000bbaaU);

    // Empty frame: no data is needed and no contact is created.
    DecodedTouchFrame f = {};
    assert(decodeTouchFrame(10, 0, nullptr, 0, &f) == 0);
    assert(f.active_count == 0 && f.highest_slot == 0);

    // Sparse slots: 0 and 3 present, 1 and 2 are holes and never contacts.
    uint8_t sparse[32] = {};
    put_record(sparse + 0 * 8, 0x01, 100, 200, 10, 2, 3);
    put_record(sparse + 1 * 8, 0x00, 999, 999, 9, 9, 9);
    put_record(sparse + 2 * 8, 0x01, 888, 888, 9, 9, 9);
    put_record(sparse + 3 * 8, 0x01, 0x0fff, 0x0fff, 12, 4, 5);
    assert(decodeTouchFrame(10, 0x0009, sparse, sizeof(sparse), &f) == 0);
    assert(f.highest_slot == 3 && f.active_count == 2 && f.tail_byte == 0);
    assert(f.slots[0].valid && f.slots[1].valid == false && f.slots[2].valid == false &&
           f.slots[3].valid && f.slots[3].x == 0x0fff && f.slots[3].y == 0x0fff);

    // Highest supported slot and all ten contacts, exact 80-byte object packet.
    uint8_t full[80] = {};
    for (unsigned i = 0; i < 10; ++i)
        put_record(full + i * 8, 0x01, static_cast<uint16_t>(i * 100),
                   static_cast<uint16_t>(i * 200), 1, 1, 1);
    assert(decodeTouchFrame(10, 0x03ff, full, sizeof(full), &f) == 0);
    assert(f.highest_slot == 9 && f.active_count == 10 && f.tail_byte == 0);

    // A short frame is rejected instead of producing a partial contact set.
    assert(decodeTouchFrame(10, 0x0009, sparse, 31, &f) == -3);
    // Bits above the configured slot count are ignored.
    uint8_t out_of_range[9] = {};
    put_record(out_of_range, 0x01, 1, 2, 3, 4, 5);
    assert(decodeTouchFrame(8, 0x0100, out_of_range, sizeof(out_of_range), &f) == 0);
    assert(f.active_count == 0);

    // Coordinates clamp at the display/sensor upper bound and normalize to HID.
    assert(normalizeAxis(0, 1080) == 0);
    assert(normalizeAxis(1079, 1080) == 32767);
    assert(normalizeAxis(1080, 1080) == 32767);
    assert(normalizeAxis(0x0fff, 1080) == 32767);

    // Initial held key is suppressed until it is released; then a new edge is
    // accepted only after three equal samples (15 ms at the 5 ms timer).
    DebouncedButton b = {};
    assert(sampleDebouncedButton(&b, true, true, 3) == false);
    assert(b.suppressed && !b.stable);
    for (int i = 0; i < 3; ++i) assert(sampleDebouncedButton(&b, true, true, 3) == false);
    assert(!b.stable);
    assert(sampleDebouncedButton(&b, true, false, 3) == false);
    assert(!b.suppressed && !b.stable);
    assert(sampleDebouncedButton(&b, true, true, 3) == false);
    assert(sampleDebouncedButton(&b, true, true, 3) == false);
    assert(sampleDebouncedButton(&b, true, true, 3) == true && b.stable);
    // Single failed read leaves it held, three failures force release.
    assert(sampleDebouncedButton(&b, false, false, 3) == false && b.stable);
    assert(sampleDebouncedButton(&b, false, false, 3) == false && b.stable);
    bool forced = false;
    assert(sampleDebouncedButton(&b, false, false, 3, &forced) == true && forced && !b.stable);
    // Two independent keys can change direction without sharing state.
    DebouncedButton up = {}, down = {};
    assert(sampleDebouncedButton(&up, true, false, 3) == false);
    assert(sampleDebouncedButton(&down, true, false, 3) == false);
    for (int i = 0; i < 3; ++i) {
        assert(sampleDebouncedButton(&up, true, true, 3) == (i == 2));
        assert(sampleDebouncedButton(&down, true, false, 3) == false);
    }
    assert(up.stable && !down.stable);
    for (int i = 0; i < 3; ++i)
        assert(sampleDebouncedButton(&down, true, true, 3) == (i == 2));
    assert(up.stable && down.stable);
    for (int i = 0; i < 3; ++i) {
        const bool event = sampleDebouncedButton(&up, true, false, 3);
        assert(event == (i == 2));
    }
    assert(!up.stable && down.stable);

    // Volume-up + volume-down chord becomes Consumer Menu (0x40, iOS Home).  A lone volume
    // key waits for the chord window; the chord stays one-shot until both
    // volume keys are released.
    KeyChordTracker chord = {};
    assert(updateKeyChordReport(&chord, kReportVolumeUpBit, 5) == 0);
    for (int i = 0; i < 4; ++i) assert(updateKeyChordReport(&chord, kReportVolumeUpBit, 5) == 0);
    assert(updateKeyChordReport(&chord, kReportVolumeUpBit, 5) == kReportVolumeUpBit);
    assert(updateKeyChordReport(&chord, 0, 5) == 0);
    chord = {};
    assert(updateKeyChordReport(&chord, kReportVolumeUpBit, 5) == 0);
    assert(updateKeyChordReport(&chord, kReportVolumeUpBit | kReportVolumeDownBit, 5) ==
           kReportHomeBit);
    assert(chord.latched);
    assert(updateKeyChordReport(&chord, kReportVolumeDownBit, 5) == 0);
    assert(chord.latched);
    assert(updateKeyChordReport(&chord, 0, 5) == 0 && !chord.latched);

    std::puts("PASS: cheeseburger input core regressions");
    return 0;
}
