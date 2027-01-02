// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.80 host-only audit of the debug-calibration text report path and the
// compile-time text-off variant. It uses the actual R2.78 envelope fixture.
#include "r280_state.h"
#include "CheeseburgerRpmDebugCal.h"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

extern "C" volatile uint32_t cheeseburger_usb_console_tx_ready = 0u;

extern "C" void ml_usb_console_debug_cal_offer(uint32_t present,
                                                 const void *envelope,
                                                 unsigned length) {
    r280_host::offer_calls()++;
    r280_host::offer_present() = present;
    r280_host::offer_length() = length;
    r280_host::offer_envelope().assign(
        static_cast<const uint8_t *>(envelope),
        static_cast<const uint8_t *>(envelope) + (envelope ? length : 0u));
}

static std::vector<uint8_t> ReadFixture(const char *path)
{
    std::ifstream in(path, std::ios::binary);
    assert(in.good());
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    assert(bytes.size() == sizeof(RPM_DEBUG_CALIBRATION_ENVELOPE));
    return bytes;
}

static void Prepare(const std::vector<uint8_t> &raw)
{
    r249_host::clearChosenProperties();
    r249_host::chosenPresent() = true;
    r249_host::setChosenProperty(RPM_DEBUG_CALIBRATION_RECORD_PROPERTY,
                                 raw.data(), raw.size());
    r280_host::reset_events();
    r280_host::boot_arg_one() = true;
    cheeseburger_usb_console_tx_ready = 0u;
    cheeseburger_rpm_debug_cal_io::gStarted = false;
}

static void CheckOffer(const std::vector<uint8_t> &raw)
{
    assert(r280_host::offer_calls() == 1);
    assert(r280_host::offer_present() == 1u);
    assert(r280_host::offer_length() == raw.size());
    assert(r280_host::offer_envelope() == raw);
    assert(cheeseburger_rpm_debug_cal_io::gSummary.envelopeValid);
    assert(cheeseburger_rpm_debug_cal_io::gSummary.recordValid);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s envelope.bin\n", argv[0]);
        return 2;
    }
    const std::vector<uint8_t> raw = ReadFixture(argv[1]);

#if CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT
    /* Real ordering: capture/offer happen before the thread starts.  The
       thread polls tx-ready every 100 ms, up to 600 times, then terminates. */
    Prepare(raw);
    cheeseburger_usb_console_tx_ready = 0u;
    cheeseburger_rpm_debug_cal_io::runOnce();
    CheckOffer(raw);
    assert(r280_host::thread_start_calls() == 1);
    assert(r280_host::thread_terminate_calls() == 1);
    assert(r280_host::sleep_calls() == 600);
    assert(r280_host::sleep_ms() == 60000);
    assert(r280_host::logs().empty());
    std::printf("TEXT_ON ready0 thread_start=1 terminate=1 sleep_calls=600 sleep_ms=60000 logs=0\n");

    /* Once the first Bulk-IN completes, a woken report thread emits three
       long lines and terminates without looping again. */
    Prepare(raw);
    cheeseburger_usb_console_tx_ready = 1u;
    cheeseburger_rpm_debug_cal_io::runOnce();
    CheckOffer(raw);
    assert(r280_host::thread_start_calls() == 1);
    assert(r280_host::thread_terminate_calls() == 1);
    assert(r280_host::sleep_calls() == 0);
    assert(r280_host::sleep_ms() == 0);
    assert(r280_host::logs().size() == 3);
    size_t max_len = 0;
    for (const std::string &line : r280_host::logs()) {
        max_len = line.size() > max_len ? line.size() : max_len;
        std::printf("TEXT_ON line_bytes=%zu usb_capture_limit=%zu\n",
                    line.size(), line.size() < 240u ? line.size() : 240u);
    }
    std::printf("TEXT_ON ready1 thread_start=1 terminate=1 sleep_calls=0 sleep_ms=0 logs=3 max_line_bytes=%zu\n",
                max_len);
#else
    /* Text-off variant: captureSummary/offer stay live, while no thread is
       created and IOLog is never called, regardless of tx-ready. */
    Prepare(raw);
    cheeseburger_usb_console_tx_ready = 1u;
    cheeseburger_rpm_debug_cal_io::runOnce();
    CheckOffer(raw);
    assert(r280_host::thread_start_calls() == 0);
    assert(r280_host::thread_terminate_calls() == 0);
    assert(r280_host::sleep_calls() == 0);
    assert(r280_host::sleep_ms() == 0);
    assert(r280_host::logs().empty());
    std::printf("TEXT_OFF thread_start=0 terminate=0 sleep_calls=0 sleep_ms=0 logs=0 offer=1 envelope=472\n");
#endif
    return 0;
}
