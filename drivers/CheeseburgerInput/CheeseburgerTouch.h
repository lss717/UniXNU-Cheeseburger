// SPDX-License-Identifier: BSD-2-Clause-Patent
// Touch-specific QUP/BLSP1 configuration and Synaptics S3320 RMI protocol.
#pragma once

#include "CheeseburgerInputCore.h"
#include "CheeseburgerQup.h"
#include <stdint.h>

namespace {

using namespace cheeseburger_input;

constexpr uint8_t kTouchI2CAddress = 0x20;
constexpr uint64_t kQupBase = 0x0c179000ULL;
constexpr uint32_t kQupBytes = 0x600U;
constexpr uint64_t kGccBase = 0x00100000ULL;
constexpr uint32_t kGccBytes = 0x000b0000U;
constexpr uint64_t kTouchPinsBase = 0x03d57000ULL; // TLMM EAST GPIO87
constexpr uint32_t kTouchPinsBytes = 0x3000U;

constexpr uint32_t kGccBlsp1AhbEnable = 0x00052004;
constexpr uint32_t kGccBlsp1AhbHalt = 0x00017004;
constexpr uint32_t kGccQup5I2cEnable = 0x00021008;
constexpr uint32_t kGccQup5I2cCmd = 0x00021020;
constexpr uint32_t kGccQup5I2cCfg = 0x00021024;
constexpr uint32_t kGccBlsp1AhbMask = 1U << 17;

static_assert(kTouchPinsBase == 0x03d57000ULL,
              "touch GPIO87/88 must remain on TLMM EAST");

constexpr QupBusConfig kTouchQupConfig = {
    kQupBase, kQupBytes, kTouchPinsBase, kTouchPinsBytes, 87U, 87U, 88U, false,
    kGccBlsp1AhbEnable, kGccBlsp1AhbHalt, kGccBlsp1AhbMask,
    kGccQup5I2cEnable, kGccQup5I2cCmd, kGccQup5I2cCfg,
};

struct RmiFunction {
    bool present = false;
    uint16_t query = 0;
    uint16_t command = 0;
    uint16_t control = 0;
    uint16_t data = 0;
    uint8_t interruptCount = 0;
    uint8_t version = 0;
};

class SynapticsTouch {
public:
    QupI2CBus bus{kTouchQupConfig};
    RmiFunction f01;
    RmiFunction f12;
    uint16_t currentPage = 0xffff;
    uint8_t slotsSupported = 10;
    uint8_t data1Offset = 0;
    uint8_t data15Offset = 0;
    uint8_t data15Size = 0;
    uint16_t maxX = 1080;
    uint16_t maxY = 1920;
    uint16_t f01QueryBytes[8] = {};
    uint8_t f01Status = 0;
    uint8_t f01Control = 0;
    uint8_t f12Query5[5] = {};
    uint8_t f12Query8[8] = {};
    uint16_t f12MaxX = 0;
    uint16_t f12MaxY = 0;
    uint8_t f12MaxObjects = 0;
    uint8_t f12Control28 = 0;
    bool ready = false;
    bool enforcedAttention = false;
    bool fullScanFallback = false;

    bool writeByte(uint16_t address, uint8_t value)
    {
        return rmiWrite(address, &value, 1U);
    }

    bool readBytes(uint16_t address, uint8_t *out, uint16_t length)
    {
        return rmiRead(address, out, length);
    }

    bool setPage(uint8_t page)
    {
        if (currentPage == page) return true;
        const uint8_t packet[2] = {0xffU, page};
        if (!bus.writeTransaction(kTouchI2CAddress, packet, 2U)) return false;
        currentPage = page;
        return true;
    }

    bool rmiRead(uint16_t address, uint8_t *out, uint16_t length)
    {
        while (length != 0U) {
            const uint8_t page = static_cast<uint8_t>(address >> 8);
            const uint8_t offset = static_cast<uint8_t>(address & 0xffU);
            if (!setPage(page)) return false;
            uint16_t chunk = static_cast<uint16_t>(0x100U - offset);
            if (chunk > length) chunk = length;
            if (chunk > 255U) chunk = 255U;
            if (!bus.readRegister(kTouchI2CAddress, offset, out, static_cast<uint8_t>(chunk)))
                return false;
            address = static_cast<uint16_t>(address + chunk);
            out += chunk;
            length = static_cast<uint16_t>(length - chunk);
        }
        return true;
    }

    bool rmiWrite(uint16_t address, const uint8_t *data, uint16_t length)
    {
        while (length != 0U) {
            const uint8_t page = static_cast<uint8_t>(address >> 8);
            const uint8_t offset = static_cast<uint8_t>(address & 0xffU);
            if (!setPage(page)) return false;
            uint16_t chunk = static_cast<uint16_t>(0x100U - offset);
            if (chunk > length) chunk = length;
            if (chunk > bus.maxWrite_) chunk = static_cast<uint16_t>(bus.maxWrite_);
            if (chunk == 0U || chunk > 32U) return false;
            uint8_t packet[33];
            packet[0] = offset;
            memcpy(packet + 1U, data, chunk);
            if (!bus.writeTransaction(kTouchI2CAddress, packet, static_cast<uint8_t>(chunk + 1U)))
                return false;
            address = static_cast<uint16_t>(address + chunk);
            data += chunk;
            length = static_cast<uint16_t>(length - chunk);
        }
        return true;
    }

    bool scanPdt()
    {
        f01 = RmiFunction{};
        f12 = RmiFunction{};
        uint32_t emptyPages = 0;
        for (uint16_t page = 0; page < 16U; ++page) {
            bool foundOnPage = false;
            const uint16_t pageBase = static_cast<uint16_t>(page << 8);
            for (uint16_t entry = 0x00e9U;; entry = static_cast<uint16_t>(entry - 6U)) {
                uint8_t descriptor[6] = {};
                if (!rmiRead(static_cast<uint16_t>(pageBase + entry), descriptor, 6U)) {
                    cb_input_touch_error = static_cast<int32_t>(bus.lastError_);
                    return false;
                }
                const uint8_t function = descriptor[5];
                if (function == 0U) break;
                RmiFunction parsed;
                parsed.present = true;
                parsed.query = static_cast<uint16_t>(pageBase + descriptor[0]);
                parsed.command = static_cast<uint16_t>(pageBase + descriptor[1]);
                parsed.control = static_cast<uint16_t>(pageBase + descriptor[2]);
                parsed.data = static_cast<uint16_t>(pageBase + descriptor[3]);
                parsed.interruptCount = descriptor[4] & 0x1fU;
                parsed.version = (descriptor[4] >> 5) & 0x07U;
                foundOnPage = true;
                if (function == 0x01U && !f01.present) f01 = parsed;
                else if (function == 0x12U && !f12.present) f12 = parsed;
                if (function == 0x01U || function == 0x12U || function == 0x34U)
                    IOLog("CB-IN pdt page=%u addr=%x fn=%02x q=%x c=%x d=%x intr=%u v=%u\n",
                          page, entry, function, parsed.query, parsed.control,
                          parsed.data, parsed.interruptCount, parsed.version);
                if (entry < 0x00d1U) break;
            }
            if (!foundOnPage) {
                ++emptyPages;
                if (emptyPages >= 2U) break;
            } else {
                emptyPages = 0;
            }
            if (f01.present && f12.present) break;
        }
        if (!f01.present || !f12.present) {
            cb_input_touch_error = 0x501;
            return false;
        }
        return true;
    }

    bool configureFunctions()
    {
        // PDT identification runs at the conservative 100 kHz setting.  Once
        // the register tables are readable, use the configured 400 kHz bus.
        bus.clkCtl_ = bus.clkCtl400_;
        bus.fastClock_ = true;
        // F01 identity / status.  Reading status 0x40 means the controller is
        // in its bootloader; this driver never flashes firmware.
        uint8_t query[21] = {};
        if (!rmiRead(f01.query, query, 21U)) return false;
        memcpy(f01QueryBytes, query, sizeof(f01QueryBytes));
        uint8_t status = 0;
        if (!rmiRead(f01.data, &status, 1U)) return false;
        f01Status = status;
        uint8_t ctrl = 0;
        if (!rmiRead(f01.control, &ctrl, 1U)) return false;
        f01Control = ctrl;
        if (status & 0x40U) {
            cb_input_touch_error = 0x502; // bootloader mode, do not flash
            return false;
        }
        const uint8_t nextCtrl = static_cast<uint8_t>((ctrl & ~0x03U) | 0x04U | 0x80U);
        if (nextCtrl != ctrl) {
            if (!writeByte(f01.control, nextCtrl)) return false;
            f01Control = nextCtrl;
        }
        uint8_t ignored = 0;
        (void)rmiRead(static_cast<uint16_t>(f01.data + 1U), &ignored, 1U);

        // F12 Query5 gives the control-register presence bitmap.
        if (!rmiRead(static_cast<uint16_t>(f12.query + 5U), f12Query5, 5U)) return false;
        const uint32_t ctrl8Offset = popcount32(f12Query5[1]);
        const uint32_t ctrl23Offset = ctrl8Offset + popcount32(f12Query5[2]) +
            popcount32(f12Query5[3] & 0x7fU);
        const uint32_t ctrl28Offset = ctrl23Offset + popcount32(f12Query5[3] >> 7) +
            popcount32(f12Query5[4] & 0x0fU);

        uint8_t ctrl8[4] = {};
        if (!rmiRead(static_cast<uint16_t>(f12.control + ctrl8Offset), ctrl8, 4U)) return false;
        f12MaxX = static_cast<uint16_t>(ctrl8[0] | (static_cast<uint16_t>(ctrl8[1]) << 8));
        f12MaxY = static_cast<uint16_t>(ctrl8[2] | (static_cast<uint16_t>(ctrl8[3]) << 8));
        // F12 reports the inclusive maximum coordinate (1079/1919).  Keep
        // width/height-sized bounds so coordinate validation stays strict.
        maxX = f12MaxX > 1U ? static_cast<uint16_t>(f12MaxX + 1U) : 1080U;
        maxY = f12MaxY > 1U ? static_cast<uint16_t>(f12MaxY + 1U) : 1920U;
        if (maxX == 0U) maxX = 0xffffU;
        if (maxY == 0U) maxY = 0xffffU;

        uint8_t ctrl23[2] = {};
        if (!rmiRead(static_cast<uint16_t>(f12.control + ctrl23Offset), ctrl23, 2U)) return false;
        f12MaxObjects = ctrl23[1];
        slotsSupported = f12MaxObjects;
        if (slotsSupported == 0U) slotsSupported = 10U;
        if (slotsSupported > kMaxTouchSlots) slotsSupported = kMaxTouchSlots;

        // F12 Query8 tells which data registers exist and where Data1/Data15
        // begin.  This is the same descriptor model used by Linux rmi_f12.
        uint8_t sizeQuery8 = 0;
        if (!rmiRead(static_cast<uint16_t>(f12.query + 7U), &sizeQuery8, 1U)) return false;
        if (sizeQuery8 == 0U) sizeQuery8 = 3U;
        if (sizeQuery8 > sizeof(f12Query8)) sizeQuery8 = sizeof(f12Query8);
        if (!rmiRead(static_cast<uint16_t>(f12.query + 8U), f12Query8, sizeQuery8)) return false;
        data1Offset = static_cast<uint8_t>(f12Query8[1] & 1U);
        uint32_t data15OffsetValue = popcount32(f12Query8[1]) + popcount32(f12Query8[2] & 0x7fU);
        if (sizeQuery8 >= 3U && (f12Query8[2] & 0x80U) != 0U && data15OffsetValue <= 0xffU) {
            data15Offset = static_cast<uint8_t>(data15OffsetValue);
            data15Size = static_cast<uint8_t>((slotsSupported + 7U) / 8U);
        } else {
            data15Offset = 0U;
            data15Size = 0U;
        }

        if ((f12Query5[4] & 0x10U) != 0U) {
            if (!rmiRead(static_cast<uint16_t>(f12.control + ctrl28Offset), &f12Control28, 1U))
                return false;
            const uint8_t reportEnable = 0x1fU; // type + X/Y LSB/MSB
            if (f12Control28 != reportEnable) {
                if (!writeByte(static_cast<uint16_t>(f12.control + ctrl28Offset), reportEnable))
                    return false;
                f12Control28 = reportEnable;
            }
        }
        // This S3320 firmware exposes one contiguous 10-object Data1 packet
        // at the function's data base (80 bytes).  The legacy Query8-derived
        // Data15 offset is not an attention map on this part and overlaps the
        // first object; poll all slots directly, as validated on the device.
        data1Offset = 0;
        data15Offset = 0;
        data15Size = 0;
        enforcedAttention = false;
        fullScanFallback = true;
        IOLog("CB-IN touch cfg max=%u/%u f12=%ux%u slots=%u q81=%02x q82=%02x d1=%u d15=%u/%u ctrl28=%02x clk=%u clkctl=%x fast=%d direct=1\n",
              f12MaxX, f12MaxY, maxX, maxY, slotsSupported, f12Query8[1], f12Query8[2],
              data1Offset, data15Offset, data15Size, f12Control28, bus.qupClockHz_, bus.clkCtl_, bus.fastClock_ ? 1 : 0);
        return true;
    }

    bool probe()
    {
        bus.release();
        currentPage = 0xffff;
        if (!bus.init()) {
            cb_input_touch_error = static_cast<int32_t>(bus.lastError_);
            IOLog("CB-IN touch init-failed err=%x phase=%x stat=%x clkctl=%x\n",
                  static_cast<unsigned>(cb_input_touch_error), bus.lastPhase_, bus.lastStatus_, bus.clkCtl_);
            return false;
        }
        cb_input_touch_stage = 1U;
        // Power already comes from the board firmware NPA request.  Reset is
        // deliberately completed before the first transaction, then inspect
        // both real input levels before touching the QUP FIFOs.
        const bool resetOk = bus.resetTouchLine();
        IOLog("CB-IN touch reset result=%d lines=%d/%d/%d mux=%x/%x clk=%uHz cmd=%x cfg=%x ahb=%x/%x up=%x/%x io=%x hw=%x fifo=%u/%u\n",
              resetOk ? 1 : 0, bus.pinInputHigh(87) ? 1 : 0, bus.pinInputHigh(88) ? 1 : 0,
              bus.pinInputHigh(89) ? 1 : 0, bus.pinCtl(87), bus.pinCtl(88), bus.qupClockHz_,
              bus.rawGccCmd_, bus.rawGccCfg_, bus.rawGccAhb_, bus.rawGccQup_,
              bus.readyGccAhbHalt_, bus.readyGccQup_, bus.rawQupIoMode_, bus.hwVersion_,
              bus.outFifo_, bus.inFifo_);
        if (!bus.linesHigh()) {
            cb_input_touch_error = 0x504;
            cb_input_touch_stage = 3U;
            IOLog("CB-IN touch lines-low err=504 pin=%x/%x/%x io=%x/%x/%x\n",
                  bus.pinCtl(87), bus.pinCtl(88), bus.pinCtl(89), bus.pinIo(87), bus.pinIo(88), bus.pinIo(89));
            ready = false;
            return false;
        }
        if (scanPdt() && configureFunctions()) {
            ready = true;
            cb_input_touch_stage = 2U;
            return true;
        }
        cb_input_touch_error = static_cast<int32_t>(bus.lastError_ ? bus.lastError_ : 0x503);
        IOLog("CB-IN touch probe-failed err=%x phase=%x stat=%x state=%x cfg=%x io=%x clk=%x hw=%x gcc=%x/%x/%x/%x pin=%x/%x/%x out89=%x clkctl=%x fifo=%u/%u tx=%u\n",
              static_cast<unsigned>(cb_input_touch_error), bus.lastPhase_, bus.lastStatus_,
              bus.rawQupState_, bus.rawQupConfig_, bus.rawQupIoMode_, bus.rawQupClkCtl_,
              bus.hwVersion_, bus.rawGccAhb_, bus.rawGccQup_, bus.rawGccCmd_, bus.rawGccCfg_,
              bus.pinCtl(87), bus.pinCtl(88), bus.pinCtl(89), bus.pinIo(89),
              bus.clkCtl_, bus.outFifo_, bus.inFifo_, bus.transactions_);
        ready = false;
        return false;
    }

    bool recover()
    {
        // Re-run the board-level reset as well as the QUP/RMI setup.  The
        // controller may have entered its display-off state when only the bus
        // was reinitialised.
        ready = false;
        ready = probe();
        return ready;
    }

    bool readFrame(DecodedTouchFrame *frame, bool forceFull)
    {
        (void)forceFull;
        uint8_t records[kMaxTouchSlots * 8U] = {};
        const uint16_t bytes = static_cast<uint16_t>(slotsSupported * 8U);
        if (!rmiRead(static_cast<uint16_t>(f12.data + data1Offset), records, bytes)) return false;
        const uint16_t present = static_cast<uint16_t>((1U << slotsSupported) - 1U);
        if (decodeTouchFrame(slotsSupported, present, records, bytes, frame) != 0) return false;
        // A display-off/wake transition can leave the controller returning a
        // stale all-ones object.  Coordinates outside the F12 range are never
        // contacts; discard them instead of publishing phantom touches.
        uint16_t active = 0;
        bool rejected = false;
        frame->active_count = 0;
        for (uint8_t i = 0; i < slotsSupported; ++i) {
            if (!frame->slots[i].valid) continue;
            if (frame->slots[i].x >= maxX || frame->slots[i].y >= maxY) {
                frame->slots[i].valid = false;
                rejected = true;
                continue;
            }
            active |= static_cast<uint16_t>(1U << i);
            ++frame->active_count;
        }
        frame->bitmap = active;
        if (rejected && active == 0U) {
            bus.lastError_ = 0x505;  // invalid F12 coordinates / stale frame
            return false;
        }
        return true;
    }
};

}  // namespace
