// SPDX-License-Identifier: BSD-2-Clause
#pragma once
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOCommandGate.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOMapper.h>
#include <IOKit/IOLocks.h>
#include "USBMMIO.h"
#include "USBPlatform.h"
#include "DWC3Core.h"

// Provider published to QcomUSBDevice.  The concrete CheeseburgerUsb subclass
// maps the firmware-handoff DWC3/QSCRATCH windows and supplies one workloop.
class QcomUSBController : public IOService {
    OSDeclareDefaultStructors(QcomUSBController);
protected:
    IOWorkLoop *fLoop = nullptr;
    IOMemoryMap *fCoreMap = nullptr;
    IOMemoryMap *fScratchMap = nullptr;
    USB::MMIO *fRegisters = nullptr;
    USB::MMIO *fScratch = nullptr;
    DWC3::Core<USB::MMIO> *fCore = nullptr;
    USB::PlatformContract fResources{};
    UInt64 fEpoch = 1;
    IOService *fClient = nullptr;
    bool fOpened = false, fStopping = false;
public:
    virtual USB::Role role() const { return USB::Role::Device; }
    virtual UInt64 epoch() const { return fEpoch; }
    virtual USB::PlatformContract resourceContract() const { return fResources; }
    virtual IOMapper *copyDeviceMapper() const { return nullptr; }
    virtual bool accepts(IOService *client, UInt64 epoch) const {
        return fOpened && !fStopping && client != nullptr && client == fClient && epoch == fEpoch;
    }
    virtual bool dmaIsolated() const { return false; }
    virtual bool dmaRecoveryReady() const { return false; }
    virtual void reportFault(IOService *, UInt64) {}
    virtual bool open(IOService *client) {
        if (!client || fOpened || fStopping) return false;
        fClient = client; client->retain(); fOpened = true; return true;
    }
    virtual void close(IOService *client) {
        if (client && client == fClient) { client->release(); fClient = nullptr; }
        fOpened = false;
    }
    virtual USB::MMIO *registers(IOService *client, UInt64 epoch) const {
        return accepts(client, epoch) ? fRegisters : nullptr;
    }
    virtual DWC3::Core<USB::MMIO> *deviceCore(IOService *client, UInt64 epoch) const {
        return accepts(client, epoch) ? fCore : nullptr;
    }
    /* Board handoff hooks for the QSCRATCH glue around the DWC3 core. */
    virtual UInt32 scratchRead(UInt32 offset) const { (void)offset; return 0xffffffffU; }
    virtual UInt32 phyRead(UInt32 offset) const { (void)offset; return 0xffffffffU; }
    virtual void prepareDeviceHandoff() {}
    IOWorkLoop *getWorkLoop() const APPLE_KEXT_OVERRIDE { return fLoop; }
};
