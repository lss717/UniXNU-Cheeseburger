// SPDX-License-Identifier: BSD-2-Clause
#pragma once
#include <IOKit/IOTypes.h>
#include <libkern/c++/OSObject.h>
class IOUSBDeviceController;

class IOUSBDeviceControlRequest : public OSObject {
    OSDeclareDefaultStructors(IOUSBDeviceControlRequest);
protected:
    alignas(UInt64) UInt8 nativeState[144];
public:
    enum tControlRequestState : UInt32;
    void free() APPLE_KEXT_OVERRIDE;
    virtual bool initWithControllerOptions(IOUSBDeviceController *, int inEndpoint, int outEndpoint, UInt32);
    virtual uintptr_t nativeSlot16();
    virtual uintptr_t nativeSlot17();
    virtual void stop();

    static IOUSBDeviceControlRequest *withControllerOptions(IOUSBDeviceController *, int, int, UInt32);
    void inputSetupPacket(UInt8 *);
    IOReturn processSetupPacket();
    void inputDataPacket(UInt8 *, UInt64);
    void reset();
};
static_assert(sizeof(IOUSBDeviceControlRequest) == 160, "20G81 control-request instance ABI");
