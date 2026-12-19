// SPDX-License-Identifier: BSD-2-Clause
#pragma once
#include <libkern/c++/OSObject.h>
#include <IOKit/usb/IOUSBDeviceTypes.h>
class IOService;
struct IOUSBDeviceFunctionSetup { UInt8 type, request; UInt16 value, index, length; };
struct IOUSBDeviceControlCompletion {
    OSObject *target;
    void (*action)(OSObject *, void *, IOReturn, UInt64, IOMemoryDescriptor *);
    void *parameter;
};
static_assert(sizeof(IOUSBDeviceFunctionSetup) == 8, "native SETUP packet ABI");
static_assert(sizeof(IOUSBDeviceControlCompletion) == 24, "native control completion ABI");
using IOUSBDeviceControlHandler = bool (*)(OSObject *, const IOUSBDeviceFunctionSetup *,
    IOReturn *, IOMemoryDescriptor **, UInt64 *, IOUSBDeviceControlCompletion *);
using IOUSBDeviceDescriptorHandler = UInt32 (*)(void *, UInt8 *, UInt32, UInt32,
    UInt32, UInt32, UInt32, void *);

class IOUSBDevicePipe final {
    class MetaClass : public OSMetaClass { OSObject *alloc() const APPLE_KEXT_OVERRIDE; };
    alignas(UInt64) [[maybe_unused]] UInt8 opaque[112];
    IOUSBDevicePipe() = delete;
    IOUSBDevicePipe(const IOUSBDevicePipe &) = delete;
    IOUSBDevicePipe &operator=(const IOUSBDevicePipe &) = delete;
    ~IOUSBDevicePipe() = delete;
public:
    static const MetaClass gMetaClass;
    int getDirection();
    IOReturn nativeIO(IOMemoryDescriptor *, UInt64, IOUSBDeviceCompletion *, UInt64 *, UInt32);
    IOReturn nativeAbortGated();
};
class IOUSBDeviceInterface final {
    class MetaClass : public OSMetaClass { OSObject *alloc() const APPLE_KEXT_OVERRIDE; };
    alignas(UInt64) [[maybe_unused]] UInt8 opaque[304];
    IOUSBDeviceInterface() = delete;
    IOUSBDeviceInterface(const IOUSBDeviceInterface &) = delete;
    IOUSBDeviceInterface &operator=(const IOUSBDeviceInterface &) = delete;
    ~IOUSBDeviceInterface() = delete;
public:
    static const MetaClass gMetaClass;
    int getAlternateSettingCount() const;
    int getPipeCountForAlternateSetting(UInt8);
    IOUSBDevicePipe *getPipeForAlternateSetting(int, UInt8);
    int nativeAddAlternateSetting(int, int, int);
    IOUSBDevicePipe *nativeCreatePipe(int, int, int, int, int, int);
    IOReturn nativeSetDescription(const char *);
    IOReturn nativeFinalize();
    IOReturn nativeSetDescriptorHandler(IOUSBDeviceDescriptorHandler, void *);
    IOReturn nativeSetControlHandler(OSObject *, IOUSBDeviceControlHandler);
    IOReturn nativeClearControlHandler(OSObject *);
    IOService *service() { return reinterpret_cast<IOService *>(this); }
    static IOUSBDeviceInterface *fromObject(OSObject *object) {
        return reinterpret_cast<IOUSBDeviceInterface *>(
            OSMetaClassBase::safeMetaCast(object, &gMetaClass));
    }
};
static_assert(sizeof(IOUSBDevicePipe) == 112, "20G81 pipe opaque storage");
static_assert(sizeof(IOUSBDeviceInterface) == 304, "20G81 interface opaque storage");
