// SPDX-License-Identifier: BSD-2-Clause
#pragma once
#include <IOKit/IOService.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/usb/IOUSBDeviceTypes.h>
#include <IOKit/usb/IOUSBDeviceControlRequest.h>

class IOUSBDeviceController : public IOService {
    OSDeclareAbstractStructors(IOUSBDeviceController);
protected:
    UInt8 nativeState[368];
    struct USB3LinkPolicy { unsigned u1SEL=0,u1PEL=0,u2SEL=0,u2PEL=0; bool u1Enabled=false,u2Enabled=false; };
    OSArray *nativeDeviceCapabilities() const { return nullptr; }
    bool copyUSB3LinkPolicy(USB3LinkPolicy &) const { return false; }
public:
    void free() APPLE_KEXT_OVERRIDE;
    IOReturn setProperties(OSObject *) APPLE_KEXT_OVERRIDE;
    bool start(IOService *) APPLE_KEXT_OVERRIDE;
    void stop(IOService *) APPLE_KEXT_OVERRIDE;
    IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) APPLE_KEXT_OVERRIDE;

    virtual IOUSBDevicePipe *createPipe(tCreatePipeParameters &); // 168
    virtual IOReturn activatePipe(IOUSBDevicePipe *); // 169
    virtual IOReturn deactivatePipe(IOUSBDevicePipe *); // 170
    virtual UInt16 getAddress() const; // 171
    virtual IOReturn createPipeGated(tCreatePipeParameters &, IOUSBDevicePipe *&); // 172
    virtual IOReturn activatePipeGated(IOUSBDevicePipe *); // 173
    virtual IOReturn deactivatePipeGated(IOUSBDevicePipe *); // 174
    virtual void nativeSlot175(UInt32) = 0; // 175
    virtual void nativeSlot176(); // 176
    virtual IOReturn goOnBus(bool) = 0; // 177
    virtual IOReturn handleUserlandCommand(OSString *, OSObject *); // 178
    virtual bool connectedWithAccessoryCable() = 0; // 179
    virtual void handleStallEndpoint(int, bool) = 0; // 180
    virtual void handleAbortEndpoint(int) = 0; // 181
    virtual void handleSetAddressPreStatusPhase(int) = 0; // 182
    virtual void handleSetAddressPostStatusPhase(int) = 0; // 183
    virtual UInt32 getConnectionSpeed() = 0; // 184
    virtual IOReturn provideEndpointIDsForConfiguration(OSArray *, UInt8 *) = 0; // 185
    virtual void prepareConfiguration(OSArray *) = 0; // 186
    virtual IOReturn activateEndpoint(int, int, int, int, tIOUSBDeviceInterfacePipeProperty) = 0; // 187
    virtual void deactivateEndpoint(int) = 0; // 188
    virtual IOBufferMemoryDescriptor *createIOBuffer(UInt32, UInt64) = 0; // 189
    virtual uintptr_t nativeSlot190(); // 190
    virtual uintptr_t nativeSlot191(); // 191
    virtual bool isEndpointStalled(int) = 0; // 192
    virtual void resetEndpointDataToggle(int) = 0; // 193
    virtual void nativeSlot194(UInt32); // 194
    virtual void handleUSBSuspend(); // 195
    virtual void handleUSBReset(); // 196
    virtual void handleUSBConnectionDone(); // 197
    virtual void nativeSlot199() = 0; // 198 forced disconnect
    virtual uintptr_t nativeSlot200(); // 199
    virtual uintptr_t nativeSlot201(); // 200
    virtual IOReturn doRemoteWakeGated() = 0; // 201
    virtual IOReturn nativeSlot203(UInt32); // 202
    virtual void handleUSBCableConnect(); // 203
    virtual void handleUSBCableDisconnect(); // 204
    virtual uintptr_t nativeSlot206(); // 205
    virtual UInt32 getMaxSpeedCapability(); // 206
    virtual UInt8 getDeviceAddress(); // 207
    virtual uintptr_t nativeSlot210(); // 208
    virtual uintptr_t nativeSlot211(); // 209
    virtual uintptr_t nativeSlot212(); // 210
    virtual uintptr_t nativeSlot213(); // 211
    virtual uintptr_t nativeSlot214(); // 212
    virtual void handleControlRequestStateChange(IOUSBDeviceControlRequest::tControlRequestState,
        IOUSBDeviceControlRequest::tControlRequestState); // 213
    virtual uintptr_t nativeSlot215(); // 214
    virtual uintptr_t nativeSlot217(); // 215
    virtual uintptr_t nativeSlot218(); // 216
    virtual uintptr_t nativeSlot219(); // 217
    virtual uintptr_t nativeSlot220(); // 218
    virtual uintptr_t nativeSlot221(); // 219
    virtual uintptr_t nativeSlot222(); // 220
    virtual IOUSBDeviceControlRequest *createControlRequestTracker(); // 221
    virtual uintptr_t nativeSlot224(); // 222
    virtual IOReturn io(int, IOMemoryDescriptor *, IOByteCount, IOUSBDeviceCompletion *, UInt64 *, UInt32); // 223
    virtual IOReturn ioIsoc(int, IOMemoryDescriptor *, UInt32, IOUSBDeviceIsocFrame *, IOUSBDeviceIsocCompletion *); // 224
    virtual IOReturn ioGated(_IOUSBDeviceIORequestTag *) = 0; // 225
    virtual _IOUSBDeviceIORequestTag *allocateRequest(); // 226
    virtual void freeRequest(_IOUSBDeviceIORequestTag *); // 227
    virtual IODMACommand *getDMACommand(); // 228
    virtual uintptr_t nativeSlot232(); // 229
    virtual IOReturn nativeSlot233(UInt32, UInt32); // 230
    virtual IOReturn nativeSlot234(UInt32 *); // 231

    void completeEndpointIO(_IOUSBDeviceIORequestTag *);
    void readyForHost();
};
static_assert(sizeof(IOUSBDeviceController) == 504, "20G81 device controller instance ABI");
