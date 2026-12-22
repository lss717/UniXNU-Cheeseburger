// SPDX-License-Identifier: BSD-2-Clause-Patent
// Cheeseburger H6ISP.mediacapture flashlight bridge for iOS 16.6.1 (20G81).
//
// FigFlashlight talks to BWFigCaptureDeviceVendor under the client name
// "FigFlashlight".  This plug-in replaces those six vendor methods so that
// flashlight asks reach our AppleH6CamIn user client without advertising a
// camera.  It deliberately exports no H6ISPCaptureDeviceCreate symbol: the
// capture stack keeps its existing no-camera path, while AVFlashlight gets a
// token device and a TorchLevel stream.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <os/log.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef CHEESEBURGER_TORCH_PLUGIN_HOST
typedef mach_port_t io_object_t;
typedef io_object_t io_service_t;
typedef io_object_t io_connect_t;
extern const mach_port_t kIOMainPortDefault;
CFMutableDictionaryRef IOServiceMatching(const char *name);
io_service_t IOServiceGetMatchingService(mach_port_t main_port,
                                         CFDictionaryRef matching);
kern_return_t IOServiceOpen(io_service_t service, task_port_t owner,
                            uint32_t type, io_connect_t *connect);
kern_return_t IOConnectCallScalarMethod(mach_port_t connection,
                                        uint32_t selector,
                                        const uint64_t *input,
                                        uint32_t input_count,
                                        uint64_t *output,
                                        uint32_t *output_count);
kern_return_t IOObjectRelease(io_object_t object);
#endif

#define CHEESEBURGER_TORCH_SERVICE "AppleH6CamIn"
#define CHEESEBURGER_TORCH_PROCESS "mediaserverd"
#define CHEESEBURGER_TORCH_SELECTOR 0u
#define CHEESEBURGER_TORCH_UNSUPPORTED (-12787)
#define CHEESEBURGER_TORCH_FAILED      (-12780)

/* 20G81 asks this question before it will bind TorchLevel to the stream. */
#define CHEESEBURGER_TORCH_HIGH_CURRENT_KEY "HighCurrentTorchEnabled"

static void *torch_placeholder_create(void)
{
    return NULL;
}

static io_connect_t torch_connect(void)
{
    static io_connect_t connection;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
#ifdef CHEESEBURGER_TORCH_PLUGIN_HOST
        connection = 0;
#else
        const io_service_t service = IOServiceGetMatchingService(
            kIOMainPortDefault, IOServiceMatching(CHEESEBURGER_TORCH_SERVICE));
        if (service == 0) return;
        if (IOServiceOpen(service, mach_task_self(), 0, &connection) != KERN_SUCCESS)
            connection = 0;
        IOObjectRelease(service);
#endif
    });
    return connection;
}

static int torch_kernel_set(uint32_t level)
{
#ifndef CHEESEBURGER_TORCH_PLUGIN_HOST
    const io_connect_t connection = torch_connect();
    if (connection == 0) return -1;
    const uint64_t scalar = level;
    return IOConnectCallScalarMethod(connection, CHEESEBURGER_TORCH_SELECTOR,
                                     &scalar, 1, NULL, NULL) == KERN_SUCCESS ? 0 : -1;
#else
    (void)level;
    return 0;
#endif
}

static uint32_t torch_level(float value)
{
    if (!(value > 0.0f)) return 0U;       // also catches NaN
    if (value >= 1.0f) return 1000U;
    const uint32_t level = (uint32_t)(value * 1000.0f + 0.5f);
    return level ? level : 1U;
}

static CFStringRef gTorchLevelKey;
static CFStringRef gHighCurrentTorchKey;
static NSMutableSet *gClients;
static ptrdiff_t gDeviceCreateFunctionOffset = -1;

static BOOL is_flashlight_client(int client)
{
    @synchronized (gClients) {
        return [gClients containsObject:@(client)];
    }
}

@interface CheeseburgerTorchDevice : NSObject
@end
@implementation CheeseburgerTorchDevice
@end

@interface CheeseburgerTorchStream : NSObject
- (NSDictionary *)supportedProperties;
- (int)setProperty:(CFStringRef)key value:(id)value;
@end
@implementation CheeseburgerTorchStream
- (NSDictionary *)supportedProperties
{
    /* 20G81's _flashlight_setupDevice rejects a stream unless this key is
     * present, then sets it before binding TorchLevel.  This board has only
     * the regular torch path, so advertise it but always use regular current. */
    NSString *key = (NSString *)gHighCurrentTorchKey;
    return [NSDictionary dictionaryWithObject:@NO forKey:key];
}
- (int)setProperty:(CFStringRef)key value:(id)value
{
    if (key && gHighCurrentTorchKey && CFEqual(key, gHighCurrentTorchKey)) {
        return 0;
    }
    if (!key || !gTorchLevelKey || !CFEqual(key, gTorchLevelKey) ||
        ![value respondsToSelector:@selector(floatValue)]) {
        return CHEESEBURGER_TORCH_UNSUPPORTED;
    }
    const int rc = torch_kernel_set(torch_level([value floatValue]));
    if (rc != 0) {
        os_log_error(OS_LOG_DEFAULT,
                     "CheeseburgerTorch: kernel refused TorchLevel %.4f",
                     [value floatValue]);
        return CHEESEBURGER_TORCH_FAILED;
    }
    return 0;
}
@end

typedef id (*InitImp)(id, SEL, void *);
typedef int (*RegisterImp)(id, SEL, int, id, int, BOOL, BOOL, id);
typedef void (*UnregisterCallbacksImp)(id, SEL, int);
typedef id (*CopyDeviceImp)(id, SEL, int, BOOL, int *);
typedef id (*CopyStreamImp)(id, SEL, int, int, id);
typedef void (*TakeBackImp)(id, SEL, id, int, BOOL);
typedef BOOL (*ActiveImp)(id, SEL, id);

static InitImp gInit;
static RegisterImp gRegister;
static UnregisterCallbacksImp gUnregisterCallbacks;
static CopyDeviceImp gCopyDevice;
static CopyStreamImp gCopyStream;
static TakeBackImp gTakeBack;
static ActiveImp gActive;

static id torch_init(id self, SEL cmd, void *createFunction)
{
    /* 20G81's +sharedCaptureDeviceVendor passes the result of its device
     * factory probe to -initWithDeviceCreateFunction:.  With no supported
     * camera that probe is NULL and the original init returns nil, so
     * FigFlashlight never sees a vendor.  Pass a never-called placeholder
     * through the check, then restore the ivar to NULL so no camera device
     * is advertised. */
    const BOOL injected = createFunction == NULL;
    id object = gInit(self, cmd, injected ? (void *)&torch_placeholder_create
                                          : createFunction);
    if (object && injected && gDeviceCreateFunctionOffset >= 0) {
        *(void **)((uint8_t *)object + gDeviceCreateFunctionOffset) = NULL;
    }
    return object;
}

static int torch_register(id self, SEL cmd, int pid, id description, int priority,
                          BOOL steal, BOOL share, id handler)
{
    const int client = gRegister(self, cmd, pid, description, priority, steal, share, handler);
    if ([description isKindOfClass:[NSString class]] &&
        [description isEqualToString:@"FigFlashlight"]) {
        @synchronized (gClients) {
            [gClients addObject:@(client)];
        }
    }
    return client;
}

static void torch_unregister_callbacks(id self, SEL cmd, int client)
{
    @synchronized (gClients) {
        [gClients removeObject:@(client)];
    }
    gUnregisterCallbacks(self, cmd, client);
}

static id torch_copy_device(id self, SEL cmd, int client, BOOL inform, int *error)
{
    if (!is_flashlight_client(client))
        return gCopyDevice(self, cmd, client, inform, error);
    if (error) *error = 0;
    return [[CheeseburgerTorchDevice alloc] init];
}

static id torch_copy_stream(id self, SEL cmd, int position, int type, id device)
{
    if (![device isKindOfClass:[CheeseburgerTorchDevice class]])
        return gCopyStream(self, cmd, position, type, device);
    (void)position;
    (void)type;
    return [[CheeseburgerTorchStream alloc] init];
}

static void torch_take_back(id self, SEL cmd, id device, int client, BOOL inform)
{
    if (![device isKindOfClass:[CheeseburgerTorchDevice class]])
        gTakeBack(self, cmd, device, client, inform);
}

static BOOL torch_active(id self, SEL cmd, id device)
{
    return [device isKindOfClass:[CheeseburgerTorchDevice class]]
        ? YES : gActive(self, cmd, device);
}

static int torch_plugin_install(void)
{
    if (gInit) return 0;
    Class vendor = objc_getClass("BWFigCaptureDeviceVendor");
    if (!vendor) return -1;

    Ivar createFunction = class_getInstanceVariable(vendor, "_deviceCreateFunction");
    if (!createFunction) return -2;
    gDeviceCreateFunctionOffset = ivar_getOffset(createFunction);

    const CFStringRef *exported = dlsym(RTLD_DEFAULT,
                                        "kFigCaptureStreamProperty_TorchLevel");
    gTorchLevelKey = (exported && *exported) ? *exported : CFSTR("TorchLevel");
    gHighCurrentTorchKey = CFSTR(CHEESEBURGER_TORCH_HIGH_CURRENT_KEY);
    gClients = [[NSMutableSet alloc] init];

    /* Exact 20G81 selectors.  Do not require selectors from another OS. */
    static const char *const names[6] = {
        "initWithDeviceCreateFunction:",
        ("registerClientWithPID:clientDescription:clientPriority:"
         "canStealFromClientsWithSamePriority:deviceSharingWithOtherClientsAllowed:"
         "deviceAvailabilityChangedHandler:"),
        "copyDeviceForClient:informClientWhenDeviceAvailableAgain:error:",
        "copyStreamForFlashlightWithPosition:deviceType:forDevice:",
        "takeBackDevice:forClient:informClientWhenDeviceAvailableAgain:",
        "activeDeviceEquals:",
    };
    Method methods[6];
    for (unsigned i = 0; i < 6; ++i) {
        methods[i] = class_getInstanceMethod(vendor, sel_registerName(names[i]));
        if (!methods[i]) return -(int)(i + 3U);
    }
    Method unregister = class_getInstanceMethod(
        vendor, sel_registerName("unregisterCallbacksForClient:"));

    gInit = (InitImp)method_setImplementation(methods[0], (IMP)torch_init);
    gRegister = (RegisterImp)method_setImplementation(methods[1], (IMP)torch_register);
    gCopyDevice = (CopyDeviceImp)method_setImplementation(methods[2], (IMP)torch_copy_device);
    gCopyStream = (CopyStreamImp)method_setImplementation(methods[3], (IMP)torch_copy_stream);
    gTakeBack = (TakeBackImp)method_setImplementation(methods[4], (IMP)torch_take_back);
    gActive = (ActiveImp)method_setImplementation(methods[5], (IMP)torch_active);
    if (unregister) {
        gUnregisterCallbacks = (UnregisterCallbacksImp)method_setImplementation(
            unregister, (IMP)torch_unregister_callbacks);
    }
    return 0;
}

#ifndef CHEESEBURGER_TORCH_PLUGIN_HOST
__attribute__((constructor)) static void cheeseburger_torch_load(void)
{
    if (strcmp(getprogname(), CHEESEBURGER_TORCH_PROCESS) == 0) {
        const int rc = torch_plugin_install();
        os_log(OS_LOG_DEFAULT,
               "CheeseburgerTorch: loaded in mediaserverd install=%d", rc);
        // Open the user client and force a known-off state at media-service
        // start.  This also makes COM show whether the bridge was reached.
        if (rc == 0) (void)torch_kernel_set(0U);
    }
}
#endif
