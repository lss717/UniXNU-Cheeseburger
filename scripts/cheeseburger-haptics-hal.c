/*
 * CheeseburgerHaptics.driver: a one-channel output AudioServerPlugIn named
 * "Actuator".  iOS sends CoreHaptics and ringer waveforms to this endpoint;
 * each nonzero mono buffer becomes a bounded request to the board's existing
 * PMI8998 haptic state machine through AppleSPUHapticsAudioDriver selector 3.
 *
 * The AudioServerPlugIn ABI surface and its ordering follow the MIT-licensed
 * HakiOS Audio plug-in (userland/audio/audio_plugin.c), trimmed to the single
 * output endpoint this board needs.  The actual motor output, timing, fault
 * handling and shutdown stay in the kernel.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <CoreFoundation/CFPlugInCOM.h>
#include <CoreAudioTypes/CoreAudioTypes.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOReturn.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef UInt32 AudioObjectID;
typedef struct {
    UInt32 mSelector, mScope, mElement;
} AudioObjectPropertyAddress;
typedef struct {
    AudioStreamBasicDescription mFormat;
    AudioValueRange mSampleRateRange;
} AudioStreamRangedDescription;
typedef struct {
    UInt32 mClientID;
    pid_t mProcessID;
    Boolean mIsNativeEndian;
    CFStringRef mBundleID;
} AudioServerPlugInClientInfo;
typedef struct {
    UInt64 mIOCycleCounter;
    UInt32 mNominalIOBufferFrameSize;
    AudioTimeStamp mCurrentTime, mInputTime, mOutputTime;
    Float64 mMasterHostTicksPerFrame, mDeviceHostTicksPerFrame;
} AudioServerPlugInIOCycleInfo;

typedef struct AudioServerPlugInHostInterface AudioServerPlugInHostInterface;
typedef const AudioServerPlugInHostInterface *AudioServerPlugInHostRef;
struct AudioServerPlugInHostInterface {
    OSStatus (*PropertiesChanged)(AudioServerPlugInHostRef, AudioObjectID, UInt32,
                                  const AudioObjectPropertyAddress *);
    OSStatus (*CopyFromStorage)(AudioServerPlugInHostRef, CFStringRef, CFPropertyListRef *);
    OSStatus (*WriteToStorage)(AudioServerPlugInHostRef, CFStringRef, CFPropertyListRef);
    OSStatus (*DeleteFromStorage)(AudioServerPlugInHostRef, CFStringRef);
    OSStatus (*RequestDeviceConfigurationChange)(AudioServerPlugInHostRef, AudioObjectID,
                                                 UInt64, void *);
};

typedef struct AudioServerPlugInDriverInterface AudioServerPlugInDriverInterface;
typedef AudioServerPlugInDriverInterface **AudioServerPlugInDriverRef;
struct AudioServerPlugInDriverInterface {
    void *_reserved;
    HRESULT (*QueryInterface)(void *, REFIID, LPVOID *);
    ULONG (*AddRef)(void *);
    ULONG (*Release)(void *);
    OSStatus (*Initialize)(AudioServerPlugInDriverRef, AudioServerPlugInHostRef);
    OSStatus (*CreateDevice)(AudioServerPlugInDriverRef, CFDictionaryRef,
                             const AudioServerPlugInClientInfo *, AudioObjectID *);
    OSStatus (*DestroyDevice)(AudioServerPlugInDriverRef, AudioObjectID);
    OSStatus (*AddDeviceClient)(AudioServerPlugInDriverRef, AudioObjectID,
                                const AudioServerPlugInClientInfo *);
    OSStatus (*RemoveDeviceClient)(AudioServerPlugInDriverRef, AudioObjectID,
                                   const AudioServerPlugInClientInfo *);
    OSStatus (*PerformDeviceConfigurationChange)(AudioServerPlugInDriverRef, AudioObjectID,
                                                 UInt64, void *);
    OSStatus (*AbortDeviceConfigurationChange)(AudioServerPlugInDriverRef, AudioObjectID,
                                               UInt64, void *);
    Boolean (*HasProperty)(AudioServerPlugInDriverRef, AudioObjectID, pid_t,
                           const AudioObjectPropertyAddress *);
    OSStatus (*IsPropertySettable)(AudioServerPlugInDriverRef, AudioObjectID, pid_t,
                                   const AudioObjectPropertyAddress *, Boolean *);
    OSStatus (*GetPropertyDataSize)(AudioServerPlugInDriverRef, AudioObjectID, pid_t,
                                    const AudioObjectPropertyAddress *, UInt32, const void *,
                                    UInt32 *);
    OSStatus (*GetPropertyData)(AudioServerPlugInDriverRef, AudioObjectID, pid_t,
                                const AudioObjectPropertyAddress *, UInt32, const void *,
                                UInt32, UInt32 *, void *);
    OSStatus (*SetPropertyData)(AudioServerPlugInDriverRef, AudioObjectID, pid_t,
                                const AudioObjectPropertyAddress *, UInt32, const void *,
                                UInt32, const void *);
    OSStatus (*StartIO)(AudioServerPlugInDriverRef, AudioObjectID, UInt32);
    OSStatus (*StopIO)(AudioServerPlugInDriverRef, AudioObjectID, UInt32);
    OSStatus (*GetZeroTimeStamp)(AudioServerPlugInDriverRef, AudioObjectID, UInt32,
                                 Float64 *, UInt64 *, UInt64 *);
    OSStatus (*WillDoIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32,
                                  UInt32, Boolean *, Boolean *);
    OSStatus (*BeginIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32,
                                 UInt32, UInt32, const AudioServerPlugInIOCycleInfo *);
    OSStatus (*DoIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, AudioObjectID,
                              UInt32, UInt32, UInt32, const AudioServerPlugInIOCycleInfo *,
                              void *, void *);
    OSStatus (*EndIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32,
                               UInt32, UInt32, const AudioServerPlugInIOCycleInfo *);
};

#define kAudioServerPlugInTypeUUID CFUUIDGetConstantUUIDWithBytes(NULL, 0x44, 0x3A, 0xBA, 0xB8, \
    0xE7, 0xB3, 0x49, 0x1A, 0xB9, 0x85, 0xBE, 0xB9, 0x18, 0x70, 0x30, 0xDB)
#define kAudioServerPlugInDriverInterfaceUUID CFUUIDGetConstantUUIDWithBytes(NULL, 0xEE, 0xA5, \
    0x77, 0x3D, 0xCC, 0x43, 0x49, 0xF1, 0x8E, 0x00, 0x8F, 0x96, 0xE7, 0xD2, 0x3B, 0x17)

enum {
    kAudioHardwareUnknownPropertyError = 'who?',
    kAudioHardwareBadPropertySizeError = '!siz',
    kAudioHardwareIllegalOperationError = 'nope',
    kAudioHardwareBadObjectError = '!obj',
    kAudioHardwareUnsupportedOperationError = 'unop',
    kAudioDeviceUnsupportedFormatError = '!dat',
    kAudioObjectPropertyScopeGlobal = 'glob',
    kAudioObjectPropertyScopeInput = 'inpt',
    kAudioObjectPropertyScopeOutput = 'outp',
    kAudioObjectClassID = 'aobj',
    kAudioPlugInClassID = 'aplg',
    kAudioDeviceClassID = 'adev',
    kAudioStreamClassID = 'astr',
    kAudioObjectPropertyBaseClass = 'bcls',
    kAudioObjectPropertyClass = 'clas',
    kAudioObjectPropertyOwner = 'stdv',
    kAudioObjectPropertyName = 'lnam',
    kAudioObjectPropertyManufacturer = 'lmak',
    kAudioObjectPropertyOwnedObjects = 'ownd',
    kAudioPlugInPropertyBoxList = 'box#',
    kAudioPlugInPropertyTranslateUIDToBox = 'uidb',
    kAudioPlugInPropertyDeviceList = 'dev#',
    kAudioPlugInPropertyTranslateUIDToDevice = 'uidd',
    kAudioPlugInPropertyResourceBundle = 'rsrc',
    kAudioDevicePropertyDeviceUID = 'uid ',
    kAudioDevicePropertyModelUID = 'muid',
    kAudioDevicePropertyTransportType = 'tran',
    kAudioDevicePropertyRelatedDevices = 'akin',
    kAudioDevicePropertyClockDomain = 'clkd',
    kAudioDevicePropertyDeviceIsAlive = 'livn',
    kAudioDevicePropertyDeviceIsRunning = 'goin',
    kAudioDevicePropertyDeviceCanBeDefaultDevice = 'dflt',
    kAudioDevicePropertyDeviceCanBeDefaultSystemDevice = 'sflt',
    kAudioDevicePropertyLatency = 'ltnc',
    kAudioDevicePropertyStreams = 'stm#',
    kAudioObjectPropertyControlList = 'ctrl',
    kAudioDevicePropertySafetyOffset = 'saft',
    kAudioDevicePropertyNominalSampleRate = 'nsrt',
    kAudioDevicePropertyAvailableNominalSampleRates = 'nsr#',
    kAudioDevicePropertyIsHidden = 'hidn',
    kAudioDevicePropertyPreferredChannelsForStereo = 'dch2',
    kAudioDevicePropertyZeroTimeStampPeriod = 'ring',
    kAudioStreamPropertyIsActive = 'sact',
    kAudioStreamPropertyDirection = 'sdir',
    kAudioStreamPropertyTerminalType = 'term',
    kAudioStreamPropertyStartingChannel = 'schn',
    kAudioStreamPropertyLatency = 'ltnc',
    kAudioStreamPropertyVirtualFormat = 'sfmt',
    kAudioStreamPropertyAvailableVirtualFormats = 'sfma',
    kAudioStreamPropertyPhysicalFormat = 'pft ',
    kAudioStreamPropertyAvailablePhysicalFormats = 'pfta',
    kAudioStreamTerminalTypeSpeaker = 'spkr',
    kAudioServerPlugInIOOperationWriteMix = 'rite',
};

enum {
    OBJECT_PLUGIN = 1,
    OBJECT_ACTUATOR,
    OBJECT_ACTUATOR_OUTPUT,
    OBJECT_LAST = OBJECT_ACTUATOR_OUTPUT,
};

#define ACTUATOR_RATE       48000
#define ACTUATOR_PERIOD     16384
#define TRANSPORT_BUILT_IN  'bltn'
#define MANUFACTURER        CFSTR("cheeseburger")

struct device {
    AudioObjectID object;
    CFStringRef uid;
    AudioObjectID output;
    UInt32 output_channels;
    unsigned running;
    UInt64 anchor;
    UInt64 periods;
};

static struct device actuator = {
    .object = OBJECT_ACTUATOR,
    .uid = CFSTR("Actuator"),
    .output = OBJECT_ACTUATOR_OUTPUT,
    .output_channels = 1,
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t connect_lock = PTHREAD_MUTEX_INITIALIZER;
static AudioServerPlugInHostRef host;
static Float64 ticks_per_frame;
static Boolean stream_active = true;
static io_connect_t haptic_connection = 0;
static UInt64 last_connect_attempt;
static UInt64 audio_frames;
static UInt64 active_writes;
static UInt64 diag_nonzero_writes;
static UInt64 diag_threshold_writes;
static UInt64 diag_io_starts;
static UInt64 diag_will_do_calls;
static UInt32 diag_max_peak;
static int active_logs;

static void
say(const char *format, ...)
{
    char line[256];
    va_list ap;
    int n;
    va_start(ap, format);
    n = vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    if (n > (int)sizeof(line) - 1) n = sizeof(line) - 1;
    if (n > 0) (void)write(2, line, (size_t)n);
}

static void
report_hal(UInt64 stage, UInt64 a, UInt64 b, UInt64 c)
{
    uint64_t inputs[4] = { stage, a, b, c };
    pthread_mutex_lock(&connect_lock);
    if (haptic_connection != 0) {
        (void)IOConnectCallScalarMethod(haptic_connection, 4, inputs, 4, NULL, NULL);
    }
    pthread_mutex_unlock(&connect_lock);
}

static UInt64
diag_pack(void)
{
    return ((diag_nonzero_writes & 0xffffULL) << 48) |
           ((diag_threshold_writes & 0xffffULL) << 32) |
           (UInt64)(diag_max_peak & 0xffffffffU);
}

static UInt64
now_ns(void)
{
    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);
    return mach_absolute_time() * tb.numer / tb.denom;
}

static bool
open_haptic_service(void)
{
    mach_port_t service;
    kern_return_t error;

    pthread_mutex_lock(&connect_lock);
    if (haptic_connection != 0) {
        pthread_mutex_unlock(&connect_lock);
        return true;
    }
    UInt64 now = now_ns();
    if (last_connect_attempt != 0 && now - last_connect_attempt < 1000000000ULL) {
        pthread_mutex_unlock(&connect_lock);
        return false;
    }
    last_connect_attempt = now;
    /* Match the registered instance name, not the shared IOService class. */
    service = IOServiceGetMatchingService(0, IOServiceNameMatching("AppleSPUHapticsAudioDriver"));
    if (service == 0) {
        pthread_mutex_unlock(&connect_lock);
        say("CB-HAL service unavailable\n");
        return false;
    }
    error = IOServiceOpen(service, mach_task_self(), 0, &haptic_connection);
    IOObjectRelease(service);
    if (error != kIOReturnSuccess) {
        haptic_connection = 0;
        pthread_mutex_unlock(&connect_lock);
        say("CB-HAL open failed: %#x\n", error);
        return false;
    }
    pthread_mutex_unlock(&connect_lock);
    say("CB-HAL service open\n");
    return true;
}

static void
close_haptic_service(void)
{
    pthread_mutex_lock(&connect_lock);
    if (haptic_connection != 0) {
        (void)IOServiceClose(haptic_connection);
        haptic_connection = 0;
    }
    pthread_mutex_unlock(&connect_lock);
}

static int
buffer_peak(const int16_t *samples, UInt32 frames)
{
    int peak = 0;
    UInt32 i;
    for (i = 0; i < frames; i++) {
        int value = samples[i];
        if (value < 0) value = -value;
        if (value > peak) peak = value;
    }
    return peak;
}

static void
actuator_submit(const int16_t *samples, UInt32 frames, int peak)
{
    uint64_t inputs[3];
    kern_return_t error;
    (void)samples;

    if (peak < 128) return;
    if (!open_haptic_service()) return;
    inputs[0] = (uint64_t)peak;
    inputs[1] = (uint64_t)frames;
    inputs[2] = ACTUATOR_RATE;
    error = IOConnectCallScalarMethod(haptic_connection, 3, inputs, 3, NULL, NULL);
    report_hal(5, (UInt64)peak, (UInt64)frames, (UInt64)(uint32_t)error);
    if (active_writes < 24) {
        say("CB-HAL write frames=%u peak=%d rc=%#x\n", frames, peak, error);
    }
    if (error == kIOReturnNotOpen || error == kIOReturnNotPermitted ||
        error == kIOReturnUnsupported) {
        close_haptic_service();
    }
}

static struct device *
device_of(AudioObjectID object)
{
    if (object == actuator.object || object == actuator.output) return &actuator;
    return NULL;
}

static AudioStreamBasicDescription
format_of(AudioObjectID stream)
{
    (void)stream;
    return (AudioStreamBasicDescription) {
        .mSampleRate = ACTUATOR_RATE,
        .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
        .mBytesPerPacket = 2,
        .mFramesPerPacket = 1,
        .mBytesPerFrame = 2,
        .mChannelsPerFrame = 1,
        .mBitsPerChannel = 16,
    };
}

static HRESULT
query_interface(void *driver, REFIID uuid, LPVOID *interface)
{
    CFUUIDRef requested = CFUUIDCreateFromUUIDBytes(NULL, uuid);
    Boolean ours = CFEqual(requested, IUnknownUUID) ||
                   CFEqual(requested, kAudioServerPlugInDriverInterfaceUUID);
    CFRelease(requested);
    if (interface == NULL || !ours) return E_NOINTERFACE;
    *interface = driver;
    return S_OK;
}

static ULONG add_ref(void *driver) { (void)driver; return 1; }
static ULONG release_driver(void *driver) { (void)driver; return 1; }

static OSStatus
initialize(AudioServerPlugInDriverRef driver, AudioServerPlugInHostRef the_host)
{
    mach_timebase_info_data_t timebase;
    (void)driver;
    host = the_host;
    mach_timebase_info(&timebase);
    ticks_per_frame = 1e9 * timebase.denom / timebase.numer / ACTUATOR_RATE;
    {
        bool opened = open_haptic_service();
        report_hal(1, opened ? 1U : 0U, 0U, 0U);
    }
    return 0;
}

static OSStatus create_device(AudioServerPlugInDriverRef d, CFDictionaryRef x,
                              const AudioServerPlugInClientInfo *c, AudioObjectID *o)
{ (void)d; (void)x; (void)c; (void)o; return kAudioHardwareUnsupportedOperationError; }
static OSStatus destroy_device(AudioServerPlugInDriverRef d, AudioObjectID o)
{ (void)d; (void)o; return kAudioHardwareUnsupportedOperationError; }
static OSStatus device_client(AudioServerPlugInDriverRef d, AudioObjectID o,
                              const AudioServerPlugInClientInfo *c)
{ (void)d; (void)o; (void)c; return 0; }
static OSStatus configuration_change(AudioServerPlugInDriverRef d, AudioObjectID o,
                                     UInt64 a, void *i)
{ (void)d; (void)o; (void)a; (void)i; return 0; }

struct value {
    UInt32 size;
    bool empty;
    bool string;
    union {
        UInt32 words[4];
        Float64 number;
        AudioValueRange range;
        AudioStreamBasicDescription format;
        AudioStreamRangedDescription ranged;
        CFStringRef string;
    } u;
};

static struct value
property(AudioObjectID object, const AudioObjectPropertyAddress *address,
         UInt32 qualifier_size, const void *qualifier)
{
    UInt32 selector = address->mSelector, scope = address->mScope;
    struct device *d = device_of(object);
    struct value v;
    memset(&v, 0, sizeof(v));
#define WORD(x) (v.u.words[0] = (x), v.size = sizeof(UInt32))
#define LIST(x) (v.u.words[v.size / sizeof(UInt32)] = (x), v.size += sizeof(UInt32))
#define STRING(x) (v.u.string = (x), v.string = true, v.size = sizeof(CFStringRef))
    if (object != OBJECT_PLUGIN && d == NULL) return v;
    switch (selector) {
    case kAudioObjectPropertyBaseClass:
        WORD(kAudioObjectClassID);
        return v;
    case kAudioObjectPropertyClass:
        WORD(object == OBJECT_PLUGIN ? kAudioPlugInClassID :
             object == d->object ? kAudioDeviceClassID : kAudioStreamClassID);
        return v;
    case kAudioObjectPropertyOwner:
        WORD(object == OBJECT_PLUGIN ? 0 : object == d->object ? OBJECT_PLUGIN : d->object);
        return v;
    }
    if (object == OBJECT_PLUGIN) {
        switch (selector) {
        case kAudioObjectPropertyManufacturer: STRING(MANUFACTURER); break;
        case kAudioObjectPropertyOwnedObjects:
        case kAudioPlugInPropertyDeviceList: LIST(OBJECT_ACTUATOR); break;
        case kAudioPlugInPropertyBoxList: v.empty = true; break;
        case kAudioPlugInPropertyTranslateUIDToBox: WORD(0); break;
        case kAudioPlugInPropertyTranslateUIDToDevice:
            WORD(0);
            if (qualifier_size == sizeof(CFStringRef) && qualifier != NULL &&
                *(const CFStringRef *)qualifier != NULL &&
                CFEqual(*(const CFStringRef *)qualifier, actuator.uid)) WORD(OBJECT_ACTUATOR);
            break;
        case kAudioPlugInPropertyResourceBundle: STRING(CFSTR("")); break;
        }
    } else if (object == d->object) {
        switch (selector) {
        case kAudioObjectPropertyManufacturer: STRING(MANUFACTURER); break;
        case kAudioObjectPropertyName:
        case kAudioDevicePropertyDeviceUID:
        case kAudioDevicePropertyModelUID: STRING(d->uid); break;
        case kAudioDevicePropertyTransportType: WORD(TRANSPORT_BUILT_IN); break;
        case kAudioDevicePropertyRelatedDevices: WORD(d->object); break;
        case kAudioDevicePropertyClockDomain:
        case kAudioDevicePropertyLatency:
        case kAudioDevicePropertySafetyOffset:
        case kAudioDevicePropertyIsHidden: WORD(0); break;
        case kAudioDevicePropertyDeviceIsAlive: WORD(1); break;
        case kAudioDevicePropertyDeviceCanBeDefaultDevice:
        case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice: WORD(0); break;
        case kAudioDevicePropertyDeviceIsRunning: WORD(d->running != 0); break;
        case kAudioObjectPropertyOwnedObjects:
        case kAudioDevicePropertyStreams:
            if (scope != kAudioObjectPropertyScopeInput) LIST(d->output);
            v.empty = v.size == 0;
            break;
        case kAudioObjectPropertyControlList: v.empty = true; break;
        case kAudioDevicePropertyNominalSampleRate:
            v.u.number = ACTUATOR_RATE; v.size = sizeof(Float64); break;
        case kAudioDevicePropertyAvailableNominalSampleRates:
            v.u.range.mMinimum = v.u.range.mMaximum = ACTUATOR_RATE;
            v.size = sizeof(AudioValueRange); break;
        case kAudioDevicePropertyPreferredChannelsForStereo:
            v.u.words[0] = 1; v.u.words[1] = 1; v.size = 2 * sizeof(UInt32); break;
        case kAudioDevicePropertyZeroTimeStampPeriod: WORD(ACTUATOR_PERIOD); break;
        }
    } else {
        switch (selector) {
        case kAudioStreamPropertyIsActive: WORD(stream_active); break;
        case kAudioStreamPropertyDirection: WORD(0); break;
        case kAudioStreamPropertyTerminalType: WORD(kAudioStreamTerminalTypeSpeaker); break;
        case kAudioStreamPropertyStartingChannel: WORD(1); break;
        case kAudioStreamPropertyLatency: WORD(0); break;
        case kAudioStreamPropertyVirtualFormat:
        case kAudioStreamPropertyPhysicalFormat:
            v.u.format = format_of(object); v.size = sizeof(AudioStreamBasicDescription); break;
        case kAudioStreamPropertyAvailableVirtualFormats:
        case kAudioStreamPropertyAvailablePhysicalFormats:
            v.u.ranged.mFormat = format_of(object);
            v.u.ranged.mSampleRateRange.mMinimum = v.u.ranged.mSampleRateRange.mMaximum = ACTUATOR_RATE;
            v.size = sizeof(AudioStreamRangedDescription); break;
        }
    }
#undef WORD
#undef LIST
#undef STRING
    return v;
}

static UInt32 unknown_seen[32][3];
static unsigned unknown_count;
static UInt32 query_seen[24][3];
static unsigned query_count;

static void
note_property_query(AudioObjectID object, const AudioObjectPropertyAddress *address)
{
    unsigned i;
    for (i = 0; i < query_count; i++) {
        if (query_seen[i][0] == object && query_seen[i][1] == address->mSelector &&
            query_seen[i][2] == address->mScope) return;
    }
    if (query_count >= 24) return;
    query_seen[query_count][0] = object;
    query_seen[query_count][1] = address->mSelector;
    query_seen[query_count][2] = address->mScope;
    query_count++;
    report_hal(7, object, address->mSelector, address->mScope);
}

static void
unknown_property(AudioObjectID object, const AudioObjectPropertyAddress *address)
{
    unsigned i;
    for (i = 0; i < unknown_count; i++) {
        if (unknown_seen[i][0] == object && unknown_seen[i][1] == address->mSelector &&
            unknown_seen[i][2] == address->mScope) return;
    }
    if (unknown_count >= 32) return;
    unknown_seen[unknown_count][0] = object;
    unknown_seen[unknown_count][1] = address->mSelector;
    unknown_seen[unknown_count][2] = address->mScope;
    unknown_count++;
    report_hal(9, object, address->mSelector, address->mScope);
    say("CB-HAL unknown property object=%u selector=%#x scope=%#x\n",
        object, address->mSelector, address->mScope);
}

static Boolean
has_property(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
             const AudioObjectPropertyAddress *address)
{
    struct value v;
    (void)driver; (void)client;
    if (address == NULL) return false;
    note_property_query(object, address);
    v = property(object, address, 0, NULL);
    if (v.size == 0 && !v.empty) unknown_property(object, address);
    return v.size != 0 || v.empty;
}

static OSStatus
is_property_settable(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                     const AudioObjectPropertyAddress *address, Boolean *settable)
{
    struct device *d = device_of(object);
    if (address == NULL || settable == NULL || !has_property(driver, object, client, address))
        return kAudioHardwareUnknownPropertyError;
    if (object == OBJECT_PLUGIN) *settable = false;
    else if (object == d->object) *settable = address->mSelector == kAudioDevicePropertyNominalSampleRate;
    else *settable = address->mSelector == kAudioStreamPropertyIsActive ||
                    address->mSelector == kAudioStreamPropertyVirtualFormat ||
                    address->mSelector == kAudioStreamPropertyPhysicalFormat;
    return 0;
}

static OSStatus
get_property_data_size(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                       const AudioObjectPropertyAddress *address, UInt32 qualifier_size,
                       const void *qualifier, UInt32 *size)
{
    if (address == NULL || size == NULL || !has_property(driver, object, client, address))
        return object < OBJECT_PLUGIN || object > OBJECT_LAST ?
               kAudioHardwareBadObjectError : kAudioHardwareUnknownPropertyError;
    *size = property(object, address, qualifier_size, qualifier).size;
    return 0;
}

static OSStatus
get_property_data(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                  const AudioObjectPropertyAddress *address, UInt32 qualifier_size,
                  const void *qualifier, UInt32 room, UInt32 *size, void *data)
{
    struct value v;
    if (address == NULL || size == NULL || data == NULL ||
        !has_property(driver, object, client, address))
        return object < OBJECT_PLUGIN || object > OBJECT_LAST ?
               kAudioHardwareBadObjectError : kAudioHardwareUnknownPropertyError;
    pthread_mutex_lock(&lock);
    v = property(object, address, qualifier_size, qualifier);
    pthread_mutex_unlock(&lock);
    if (v.size > room) {
        if (address->mSelector != kAudioObjectPropertyOwnedObjects &&
            address->mSelector != kAudioDevicePropertyStreams &&
            address->mSelector != kAudioPlugInPropertyDeviceList)
            return kAudioHardwareBadPropertySizeError;
        v.size = room - room % sizeof(UInt32);
    }
    memcpy(data, &v.u, v.size);
    if (v.string) CFRetain(v.u.string);
    *size = v.size;
    return 0;
}

static OSStatus
set_property_data(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                  const AudioObjectPropertyAddress *address, UInt32 qualifier_size,
                  const void *qualifier, UInt32 size, const void *data)
{
    Boolean settable = false;
    (void)qualifier_size;
    (void)qualifier;
    if (address == NULL || data == NULL ||
        is_property_settable(driver, object, client, address, &settable) != 0 ||
        !settable) return kAudioHardwareIllegalOperationError;
    report_hal(8, address->mSelector, size, 0U);
    if (address->mSelector == kAudioDevicePropertyNominalSampleRate) {
        return size == sizeof(Float64) && *(const Float64 *)data == ACTUATOR_RATE ?
               0 : kAudioDeviceUnsupportedFormatError;
    }
    if (address->mSelector == kAudioStreamPropertyIsActive) {
        if (size != sizeof(UInt32)) return kAudioHardwareBadPropertySizeError;
        pthread_mutex_lock(&lock);
        stream_active = *(const UInt32 *)data != 0;
        pthread_mutex_unlock(&lock);
        return 0;
    }
    if (size != sizeof(AudioStreamBasicDescription)) return kAudioHardwareBadPropertySizeError;
    {
        const AudioStreamBasicDescription *wanted = data, format = format_of(object);
        return wanted->mSampleRate == format.mSampleRate &&
               wanted->mFormatID == format.mFormatID &&
               wanted->mChannelsPerFrame == format.mChannelsPerFrame &&
               wanted->mBitsPerChannel == format.mBitsPerChannel &&
               (wanted->mFormatFlags & kAudioFormatFlagIsSignedInteger) ?
               0 : kAudioDeviceUnsupportedFormatError;
    }
}

static OSStatus
start_io(AudioServerPlugInDriverRef driver, AudioObjectID object, UInt32 client)
{
    (void)driver; (void)client;
    if (object != actuator.object && object != actuator.output) return kAudioHardwareBadObjectError;
    pthread_mutex_lock(&lock);
    if (actuator.running++ == 0) {
        actuator.anchor = mach_absolute_time();
        actuator.periods = 0;
        audio_frames = 0;
        active_writes = 0;
        diag_nonzero_writes = 0;
        diag_threshold_writes = 0;
        diag_max_peak = 0;
        active_logs = 0;
        (void)open_haptic_service();
        diag_io_starts++;
        report_hal(2, diag_io_starts, actuator.running, stream_active ? 1U : 0U);
    }
    pthread_mutex_unlock(&lock);
    return 0;
}

static OSStatus
stop_io(AudioServerPlugInDriverRef driver, AudioObjectID object, UInt32 client)
{
    (void)driver; (void)client;
    if (object != actuator.object && object != actuator.output) return kAudioHardwareBadObjectError;
    pthread_mutex_lock(&lock);
    if (actuator.running != 0) actuator.running--;
    if (actuator.running == 0) {
        report_hal(6, active_writes, audio_frames, diag_pack());
    }
    pthread_mutex_unlock(&lock);
    return 0;
}

static OSStatus
get_zero_time_stamp(AudioServerPlugInDriverRef driver, AudioObjectID object, UInt32 client,
                    Float64 *sample_time, UInt64 *host_time, UInt64 *seed)
{
    Float64 ticks_per_period = ticks_per_frame * ACTUATOR_PERIOD;
    UInt64 now = mach_absolute_time();
    (void)driver; (void)client;
    if (object != actuator.object && object != actuator.output) return kAudioHardwareBadObjectError;
    pthread_mutex_lock(&lock);
    while (now >= actuator.anchor + (UInt64)((Float64)(actuator.periods + 1) * ticks_per_period))
        actuator.periods++;
    *sample_time = (Float64)actuator.periods * ACTUATOR_PERIOD;
    *host_time = actuator.anchor + (UInt64)((Float64)actuator.periods * ticks_per_period);
    *seed = 1;
    pthread_mutex_unlock(&lock);
    return 0;
}

static OSStatus
will_do_io_operation(AudioServerPlugInDriverRef driver, AudioObjectID object, UInt32 client,
                     UInt32 operation, Boolean *will_do, Boolean *in_place)
{
    (void)driver; (void)object; (void)client;
    *will_do = operation == kAudioServerPlugInIOOperationWriteMix;
    *in_place = true;
    diag_will_do_calls++;
    if (diag_will_do_calls <= 8U) {
        report_hal(3, diag_will_do_calls, operation, *will_do ? 1U : 0U);
    }
    return 0;
}

static OSStatus
begin_end_io_operation(AudioServerPlugInDriverRef driver, AudioObjectID object, UInt32 client,
                       UInt32 operation, UInt32 frames, const AudioServerPlugInIOCycleInfo *cycle)
{
    (void)driver; (void)object; (void)client; (void)operation; (void)frames; (void)cycle;
    return 0;
}

static OSStatus
do_io_operation(AudioServerPlugInDriverRef driver, AudioObjectID object, AudioObjectID stream,
                UInt32 client, UInt32 operation, UInt32 frames,
                const AudioServerPlugInIOCycleInfo *cycle, void *buffer, void *secondary)
{
    (void)driver; (void)object; (void)client; (void)cycle; (void)secondary;
    if (operation != kAudioServerPlugInIOOperationWriteMix ||
        stream != OBJECT_ACTUATOR_OUTPUT || buffer == NULL || frames == 0) return 0;
    audio_frames += frames;
    active_writes++;
    {
        int peak = buffer_peak((const int16_t *)buffer, frames);
        if (peak != 0) diag_nonzero_writes++;
        if (peak >= 128) diag_threshold_writes++;
        if ((UInt32)peak > diag_max_peak) diag_max_peak = (UInt32)peak;
        if (active_writes <= 8U || (peak >= 128 && diag_threshold_writes <= 8U)) {
            report_hal(4, active_writes, audio_frames, diag_pack());
        }
        actuator_submit((const int16_t *)buffer, frames, peak);
    }
    return 0;
}

static AudioServerPlugInDriverInterface interface = {
    NULL, query_interface, add_ref, release_driver, initialize, create_device, destroy_device,
    device_client, device_client, configuration_change, configuration_change, has_property,
    is_property_settable, get_property_data_size, get_property_data, set_property_data,
    start_io, stop_io, get_zero_time_stamp, will_do_io_operation, begin_end_io_operation,
    do_io_operation, begin_end_io_operation,
};
static AudioServerPlugInDriverInterface *driver = &interface;

void *
CheeseburgerHaptics_Create(CFAllocatorRef allocator, CFUUIDRef type)
{
    (void)allocator;
    return CFEqual(type, kAudioServerPlugInTypeUUID) ? &driver : NULL;
}