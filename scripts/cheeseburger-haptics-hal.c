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
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOReturn.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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
    kAudioSelectorControlClassID = 'slct',
    kAudioDataSourceControlClassID = 'dsrc',
    kAudioSelectorControlPropertyCurrentItem = 'scci',
    kAudioSelectorControlPropertyAvailableItems = 'scai',
    kAudioSelectorControlPropertyItemName = 'scin',
    kAudioLevelControlClassID = 'levl',
    kAudioVolumeControlClassID = 'vlme',
    kAudioControlPropertyScope = 'cscp',
    kAudioControlPropertyElement = 'celm',
    kAudioLevelControlPropertyScalarValue = 'lcsv',
    kAudioLevelControlPropertyDecibelValue = 'lcdv',
    kAudioLevelControlPropertyDecibelRange = 'lcdr',
    kAudioLevelControlPropertyConvertScalarToDecibels = 'lcsd',
    kAudioLevelControlPropertyConvertDecibelsToScalar = 'lcds',
    kAudioStreamTerminalTypeMicrophone = 'micr',
    kAudioServerPlugInIOOperationReadInput = 'read',
};

enum {
    OBJECT_PLUGIN = 1,
    OBJECT_SPEAKER, OBJECT_SPEAKER_OUTPUT, OBJECT_SPEAKER_INPUT,
    OBJECT_HAWKING, OBJECT_HAWKING_INPUT,
    OBJECT_ACTUATOR, OBJECT_ACTUATOR_OUTPUT,
    OBJECT_CODEC, OBJECT_CODEC_INPUT,
    OBJECT_SPEAKER_VOLUME,
    OBJECT_CODEC_SOURCE,
    OBJECT_LAST = OBJECT_CODEC_SOURCE,
};

#define ACTUATOR_RATE       48000
#define ACTUATOR_PERIOD     16384
#define TRANSPORT_BUILT_IN  'bltn'
#define MANUFACTURER        CFSTR("cheeseburger")
#define MIC_SOURCE          'imic'
#define VOLUME_RANGE_DB     48.0
#define HOME_HAPTIC_TYPE_MIN 1U
#define HOME_HAPTIC_TYPE_MAX 3U

struct device {
    AudioObjectID object;
    CFStringRef uid;
    AudioObjectID output;
    AudioObjectID input;
    UInt32 output_channels;
    UInt32 input_channels;
    unsigned running;
    UInt64 anchor;
    UInt64 periods;
    bool output_active;
};

/*
 * VirtualAudio enumerates the built-in HAL devices by UID.  The actuator is
 * the only endpoint backed by hardware in this bring-up.  The other three are
 * silent route companions: VirtualAudio's D21/D22 routing database requires
 * Speaker and Hawking to instantiate the built-in route and asks Codec for an
 * input data source before accepting the microphone port.  They never claim a
 * hardware transfer; their PCM buffers are consumed or filled with silence.
 */
static struct device devices[] = {
    { .object = OBJECT_SPEAKER, .uid = CFSTR("Speaker"),
      .output = OBJECT_SPEAKER_OUTPUT, .input = OBJECT_SPEAKER_INPUT,
      .output_channels = 2, .input_channels = 2 },
    { .object = OBJECT_HAWKING, .uid = CFSTR("Hawking"),
      .input = OBJECT_HAWKING_INPUT, .input_channels = 1 },
    { .object = OBJECT_ACTUATOR, .uid = CFSTR("Actuator"),
      .output = OBJECT_ACTUATOR_OUTPUT, .output_channels = 1 },
    { .object = OBJECT_CODEC, .uid = CFSTR("Codec"),
      .input = OBJECT_CODEC_INPUT, .input_channels = 1 },
};
#define DEVICE_COUNT (sizeof(devices) / sizeof(devices[0]))

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t connect_lock = PTHREAD_MUTEX_INITIALIZER;
static AudioServerPlugInHostRef host;
static Float64 ticks_per_frame;
static Boolean inactive[OBJECT_LAST + 1];
static Float32 speaker_volume = 1.0f;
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
static volatile int home_type_watcher_started;

static bool open_haptic_service(void);
static void close_haptic_service(void);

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

static bool
value_as_home_type(CFTypeRef value, UInt32 *type)
{
    SInt64 number = 0;
    if (value == NULL || type == NULL || CFGetTypeID(value) != CFNumberGetTypeID())
        return false;
    if (!CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &number))
        return false;
    if (number < (SInt64)HOME_HAPTIC_TYPE_MIN || number > (SInt64)HOME_HAPTIC_TYPE_MAX)
        return false;
    *type = (UInt32)number;
    return true;
}

static bool
read_plist_home_type(const char *path, UInt32 *type)
{
    int fd = -1;
    struct stat st;
    char *bytes = NULL;
    CFDataRef data = NULL;
    CFPropertyListRef plist = NULL;
    bool found = false;
    if (path == NULL || type == NULL) return false;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 4 * 1024 * 1024) {
        close(fd);
        return false;
    }
    bytes = (char *)malloc((size_t)st.st_size);
    if (bytes == NULL) {
        close(fd);
        return false;
    }
    {
        ssize_t total = 0;
        while (total < st.st_size) {
            ssize_t n = read(fd, bytes + total, (size_t)st.st_size - (size_t)total);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            total += n;
        }
        close(fd);
        if (total != st.st_size) {
            free(bytes);
            return false;
        }
        data = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)bytes, (CFIndex)total);
    }
    free(bytes);
    if (data == NULL) return false;
    plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data,
                                         kCFPropertyListImmutable, NULL, NULL);
    CFRelease(data);
    if (plist != NULL && CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
        CFTypeRef value = CFDictionaryGetValue((CFDictionaryRef)plist,
                                               CFSTR("SBButtonForceFeel"));
        found = value_as_home_type(value, type);
        if (!found) {
            value = CFDictionaryGetValue((CFDictionaryRef)plist,
                                         CFSTR("homeButtonHapticType"));
            found = value_as_home_type(value, type);
        }
    }
    if (plist != NULL) CFRelease(plist);
    return found;
}

static bool
copy_pref_home_type(CFStringRef key, UInt32 *type)
{
    CFPropertyListRef value = CFPreferencesCopyValue(
        key, CFSTR("com.apple.springboard"),
        kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    if (value == NULL) {
        value = CFPreferencesCopyValue(
            key, CFSTR("com.apple.springboard"),
            kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
    }
    if (value == NULL) return false;
    const bool ok = value_as_home_type(value, type);
    CFRelease(value);
    return ok;
}

static bool
read_home_haptic_type(UInt32 *type)
{
    if (type == NULL) return false;
    if (copy_pref_home_type(CFSTR("SBButtonForceFeel"), type) ||
        copy_pref_home_type(CFSTR("homeButtonHapticType"), type)) {
        return true;
    }
    return read_plist_home_type(
               "/var/mobile/Library/Preferences/com.apple.springboard.plist", type) ||
           read_plist_home_type(
               "/private/var/mobile/Library/Preferences/com.apple.springboard.plist", type);
}

static kern_return_t
send_home_haptic_type(UInt32 type)
{
    uint64_t input = (uint64_t)type;
    kern_return_t error = kIOReturnNotOpen;
    if (!open_haptic_service()) return error;
    pthread_mutex_lock(&connect_lock);
    if (haptic_connection != 0) {
        error = IOConnectCallScalarMethod(haptic_connection, 5, &input, 1, NULL, NULL);
    }
    pthread_mutex_unlock(&connect_lock);
    if (error == kIOReturnNotOpen || error == kIOReturnNotPermitted ||
        error == kIOReturnUnsupported) {
        close_haptic_service();
    }
    return error;
}

static UInt64
matching_count(CFMutableDictionaryRef dictionary)
{
    io_iterator_t iterator = 0;
    io_object_t object;
    UInt64 count = 0;
    if (dictionary == NULL ||
        IOServiceGetMatchingServices(0, dictionary, &iterator) != kIOReturnSuccess)
        return 0;
    while ((object = IOIteratorNext(iterator)) != 0) {
        count++;
        IOObjectRelease(object);
    }
    IOObjectRelease(iterator);
    return count;
}

static UInt64
matching_pair(const char *name)
{
    UInt64 class_count = matching_count(IOServiceMatching(name));
    UInt64 name_count = matching_count(IOServiceNameMatching(name));
    return (class_count << 32) | (name_count & 0xffffffffULL);
}

static void
query_virtual_actuator_once(
    OSStatus (*get_size)(AudioObjectID, const AudioObjectPropertyAddress *, UInt32, const void *, UInt32 *),
    OSStatus (*get_data)(AudioObjectID, const AudioObjectPropertyAddress *, UInt32, const void *, UInt32 *, void *),
    UInt64 stage)
{
    AudioObjectID device = 0;
    OSStatus translate_status = kIOReturnNotReady;
    OSStatus calibration_status = kIOReturnNotReady;
    UInt32 calibration_size = 0;
    if (get_data != NULL) {
        CFStringRef uid = CFSTR("VirtualAudioDevice_Actuator");
        AudioObjectPropertyAddress address = {
            .mSelector = 'uidd', .mScope = kAudioObjectPropertyScopeGlobal, .mElement = 0
        };
        UInt32 size = sizeof(device);
        translate_status = get_data(1, &address, sizeof(uid), &uid, &size, &device);
        if (translate_status == 0 && device != 0 && get_size != NULL) {
            AudioObjectPropertyAddress calibration = {
                .mSelector = 0x64616370U, /* kVirtualAudioPortPropertyCalibrationData */
                .mScope = kAudioObjectPropertyScopeOutput, .mElement = 0
            };
            calibration_status = get_size(device, &calibration, 0, NULL, &calibration_size);
        }
    }
    report_hal(stage, device, (UInt32)translate_status,
               ((UInt64)(UInt32)calibration_status << 32) | calibration_size);
}

static void *
probe_virtual_actuator(void *unused)
{
    typedef OSStatus (*get_size_fn)(AudioObjectID, const AudioObjectPropertyAddress *, UInt32, const void *, UInt32 *);
    typedef OSStatus (*get_data_fn)(AudioObjectID, const AudioObjectPropertyAddress *, UInt32, const void *, UInt32 *, void *);
    void *audio = dlopen("/System/Library/Frameworks/CoreAudio.framework/CoreAudio", RTLD_LAZY | RTLD_LOCAL);
    void *lookup = audio != NULL ? audio : RTLD_DEFAULT;
    get_size_fn get_size = (get_size_fn)dlsym(lookup, "AudioObjectGetPropertyDataSize");
    get_data_fn get_data = (get_data_fn)dlsym(lookup, "AudioObjectGetPropertyData");
    (void)unused;
    sleep(5);
    query_virtual_actuator_once(get_size, get_data, 14);
    sleep(8);
    query_virtual_actuator_once(get_size, get_data, 15);
    {
        AudioObjectPropertyAddress all = {
            .mSelector = 'dev#', .mScope = kAudioObjectPropertyScopeGlobal, .mElement = 0
        };
        UInt32 all_size = 0;
        OSStatus all_status = get_size != NULL ?
            get_size(1, &all, 0, NULL, &all_size) : kIOReturnNotReady;
        report_hal(16, all_size, (UInt32)all_status, 0);
    }
    if (get_data != NULL) {
        CFStringRef uid = CFSTR("VirtualAudioDevice_Default");
        AudioObjectPropertyAddress address = {
            .mSelector = 'uidd', .mScope = kAudioObjectPropertyScopeGlobal, .mElement = 0
        };
        AudioObjectID default_device = 0;
        UInt32 size = sizeof(default_device);
        OSStatus status = get_data(1, &address, sizeof(uid), &uid, &size, &default_device);
        report_hal(17, default_device, (UInt32)status, 0);
    }
    if (get_data != NULL) {
        AudioObjectPropertyAddress all = {
            .mSelector = 'dev#', .mScope = kAudioObjectPropertyScopeGlobal, .mElement = 0
        };
        AudioObjectID list[16];
        UInt32 list_size = sizeof(list);
        OSStatus list_status = get_data(1, &all, 0, NULL, &list_size, list);
        UInt32 count = list_status == 0 ? list_size / sizeof(AudioObjectID) : 0;
        UInt32 index;
        AudioObjectID enumerated_actuator = 0;
        if (count > 16) count = 16;
        report_hal(20, count, (UInt32)list_status, 0);
        for (index = 0; index < count && index < 8; index++) {
            CFStringRef value = NULL;
            AudioObjectPropertyAddress uid_address = {
                .mSelector = 'uid ', .mScope = kAudioObjectPropertyScopeGlobal, .mElement = 0
            };
            UInt32 value_size = sizeof(value);
            OSStatus uid_status = get_data(list[index], &uid_address, 0, NULL, &value_size, &value);
            UInt32 hash = 2166136261U, head = 0, length = 0;
            if (uid_status == 0 && value != NULL) {
                if (CFEqual(value, CFSTR("VirtualAudioDevice_Actuator")))
                    enumerated_actuator = list[index];
                char text[64];
                if (CFStringGetCString(value, text, sizeof(text), kCFStringEncodingUTF8)) {
                    const unsigned char *bytes = (const unsigned char *)text;
                    length = (UInt32)strlen(text);
                    head = ((UInt32)bytes[0] << 24) | ((UInt32)bytes[1] << 16) |
                           ((UInt32)bytes[2] << 8) | (UInt32)bytes[3];
                    for (UInt32 j = 0; j < length; j++) hash = (hash ^ bytes[j]) * 16777619U;
                }
                CFRelease(value);
            }
            report_hal(21 + index, list[index], hash,
                       ((UInt64)head << 32) | (length & 0xffffffffULL));
        }
        if (enumerated_actuator != 0 && get_size != NULL) {
            AudioObjectPropertyAddress calibration = {
                .mSelector = 0x64616370U, /* kVirtualAudioPortPropertyCalibrationData */
                .mScope = kAudioObjectPropertyScopeOutput, .mElement = 0
            };
            UInt32 calibration_size = 0;
            OSStatus calibration_status = get_size(enumerated_actuator, &calibration, 0, NULL,
                                                   &calibration_size);
            report_hal(30, enumerated_actuator, 0, 0);
            report_hal(31, calibration_size, (UInt32)calibration_status, 0);
        }
    }
    if (audio != NULL) dlclose(audio);
    return NULL;
}

typedef CFStringRef (*mg_string_answer_fn)(CFStringRef);

static void
report_mg_string(UInt64 stage, mg_string_answer_fn string_answer, CFStringRef key)
{
    UInt32 head = 0;
    UInt64 length = 0;
    if (string_answer != NULL) {
        CFStringRef value = string_answer(key);
        char text[32];
        if (value != NULL && CFStringGetCString(value, text, sizeof(text), kCFStringEncodingUTF8)) {
            const unsigned char *bytes = (const unsigned char *)text;
            length = strlen(text);
            head = ((UInt32)bytes[0] << 24) | ((UInt32)bytes[1] << 16) |
                   ((UInt32)bytes[2] << 8) | (UInt32)bytes[3];
        }
    }
    report_hal(stage, head, length, 0);
}

static void
report_routing_diagnostics(void)
{
    void *handle = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY | RTLD_LOCAL);
    Boolean (*bool_answer)(CFStringRef) =
        (Boolean (*)(CFStringRef))dlsym(handle != NULL ? handle : RTLD_DEFAULT,
                                        "MGGetBoolAnswer");
    mg_string_answer_fn string_answer =
        (mg_string_answer_fn)dlsym(handle != NULL ? handle : RTLD_DEFAULT,
                                   "MGGetStringAnswer");
    UInt64 closed_loop = 0, haptics = 0;
    if (bool_answer != NULL) {
        closed_loop = bool_answer(CFSTR("DeviceSupportsClosedLoopHaptics")) ? 1 : 0;
        haptics = bool_answer(CFSTR("DeviceSupportsHaptics")) ? 1 : 0;
    }
    report_hal(10, (handle != NULL ? 1U : 0U) | (bool_answer != NULL ? 2U : 0U),
               closed_loop, haptics);
    report_hal(11, matching_pair("AppleSPUHapticsAudioDriver"),
               matching_pair("AppleSPUButtonDriver"),
               matching_pair("AppleSPUHapticsManagerDriver"));
    report_hal(12, matching_pair("AppleHapticsSupportCallan"), 0, 0);
    report_mg_string(18, string_answer, CFSTR("ProductType"));
    report_mg_string(19, string_answer, CFSTR("hw.model"));
    {
        typedef UInt64 (*mg_product_type_fn)(void);
        mg_product_type_fn product_type =
            (mg_product_type_fn)dlsym(handle != NULL ? handle : RTLD_DEFAULT,
                                      "MGGetProductType");
        UInt64 value = product_type != NULL ? product_type() : ~0ULL;
        report_hal(23, (UInt32)value, (UInt32)(value >> 32), product_type != NULL ? 1U : 0U);
    }
    if (handle != NULL) dlclose(handle);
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

static void *
watch_home_haptic_type(void *unused)
{
    UInt32 last_type = 0;
    bool have_type = false;
    unsigned missing = 0;
    (void)unused;
    for (;;) {
        UInt32 type = 0;
        if (read_home_haptic_type(&type)) {
            if (!have_type || type != last_type) {
                kern_return_t error = send_home_haptic_type(type);
                if (error == kIOReturnSuccess) {
                    report_hal(40, type, have_type ? 1U : 0U, 0);
                    last_type = type;
                    have_type = true;
                    missing = 0;
                } else if (!have_type && missing == 0) {
                    report_hal(43, type, (UInt32)error, 0);
                }
            } else {
                missing = 0;
            }
        } else if (!have_type) {
            missing++;
            if (missing == 8) report_hal(42, 0, 0, 0);
        }
        usleep(250000);
    }
    return NULL;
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

static UInt32
integer_sqrt64(UInt64 value)
{
    UInt64 result = 0;
    UInt64 bit = 1ULL << 62;
    while (bit > value) bit >>= 2;
    while (bit != 0) {
        if (value >= result + bit) {
            value -= result + bit;
            result = (result >> 1) + bit;
        } else {
            result >>= 1;
        }
        bit >>= 2;
    }
    return (UInt32)result;
}

static UInt32
buffer_rms(const int16_t *samples, UInt32 frames)
{
    UInt64 sum = 0;
    UInt32 i;
    if (frames == 0) return 0;
    for (i = 0; i < frames; i++) {
        int64_t value = samples[i];
        sum += (UInt64)(value * value);
    }
    return integer_sqrt64(sum / frames);
}

static void
actuator_submit(const int16_t *samples, UInt32 frames, int peak, UInt32 rms)
{
    uint64_t inputs[3];
    kern_return_t error;
    (void)samples;

    if (!open_haptic_service()) return;
    inputs[0] = (uint64_t)(UInt32)peak | ((uint64_t)rms << 32);
    inputs[1] = (uint64_t)frames;
    inputs[2] = ACTUATOR_RATE;
    error = IOConnectCallScalarMethod(haptic_connection, 3, inputs, 3, NULL, NULL);
    report_hal(5, (UInt64)peak, (UInt64)frames, (UInt64)(uint32_t)error);
    if (active_writes < 24) {
        say("CB-HAL write frames=%u peak=%d rms=%u rc=%#x\n",
            frames, peak, rms, error);
    }
    if (error == kIOReturnNotOpen || error == kIOReturnNotPermitted ||
        error == kIOReturnUnsupported) {
        close_haptic_service();
    }
}

static struct device *
device_of(AudioObjectID object)
{
    unsigned i;
    if (object == OBJECT_SPEAKER_VOLUME) return &devices[0];
    if (object == OBJECT_CODEC_SOURCE) return &devices[3];
    for (i = 0; i < DEVICE_COUNT; i++) {
        if (object == devices[i].object || object == devices[i].output ||
            object == devices[i].input) return &devices[i];
    }
    return NULL;
}

static AudioStreamBasicDescription
format_of(AudioObjectID stream)
{
    struct device *d = device_of(stream);
    UInt32 channels = 1;
    if (d != NULL && stream == d->output) channels = d->output_channels;
    else if (d != NULL && stream == d->input) channels = d->input_channels;
    return (AudioStreamBasicDescription) {
        .mSampleRate = ACTUATOR_RATE,
        .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
        .mBytesPerPacket = 2 * channels,
        .mFramesPerPacket = 1,
        .mBytesPerFrame = 2 * channels,
        .mChannelsPerFrame = channels,
        .mBitsPerChannel = 16,
    };
}

static Float32
scalar_to_db(Float32 scalar)
{
    scalar = scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
    return (Float32)(-VOLUME_RANGE_DB * (1.0 - scalar));
}

static Float32
db_to_scalar(Float32 db)
{
    Float32 scalar = (Float32)(1.0 + db / VOLUME_RANGE_DB);
    return scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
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
        report_routing_diagnostics();
        {
            pthread_t thread;
            if (pthread_create(&thread, NULL, probe_virtual_actuator, NULL) == 0)
                pthread_detach(thread);
        }
        if (!__atomic_exchange_n(&home_type_watcher_started, 1, __ATOMIC_ACQ_REL)) {
            pthread_t thread;
            if (pthread_create(&thread, NULL, watch_home_haptic_type, NULL) == 0)
                pthread_detach(thread);
        }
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
        Float32 decimal;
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
#define FLOAT(x) (v.u.decimal = (x), v.size = sizeof(Float32))
    if (object == OBJECT_SPEAKER_VOLUME) {
        switch (selector) {
        case kAudioObjectPropertyBaseClass: WORD(kAudioLevelControlClassID); break;
        case kAudioObjectPropertyClass: WORD(kAudioVolumeControlClassID); break;
        case kAudioObjectPropertyOwner: WORD(OBJECT_SPEAKER); break;
        case kAudioObjectPropertyOwnedObjects: v.empty = true; break;
        case kAudioControlPropertyScope: WORD(kAudioObjectPropertyScopeOutput); break;
        case kAudioControlPropertyElement: WORD(0); break;
        case kAudioLevelControlPropertyScalarValue: FLOAT(speaker_volume); break;
        case kAudioLevelControlPropertyDecibelValue: FLOAT(scalar_to_db(speaker_volume)); break;
        case kAudioLevelControlPropertyDecibelRange:
            v.u.range.mMinimum = -VOLUME_RANGE_DB;
            v.u.range.mMaximum = 0;
            v.size = sizeof(AudioValueRange);
            break;
        case kAudioLevelControlPropertyConvertScalarToDecibels:
        case kAudioLevelControlPropertyConvertDecibelsToScalar:
            FLOAT(0);
            break;
        }
        return v;
    }
    if (object == OBJECT_CODEC_SOURCE) {
        switch (selector) {
        case kAudioObjectPropertyBaseClass: WORD(kAudioSelectorControlClassID); break;
        case kAudioObjectPropertyClass: WORD(kAudioDataSourceControlClassID); break;
        case kAudioObjectPropertyOwner: WORD(OBJECT_CODEC); break;
        case kAudioObjectPropertyOwnedObjects: v.empty = true; break;
        case kAudioControlPropertyScope: WORD(kAudioObjectPropertyScopeInput); break;
        case kAudioControlPropertyElement: WORD(0); break;
        case kAudioSelectorControlPropertyCurrentItem:
        case kAudioSelectorControlPropertyAvailableItems:
            WORD(MIC_SOURCE);
            break;
        case kAudioSelectorControlPropertyItemName:
            if (qualifier_size == sizeof(UInt32) && qualifier != NULL &&
                *(const UInt32 *)qualifier == MIC_SOURCE)
                STRING(CFSTR("Bottom"));
            else
                STRING(CFSTR(""));
            break;
        }
        return v;
    }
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
        case kAudioPlugInPropertyDeviceList: {
            unsigned i;
            for (i = 0; i < DEVICE_COUNT; i++) LIST(devices[i].object);
            break;
        }
        case kAudioPlugInPropertyBoxList: v.empty = true; break;
        case kAudioPlugInPropertyTranslateUIDToBox: WORD(0); break;
        case kAudioPlugInPropertyTranslateUIDToDevice: {
            unsigned i;
            WORD(0);
            if (qualifier_size == sizeof(CFStringRef) && qualifier != NULL &&
                *(const CFStringRef *)qualifier != NULL) {
                for (i = 0; i < DEVICE_COUNT; i++) {
                    if (CFEqual(*(const CFStringRef *)qualifier, devices[i].uid)) {
                        WORD(devices[i].object);
                        break;
                    }
                }
            }
            break;
        }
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
        case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice:
            WORD(d->output != 0); break;
        case kAudioDevicePropertyDeviceIsRunning: WORD(d->running != 0); break;
        case kAudioObjectPropertyOwnedObjects:
        case kAudioDevicePropertyStreams:
            if (scope != kAudioObjectPropertyScopeInput && d->output != 0) LIST(d->output);
            if (scope != kAudioObjectPropertyScopeOutput && d->input != 0) LIST(d->input);
            if (selector == kAudioObjectPropertyOwnedObjects && d->object == OBJECT_SPEAKER)
                LIST(OBJECT_SPEAKER_VOLUME);
            if (selector == kAudioObjectPropertyOwnedObjects && d->object == OBJECT_CODEC &&
                scope != kAudioObjectPropertyScopeOutput)
                LIST(OBJECT_CODEC_SOURCE);
            v.empty = v.size == 0;
            break;
        case kAudioObjectPropertyControlList:
            if (d->object == OBJECT_SPEAKER) LIST(OBJECT_SPEAKER_VOLUME);
            if (d->object == OBJECT_CODEC) LIST(OBJECT_CODEC_SOURCE);
            v.empty = v.size == 0;
            break;
        case kAudioDevicePropertyNominalSampleRate:
            v.u.number = ACTUATOR_RATE; v.size = sizeof(Float64); break;
        case kAudioDevicePropertyAvailableNominalSampleRates:
            v.u.range.mMinimum = v.u.range.mMaximum = ACTUATOR_RATE;
            v.size = sizeof(AudioValueRange); break;
        case kAudioDevicePropertyPreferredChannelsForStereo:
            v.u.words[0] = 1; v.u.words[1] = 2; v.size = 2 * sizeof(UInt32); break;
        case kAudioDevicePropertyZeroTimeStampPeriod: WORD(ACTUATOR_PERIOD); break;
        }
    } else {
        switch (selector) {
        case kAudioStreamPropertyIsActive: WORD(!inactive[object]); break;
        case kAudioStreamPropertyDirection: WORD(object == d->input); break;
        case kAudioStreamPropertyTerminalType:
            WORD(object == d->input ? kAudioStreamTerminalTypeMicrophone :
                                      kAudioStreamTerminalTypeSpeaker); break;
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
#undef FLOAT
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
    if (object == OBJECT_ACTUATOR || object == OBJECT_ACTUATOR_OUTPUT) {
        static UInt64 actuator_queries;
        if (__atomic_add_fetch(&actuator_queries, 1ULL, __ATOMIC_RELAXED) <= 64ULL)
            report_hal(13, object, address->mSelector, address->mScope);
    }
    v = property(object, address, 0, NULL);
    if (v.size == 0 && !v.empty) unknown_property(object, address);
    return v.size != 0 || v.empty;
}

static OSStatus
is_property_settable(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
                     const AudioObjectPropertyAddress *address, Boolean *settable)
{
    struct device *d = device_of(object);
    if (address == NULL || settable == NULL ||
        !has_property(driver, object, client, address))
        return kAudioHardwareUnknownPropertyError;
    if (object == OBJECT_SPEAKER_VOLUME) {
        *settable = address->mSelector == kAudioLevelControlPropertyScalarValue ||
                    address->mSelector == kAudioLevelControlPropertyDecibelValue;
    } else if (object == OBJECT_CODEC_SOURCE) {
        *settable = address->mSelector == kAudioSelectorControlPropertyCurrentItem;
    } else if (object == OBJECT_PLUGIN) {
        *settable = false;
    } else if (d != NULL && object == d->object) {
        *settable = address->mSelector == kAudioDevicePropertyNominalSampleRate;
    } else {
        *settable = address->mSelector == kAudioStreamPropertyIsActive ||
                    address->mSelector == kAudioStreamPropertyVirtualFormat ||
                    address->mSelector == kAudioStreamPropertyPhysicalFormat;
    }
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
    if (object == OBJECT_SPEAKER_VOLUME &&
        (address->mSelector == kAudioLevelControlPropertyConvertScalarToDecibels ||
         address->mSelector == kAudioLevelControlPropertyConvertDecibelsToScalar)) {
        if (room < sizeof(Float32)) return kAudioHardwareBadPropertySizeError;
        *(Float32 *)data = address->mSelector == kAudioLevelControlPropertyConvertScalarToDecibels ?
            scalar_to_db(*(Float32 *)data) : db_to_scalar(*(Float32 *)data);
        *size = sizeof(Float32);
        return 0;
    }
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
    report_hal(8, object, address->mSelector, size);
    if (object == OBJECT_SPEAKER_VOLUME) {
        Float32 wanted;
        if (size != sizeof(Float32)) return kAudioHardwareBadPropertySizeError;
        wanted = *(const Float32 *)data;
        if (address->mSelector == kAudioLevelControlPropertyDecibelValue)
            wanted = db_to_scalar(wanted);
        if (wanted < 0) wanted = 0;
        if (wanted > 1) wanted = 1;
        pthread_mutex_lock(&lock);
        speaker_volume = wanted;
        pthread_mutex_unlock(&lock);
        return 0;
    }
    if (object == OBJECT_CODEC_SOURCE) {
        return size == sizeof(UInt32) && *(const UInt32 *)data == MIC_SOURCE ?
               0 : kAudioHardwareIllegalOperationError;
    }
    if (address->mSelector == kAudioDevicePropertyNominalSampleRate) {
        return size == sizeof(Float64) && *(const Float64 *)data == ACTUATOR_RATE ?
               0 : kAudioDeviceUnsupportedFormatError;
    }
    if (address->mSelector == kAudioStreamPropertyIsActive) {
        if (size != sizeof(UInt32)) return kAudioHardwareBadPropertySizeError;
        pthread_mutex_lock(&lock);
        inactive[object] = *(const UInt32 *)data == 0;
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
    struct device *d = device_of(object);
    (void)driver; (void)client;
    if (d == NULL || object != d->object) return kAudioHardwareBadObjectError;
    pthread_mutex_lock(&lock);
    if (d->running++ == 0) {
        d->anchor = mach_absolute_time();
        d->periods = 0;
        if (d->object == OBJECT_ACTUATOR) {
            d->output_active = false;
            audio_frames = 0;
            active_writes = 0;
            diag_nonzero_writes = 0;
            diag_threshold_writes = 0;
            diag_max_peak = 0;
            active_logs = 0;
            (void)open_haptic_service();
        }
        diag_io_starts++;
        report_hal(2, object, diag_io_starts, d->running);
    }
    pthread_mutex_unlock(&lock);
    return 0;
}

static OSStatus
stop_io(AudioServerPlugInDriverRef driver, AudioObjectID object, UInt32 client)
{
    struct device *d = device_of(object);
    (void)driver; (void)client;
    if (d == NULL || object != d->object) return kAudioHardwareBadObjectError;
    pthread_mutex_lock(&lock);
    if (d->running != 0) d->running--;
    if (d->running == 0) {
        if (d->object == OBJECT_ACTUATOR) d->output_active = false;
        report_hal(6, object, active_writes, audio_frames);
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
    struct device *d = device_of(object);
    (void)driver; (void)client;
    if (d == NULL) return kAudioHardwareBadObjectError;
    pthread_mutex_lock(&lock);
    while (now >= d->anchor + (UInt64)((Float64)(d->periods + 1) * ticks_per_period))
        d->periods++;
    *sample_time = (Float64)d->periods * ACTUATOR_PERIOD;
    *host_time = d->anchor + (UInt64)((Float64)d->periods * ticks_per_period);
    *seed = 1;
    pthread_mutex_unlock(&lock);
    return 0;
}

static OSStatus
will_do_io_operation(AudioServerPlugInDriverRef driver, AudioObjectID object, UInt32 client,
                     UInt32 operation, Boolean *will_do, Boolean *in_place)
{
    (void)driver; (void)client;
    *will_do = operation == kAudioServerPlugInIOOperationReadInput ||
               operation == kAudioServerPlugInIOOperationWriteMix;
    *in_place = true;
    diag_will_do_calls++;
    if (diag_will_do_calls <= 16U)
        report_hal(3, object, operation, *will_do ? 1U : 0U);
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
    struct device *d = device_of(stream);
    (void)driver; (void)object; (void)client; (void)cycle; (void)secondary;
    if (d == NULL || buffer == NULL) return kAudioHardwareBadObjectError;
    if (operation == kAudioServerPlugInIOOperationReadInput) {
        memset(buffer, 0, (size_t)frames * 2U * d->input_channels);
        return 0;
    }
    if (operation != kAudioServerPlugInIOOperationWriteMix || frames == 0 ||
        stream != OBJECT_ACTUATOR_OUTPUT) return 0;
    audio_frames += frames;
    active_writes++;
    {
        int peak = buffer_peak((const int16_t *)buffer, frames);
        if (peak != 0) diag_nonzero_writes++;
        if (peak >= 128) diag_threshold_writes++;
        if ((UInt32)peak > diag_max_peak) diag_max_peak = (UInt32)peak;
        if (active_writes <= 8U || (peak >= 128 && diag_threshold_writes <= 8U))
            report_hal(4, active_writes, audio_frames, diag_pack());
        {
            const UInt32 rms = buffer_rms((const int16_t *)buffer, frames);
            const bool nonzero = peak >= 128;
            // Forward one trailing silence block after each active waveform so
            // the kernel can close the merged pulse at the actual frame end.
            if (nonzero || d->output_active)
                actuator_submit((const int16_t *)buffer, frames, peak, rms);
            d->output_active = nonzero;
        }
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