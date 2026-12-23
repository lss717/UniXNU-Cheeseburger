// SPDX-License-Identifier: BSD-2-Clause-Patent
// AppleSPU-compatible haptic user client/service and its registration bridge to
// the single shared PMIC owner.  Kept in the primary translation unit so the
// existing OSMetaClass and delayed-static-init sequence remain unchanged.
#pragma once

#include "CheeseburgerPmic.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOService.h>

namespace {

constexpr uint32_t kHapticSharedBytes = 0x4000U;
constexpr uint64_t kHapticSlotCount = 16U;
constexpr uint32_t kHapticPropertyLogLimit = 192U;

PmicButtons *gSharedHapticPmic = nullptr;
volatile uint32_t gHapticPropertyLogs = 0U;
volatile uint32_t gHapticServiceLogs = 0U;
volatile uint32_t gHapticClientLogs = 0U;
volatile uint32_t gActuatorClientLogs = 0U;
volatile uint32_t gHapticDiagLogs = 0U;
volatile uint32_t gHomeTypeLogs = 0U;

struct HapticPropertyApply {
    IOService *service;
    const char *serviceName;
    uint32_t emitted;
    bool ok;
};

bool applyHapticProperty(void *context, const OSSymbol *key, OSObject *value)
{
    HapticPropertyApply *state = static_cast<HapticPropertyApply *>(context);
    if (state == nullptr || state->service == nullptr || key == nullptr) return true;
    if (!state->service->setProperty(key, value)) state->ok = false;
    if (state->emitted >= 6U) return true;
    const uint32_t ordinal =
        __atomic_add_fetch(&gHapticPropertyLogs, 1U, __ATOMIC_RELAXED);
    if (ordinal > kHapticPropertyLogLimit) return true;
    const char *name = key->getCStringNoCopy();
    const char *kind = "obj";
    unsigned long long number = 0;
    if (OSNumber *n = OSDynamicCast(OSNumber, value)) {
        kind = "num";
        number = n->unsigned64BitValue();
    } else if (OSBoolean *b = OSDynamicCast(OSBoolean, value)) {
        kind = "bool";
        number = b->isTrue() ? 1ULL : 0ULL;
    } else if (OSDictionary *d = OSDynamicCast(OSDictionary, value)) {
        kind = "dict";
        number = d->getCount();
    } else if (OSArray *a = OSDynamicCast(OSArray, value)) {
        kind = "array";
        number = a->getCount();
    } else if (OSData *d = OSDynamicCast(OSData, value)) {
        kind = "data";
        number = d->getLength();
    } else if (OSString *str = OSDynamicCast(OSString, value)) {
        kind = "str";
        number = str->getLength();
    }
    IOLog("CB-HAP prop svc=%s key=%s kind=%s value=%llx n=%u\n",
          state->serviceName, name, kind, number, ordinal);
    ++state->emitted;
    return true;
}

}  // namespace

class CheeseburgerHapticsService;

class CheeseburgerHapticsClient : public IOUserClient {
    OSDeclareDefaultStructors(CheeseburgerHapticsClient)
    CheeseburgerHapticsService *service_ = nullptr;
    bool opened_ = false;
public:
    bool initWithTask(task_t task, void *security, UInt32 type,
                      OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOReturn clientClose() override;
    IOReturn clientMemoryForType(UInt32 type, IOOptionBits *options,
                                 IOMemoryDescriptor **memory) override;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch,
                            OSObject *target, void *reference) override;
};

class CheeseburgerHapticsService : public IOService {
    OSDeclareDefaultStructors(CheeseburgerHapticsService)
    IOBufferMemoryDescriptor *waveMemory_ = nullptr;
    uint32_t opens_ = 0;
    uint32_t selects_ = 0;
    uint32_t assets_ = 0;
public:
    friend class CheeseburgerHapticsClient;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    bool handleOpen(IOService *client, IOOptionBits options, void *arg) override;
    void handleClose(IOService *client, IOOptionBits options) override;
    bool handleIsOpen(const IOService *client) const override;
    IOReturn newUserClient(task_t task, void *security, UInt32 type,
                           OSDictionary *properties,
                           IOUserClient **client) override;
    IOReturn setProperties(OSObject *properties) override;
    IOReturn copySharedMemory(UInt32 type, IOOptionBits *options,
                              IOMemoryDescriptor **memory);
    void noteAssetUpdate(const void *input, uint32_t inputSize);
    bool requestPulse(uint64_t state, uint64_t speed, uint64_t reserved);
    bool submitActuator(uint64_t peak, uint64_t rms, uint64_t frames,
                        uint64_t sampleRate);
    bool setHomeHapticType(uint64_t type);
    void noteSelector(uint32_t selector, uint32_t inputCount);
    void noteHalEvent(uint32_t stage, uint64_t a, uint64_t b, uint64_t c);
};

OSDefineMetaClassAndStructors(CheeseburgerHapticsClient, IOUserClient)
OSDefineMetaClassAndStructors(CheeseburgerHapticsService, IOService)

bool CheeseburgerHapticsService::start(IOService *provider)
{
    if (!IOService::start(provider)) return false;
    waveMemory_ = IOBufferMemoryDescriptor::withCapacity(
        kHapticSharedBytes, kIODirectionInOut, true);
    if (waveMemory_ == nullptr) {
        IOService::stop(provider);
        return false;
    }
    return true;
}

void CheeseburgerHapticsService::stop(IOService *provider)
{
    OSSafeReleaseNULL(waveMemory_);
    IOService::stop(provider);
}

void CheeseburgerHapticsService::free()
{
    OSSafeReleaseNULL(waveMemory_);
    IOService::free();
}

bool CheeseburgerHapticsService::handleOpen(IOService *, IOOptionBits, void *)
{
    ++opens_;
    if (opens_ <= 16U) {
        IOLog("CB-HAP open svc=%s count=%u\n", getName(), opens_);
    }
    return true;
}

void CheeseburgerHapticsService::handleClose(IOService *, IOOptionBits)
{
}

bool CheeseburgerHapticsService::handleIsOpen(const IOService *) const
{
    return false;
}

IOReturn CheeseburgerHapticsService::newUserClient(task_t task, void *security,
                                                   UInt32 type,
                                                   OSDictionary *properties,
                                                   IOUserClient **client)
{
    if (client == nullptr) return kIOReturnBadArgument;
    *client = nullptr;
    if (type != 0U) return kIOReturnUnsupported;
    CheeseburgerHapticsClient *created = new CheeseburgerHapticsClient;
    if (created == nullptr) return kIOReturnNoMemory;
    bool attached = false;
    if (!created->initWithTask(task, security, type, properties) ||
        !(attached = created->attach(this)) || !created->start(this)) {
        if (attached) created->detach(this);
        created->release();
        return kIOReturnNotOpen;
    }
    *client = created;
    return kIOReturnSuccess;
}

IOReturn CheeseburgerHapticsService::setProperties(OSObject *properties)
{
    OSDictionary *dict = OSDynamicCast(OSDictionary, properties);
    if (dict == nullptr || dict->getCount() == 0U) return kIOReturnBadArgument;
    HapticPropertyApply context = {this, getName(), 0U, true};
    dict->iterateObjects(&context, applyHapticProperty);
    return context.ok ? kIOReturnSuccess : kIOReturnError;
}

IOReturn CheeseburgerHapticsService::copySharedMemory(UInt32 type,
                                                      IOOptionBits *options,
                                                      IOMemoryDescriptor **memory)
{
    if (memory == nullptr || options == nullptr) return kIOReturnBadArgument;
    *memory = nullptr;
    if (type != 0U || waveMemory_ == nullptr) return kIOReturnUnsupported;
    waveMemory_->retain();
    *memory = waveMemory_;
    *options = kIOMapAnywhere;
    return kIOReturnSuccess;
}

void CheeseburgerHapticsService::noteAssetUpdate(const void *, uint32_t)
{
    ++assets_;
    if (assets_ <= 16U) {
        const uint16_t *words =
            static_cast<const uint16_t *>(waveMemory_->getBytesNoCopy());
        IOLog("CB-HAP asset svc=%s update=%u slot=%u words=%04x/%04x/%04x/%04x\n",
              getName(), assets_, words ? words[0] : 0U,
              words ? words[1] : 0U, words ? words[2] : 0U,
              words ? words[3] : 0U, words ? words[4] : 0U);
    }
}

bool CheeseburgerHapticsService::requestPulse(uint64_t state, uint64_t speed,
                                              uint64_t reserved)
{
    PmicButtons *pmic =
        __atomic_load_n(&gSharedHapticPmic, __ATOMIC_ACQUIRE);
    if (pmic == nullptr) return false;
    const bool accepted = pmic->requestSystemHaptic();
    if (selects_ <= 32U) {
        IOLog("CB-HAP play svc=%s state=%llu speed=%llu r3=%llu accepted=%u\n",
              getName(), state, speed, reserved, accepted ? 1U : 0U);
    }
    return accepted;
}

bool CheeseburgerHapticsService::submitActuator(uint64_t peak, uint64_t rms,
                                                uint64_t frames,
                                                uint64_t sampleRate)
{
    PmicButtons *pmic =
        __atomic_load_n(&gSharedHapticPmic, __ATOMIC_ACQUIRE);
    if (pmic == nullptr) return false;
    return pmic->requestActuatorWindow(peak, rms, frames, sampleRate);
}

bool CheeseburgerHapticsService::setHomeHapticType(uint64_t type)
{
    if (type < kHomeHapticTypeMin || type > kHomeHapticTypeMax) return false;
    PmicButtons *pmic =
        __atomic_load_n(&gSharedHapticPmic, __ATOMIC_ACQUIRE);
    if (pmic == nullptr) return false;
    pmic->setHomeHapticType(static_cast<uint32_t>(type));
    if (__atomic_add_fetch(&gHomeTypeLogs, 1U, __ATOMIC_RELAXED) <= 32U) {
        IOLog("CB-HAP home-type type=%llu\n",
              static_cast<unsigned long long>(type));
    }
    return true;
}

void CheeseburgerHapticsService::noteSelector(uint32_t selector,
                                              uint32_t inputCount)
{
    ++selects_;
    if (selects_ <= 48U) {
        IOLog("CB-HAP selector svc=%s sel=%u in=%u count=%u\n",
              getName(), selector, inputCount, selects_);
    }
}

void CheeseburgerHapticsService::noteHalEvent(uint32_t stage, uint64_t a,
                                              uint64_t b, uint64_t c)
{
    // Bounded transport for the owned AudioServerPlugIn's lifecycle/counter
    // evidence. stderr from a HAL process is not part of the kernel log.
    const uint32_t ordinal =
        __atomic_add_fetch(&gHapticDiagLogs, 1U, __ATOMIC_RELAXED);
    if (ordinal > 256U) return;
    IOLog("CB-HAP hal stage=%u a=%llu b=%llu c=%#llx n=%u\n",
          stage, static_cast<unsigned long long>(a),
          static_cast<unsigned long long>(b),
          static_cast<unsigned long long>(c), ordinal);
}

bool CheeseburgerHapticsClient::initWithTask(task_t task, void *security,
                                             UInt32 type,
                                             OSDictionary *properties)
{
    return IOUserClient::initWithTask(task, security, type, properties);
}

bool CheeseburgerHapticsClient::start(IOService *provider)
{
    service_ = OSDynamicCast(CheeseburgerHapticsService, provider);
    if (service_ == nullptr || !IOUserClient::start(provider)) return false;
    opened_ = service_->open(this);
    return opened_;
}

void CheeseburgerHapticsClient::stop(IOService *provider)
{
    if (opened_ && service_ != nullptr) {
        service_->close(this);
        opened_ = false;
    }
    service_ = nullptr;
    IOUserClient::stop(provider);
}

IOReturn CheeseburgerHapticsClient::clientClose()
{
    terminate();
    return kIOReturnSuccess;
}

IOReturn CheeseburgerHapticsClient::clientMemoryForType(
    UInt32 type, IOOptionBits *options, IOMemoryDescriptor **memory)
{
    if (service_ == nullptr) return kIOReturnNotReady;
    return service_->copySharedMemory(type, options, memory);
}

IOReturn CheeseburgerHapticsClient::externalMethod(
    uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch *, OSObject *, void *)
{
    if (service_ == nullptr || args == nullptr) return kIOReturnNotReady;
    if (selector == 4U) {
        if (args->scalarInputCount != 4U || args->scalarInput == nullptr) {
            return kIOReturnBadArgument;
        }
        service_->noteHalEvent(static_cast<uint32_t>(args->scalarInput[0]),
                               args->scalarInput[1], args->scalarInput[2],
                               args->scalarInput[3]);
        return kIOReturnSuccess;
    }
    const uint32_t inputCount = (selector == 0U)
        ? args->structureInputSize : args->scalarInputCount;
    service_->noteSelector(selector, inputCount);
    if (selector == 0U) {
        if (args->structureInputSize > kHapticSharedBytes ||
            args->structureOutputSize > kHapticSharedBytes) {
            return kIOReturnBadArgument;
        }
        service_->noteAssetUpdate(args->structureInput,
                                  args->structureInputSize);
        return kIOReturnSuccess;
    }
    if (selector == 1U) {
        if (args->scalarInputCount != 0U || args->scalarOutput == nullptr ||
            args->scalarOutputCount == 0U) {
            return kIOReturnBadArgument;
        }
        args->scalarOutput[0] = kHapticSlotCount;
        args->scalarOutputCount = 1U;
        if ((++gHapticClientLogs) <= 16U) {
            IOLog("CB-HAP slots svc=%s slots=%llu\n",
                  service_->getName(),
                  static_cast<unsigned long long>(kHapticSlotCount));
        }
        return kIOReturnSuccess;
    }
    if (selector == 2U) {
        if (args->scalarInputCount != 3U || args->scalarInput == nullptr) {
            return kIOReturnBadArgument;
        }
        const uint64_t first = args->scalarInput[0];
        const uint64_t second = args->scalarInput[1];
        const uint64_t third = args->scalarInput[2];
        return service_->requestPulse(first, second, third)
                   ? kIOReturnSuccess : kIOReturnBusy;
    }
    if (selector == 3U) {
        if (args->scalarInputCount != 3U || args->scalarInput == nullptr) {
            return kIOReturnBadArgument;
        }
        const uint64_t metric = args->scalarInput[0];
        const uint64_t peak = metric & 0xffffffffULL;
        const uint64_t rms = metric >> 32;
        const bool accepted = service_->submitActuator(
            peak, rms, args->scalarInput[1], args->scalarInput[2]);
        if (__atomic_add_fetch(&gActuatorClientLogs, 1U, __ATOMIC_RELAXED) <= 24U) {
            IOLog("CB-HAP actuator-call svc=%s peak=%llu rms=%llu frames=%llu rate=%llu accepted=%u\n",
                  service_->getName(),
                  static_cast<unsigned long long>(peak),
                  static_cast<unsigned long long>(rms),
                  static_cast<unsigned long long>(args->scalarInput[1]),
                  static_cast<unsigned long long>(args->scalarInput[2]),
                  accepted ? 1U : 0U);
        }
        return accepted ? kIOReturnSuccess : kIOReturnBusy;
    }
    if (selector == 5U) {
        if (args->scalarInputCount != 1U || args->scalarInput == nullptr) {
            return kIOReturnBadArgument;
        }
        return service_->setHomeHapticType(args->scalarInput[0])
                   ? kIOReturnSuccess : kIOReturnBadArgument;
    }
    return kIOReturnUnsupported;
}

namespace {

IOService *gHapticServiceAudio = nullptr;
IOService *gHapticServiceButton = nullptr;

void registerHapticServices(PmicButtons *pmic)
{
    if (gHapticServiceAudio != nullptr || gHapticServiceButton != nullptr ||
        pmic == nullptr) {
        return;
    }
    const uint32_t services =
        __atomic_add_fetch(&gHapticServiceLogs, 1U, __ATOMIC_RELAXED);
    if (!pmic->systemHapticAvailable()) {
        IOLog("CB-HAP service unavailable stage=%u\n", services);
        return;
    }
    IOService *parent = IOService::getResourceService();
    if (parent == nullptr) {
        IOLog("CB-HAP service no-resource-service stage=%u\n", services);
        return;
    }
    __atomic_store_n(&gSharedHapticPmic, pmic, __ATOMIC_RELEASE);
    const char *names[2] = {
        "AppleSPUHapticsAudioDriver",
        "AppleSPUButtonDriver",
    };
    IOService **slots[2] = {&gHapticServiceAudio, &gHapticServiceButton};
    for (uint32_t i = 0; i < 2U; ++i) {
        CheeseburgerHapticsService *service = new CheeseburgerHapticsService;
        if (service == nullptr) continue;
        bool attached = false;
        bool started = false;
        bool registered = false;
        if (service->init()) {
            service->setName(names[i]);
            service->setProperty("Button Haptics Asset Interface", 1ULL, 32);
            // backboardd hosts Haptics/ButtonResolver for the 20G81 UI.
            // Grant only this bounded service client past the user-client MACF
            // check; the hardware still uses the existing PMIC state machine.
            service->setProperty("NativeSandboxGrantProcess", "backboardd,mediaserverd");
            attached = service->attach(parent);
            if (attached) started = service->start(parent);
            if (started) {
                service->registerService();
                registered = true;
            }
        }
        IOLog("CB-HAP service name=%s attached=%d started=%d registered=%d\n",
              names[i], attached ? 1 : 0, started ? 1 : 0, registered ? 1 : 0);
        if (registered) {
            *slots[i] = service;
        } else {
            if (attached) service->detach(parent);
            if (started) service->stop(parent);
            service->release();
        }
    }
    if (gHapticServiceAudio == nullptr && gHapticServiceButton == nullptr) {
        __atomic_store_n(&gSharedHapticPmic, nullptr, __ATOMIC_RELEASE);
    }
}
}  // namespace
