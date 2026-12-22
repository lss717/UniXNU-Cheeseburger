// SPDX-License-Identifier: BSD-2-Clause-Patent
// AVFlashlight-compatible AppleH6CamIn user client/service and its registration
// bridge to the single shared PMIC owner.
#pragma once

#include "CheeseburgerPmic.h"
#include <IOKit/IOUserClient.h>
#include <IOKit/IOService.h>

namespace {

PmicButtons *gSharedTorchPmic = nullptr;
IOService *gTorchService = nullptr;
volatile uint32_t gTorchClientLogs = 0U;
volatile uint32_t gTorchCalls = 0U;

}  // namespace

class AppleH6CamIn;

class CheeseburgerTorchClient : public IOUserClient {
    OSDeclareDefaultStructors(CheeseburgerTorchClient)
    AppleH6CamIn *service_ = nullptr;
    bool opened_ = false;
public:
    bool initWithTask(task_t task, void *security, UInt32 type,
                      OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOReturn clientClose() override;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch,
                            OSObject *target, void *reference) override;
};

class AppleH6CamIn : public IOService {
    OSDeclareDefaultStructors(AppleH6CamIn)
    uint32_t opens_ = 0;
public:
    friend class CheeseburgerTorchClient;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    bool handleOpen(IOService *client, IOOptionBits options, void *arg) override;
    void handleClose(IOService *client, IOOptionBits options) override;
    bool handleIsOpen(const IOService *client) const override;
    IOReturn newUserClient(task_t task, void *security, UInt32 type,
                           OSDictionary *properties,
                           IOUserClient **client) override;
    bool setLevel(uint32_t level);
};

OSDefineMetaClassAndStructors(CheeseburgerTorchClient, IOUserClient)
OSDefineMetaClassAndStructors(AppleH6CamIn, IOService)

bool AppleH6CamIn::start(IOService *provider)
{
    return IOService::start(provider);
}

void AppleH6CamIn::stop(IOService *provider)
{
    IOService::stop(provider);
}

bool AppleH6CamIn::handleOpen(IOService *, IOOptionBits, void *)
{
    if (opens_ != 0U) return false;
    ++opens_;
    if (__atomic_add_fetch(&gTorchClientLogs, 1U, __ATOMIC_RELAXED) <= 16U) {
        IOLog("CB-TORCH open client count=1\n");
    }
    return true;
}

void AppleH6CamIn::handleClose(IOService *, IOOptionBits)
{
    if (opens_ != 0U) --opens_;
}

bool AppleH6CamIn::handleIsOpen(const IOService *) const
{
    return opens_ != 0U;
}

bool AppleH6CamIn::setLevel(uint32_t level)
{
    PmicButtons *pmic = __atomic_load_n(&gSharedTorchPmic, __ATOMIC_ACQUIRE);
    if (pmic == nullptr) return false;
    return pmic->setTorchLevel(level);
}

IOReturn AppleH6CamIn::newUserClient(task_t task, void *security, UInt32 type,
                                     OSDictionary *properties,
                                     IOUserClient **client)
{
    if (client == nullptr) return kIOReturnBadArgument;
    *client = nullptr;
    if (type != 0U) return kIOReturnUnsupported;
    const char *process = proc_best_name(current_proc());
    if (process == nullptr || strcmp(process, "mediaserverd") != 0) {
        if (__atomic_add_fetch(&gTorchClientLogs, 1U, __ATOMIC_RELAXED) <= 16U) {
            IOLog("CB-TORCH refuse-client process=%s\n", process ? process : "null");
        }
        return kIOReturnNotPrivileged;
    }
    CheeseburgerTorchClient *created = new CheeseburgerTorchClient;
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

bool CheeseburgerTorchClient::initWithTask(task_t task, void *security,
                                           UInt32 type,
                                           OSDictionary *properties)
{
    return IOUserClient::initWithTask(task, security, type, properties);
}

bool CheeseburgerTorchClient::start(IOService *provider)
{
    service_ = OSDynamicCast(AppleH6CamIn, provider);
    if (service_ == nullptr || !IOUserClient::start(provider)) return false;
    opened_ = service_->open(this);
    return opened_;
}

void CheeseburgerTorchClient::stop(IOService *provider)
{
    if (service_ != nullptr) {
        (void)service_->setLevel(0U);
        if (opened_) {
            service_->close(this);
            opened_ = false;
        }
    }
    service_ = nullptr;
    IOUserClient::stop(provider);
}

IOReturn CheeseburgerTorchClient::clientClose()
{
    if (service_ != nullptr) (void)service_->setLevel(0U);
    terminate();
    return kIOReturnSuccess;
}

IOReturn CheeseburgerTorchClient::externalMethod(
    uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch *, OSObject *, void *)
{
    if (service_ == nullptr || args == nullptr) return kIOReturnNotReady;
    if (selector != 0U || args->scalarInputCount != 1U ||
        args->scalarInput == nullptr) {
        return kIOReturnUnsupported;
    }
    const uint64_t level = args->scalarInput[0];
    if (level > kTorchLevelMax) return kIOReturnBadArgument;
    const bool ok = service_->setLevel(static_cast<uint32_t>(level));
    if (__atomic_add_fetch(&gTorchCalls, 1U, __ATOMIC_RELAXED) <= 64U) {
        IOLog("CB-TORCH call level=%llu ok=%u\n",
              static_cast<unsigned long long>(level), ok ? 1U : 0U);
    }
    return ok ? kIOReturnSuccess : kIOReturnBusy;
}

namespace {

void registerTorchService(PmicButtons *pmic)
{
    if (gTorchService != nullptr || pmic == nullptr) return;
    if (!pmic->systemTorchAvailable()) {
        IOLog("CB-TORCH service unavailable\n");
        return;
    }
    IOService *parent = IOService::getResourceService();
    if (parent == nullptr) {
        IOLog("CB-TORCH service no-resource-service\n");
        return;
    }
    __atomic_store_n(&gSharedTorchPmic, pmic, __ATOMIC_RELEASE);
    AppleH6CamIn *service = new AppleH6CamIn;
    if (service == nullptr) {
        __atomic_store_n(&gSharedTorchPmic, nullptr, __ATOMIC_RELEASE);
        return;
    }
    bool attached = false, started = false, registered = false;
    if (service->init()) {
        service->setName("AppleH6CamIn");
        service->setProperty("NativeSandboxGrantProcess", "mediaserverd");
        attached = service->attach(parent);
        if (attached) started = service->start(parent);
        if (started) {
            service->registerService();
            registered = true;
        }
    }
    IOLog("CB-TORCH service attached=%d started=%d registered=%d\n",
          attached ? 1 : 0, started ? 1 : 0, registered ? 1 : 0);
    if (registered) {
        gTorchService = service;
    } else {
        __atomic_store_n(&gSharedTorchPmic, nullptr, __ATOMIC_RELEASE);
        if (attached) service->detach(parent);
        if (started) service->stop(parent);
        service->release();
    }
}

}  // namespace

