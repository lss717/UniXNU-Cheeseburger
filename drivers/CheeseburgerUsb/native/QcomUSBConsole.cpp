// SPDX-License-Identifier: BSD-2-Clause
#include "QcomUSBConsole.h"
#include "CheeseburgerUsb.h"
#include "USBConsoleBridge.h"
#include "USBConsoleFunction.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOCommandGate.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSString.h>
#include <pexpert/pexpert.h>

OSDefineMetaClassAndStructors(QcomUSBConsole, IOService);
namespace {
constexpr UInt32 Activated=0xe3ff8110, Deactivated=0xe3ff8111, Alternate=0xe3ff8112;
constexpr unsigned BufferBytes=4096;
enum ConsoleDiag : unsigned {
    ControlCalls, ControlHandled, RxSubmit, RxComplete, RxAbort,
    TxSubmit, TxComplete, TxAbort, NoteSubmit, NoteComplete, NoteAbort,
    Errors, Session, Pending, RxBytesDiag, TxBytesDiag, DiagCount
};
static_assert(DiagCount == 16 && sizeof(cheeseburger_usb_console_diag) / sizeof(UInt32) == 16,
    "console diagnostic layout");
inline void bumpDiag(unsigned index, UInt32 amount=1) {
    __atomic_add_fetch(&cheeseburger_usb_console_diag[index], amount, __ATOMIC_RELAXED);
}
inline void putDiag(unsigned index, UInt32 value) {
    __atomic_store_n(&cheeseburger_usb_console_diag[index], value, __ATOMIC_RELEASE);
}
// OnePlus 5 has one device controller. Separate function instances share only port
// state, never descriptors, DMA, callbacks or controller ownership.
UInt32 portState=0;
QcomUSBConsole *controlOwner=nullptr;
bool dtr() { return (__atomic_load_n(&portState,__ATOMIC_ACQUIRE)&1)!=0; }
void terminal(bool open) {
    const auto old=__atomic_load_n(&portState,__ATOMIC_RELAXED);
    if ((old&1)!=unsigned(open)) __atomic_store_n(&portState,((old+2)&~1u)|unsigned(open),__ATOMIC_RELEASE);
}
}
extern "C" volatile uint32_t cheeseburger_usb_console_diag[16] = {};
struct QcomUSBConsole::State {
    QcomUSBConsole *owner;
    IOUSBDeviceInterface *interface;
    IOWorkLoop *loop;
    IOCommandGate *gate=nullptr;
    IOTimerEventSource *timer=nullptr;
    struct Channel { IOUSBDevicePipe *pipe=nullptr; IOBufferMemoryDescriptor *buffer=nullptr; bool busy=false, cancelling=false; UInt32 session=0; unsigned length=0; } channels[2];
    bool communication, gateAdded=false, timerAdded=false, handler=false, descriptorHandler=false;
    bool active=false, stopping=false, online=false, notificationPending=true, lastDTR=false;
    unsigned interfaceNumber=0, rxBytes=0, rxOffset=0, pendingTX=0;
    UInt32 rxSession=0;
    UInt32 polls=0, received=0, rejected=0;
    UInt8 lineCoding[7]={0,0xc2,1,0,0,0,8}; // 115200 8N1, host metadata only
    State(QcomUSBConsole *o,IOUSBDeviceInterface *i,IOWorkLoop *l,bool c):owner(o),interface(i),loop(l),communication(c){loop->retain();interface->service()->retain();}
    template<class F> IOReturn gated(F f) {
        return gate->runAction([](OSObject *,void *arg,void *,void *,void *)->IOReturn { return (*static_cast<F *>(arg))(); },&f);
    }
    bool submit(unsigned n,unsigned bytes) {
        auto &c=channels[n];
        if (!active || stopping || c.busy || !c.pipe || !c.buffer) return false;
        IOUSBDeviceCompletion completion{owner,QcomUSBConsole::completed,reinterpret_cast<void *>(uintptr_t(n))};
        c.busy=true; c.session=__atomic_load_n(&portState,__ATOMIC_ACQUIRE);c.length=bytes;owner->retain();
        bumpDiag(communication ? NoteSubmit : (n ? TxSubmit : RxSubmit));
        const auto status=c.pipe->nativeIO(c.buffer,bytes,&completion,nullptr,0);
        if (status!=kIOReturnSuccess) {
            bumpDiag(Errors);
            if(c.busy){c.busy=false;owner->release();}
            return false;
        }
        return true;
    }
    void retireStale() {
        const auto session=__atomic_load_n(&portState,__ATOMIC_ACQUIRE);
        const unsigned count=communication ? 1u : 2u;
        for(unsigned n=0;n<count;++n) {
            auto &c=channels[n];
            if(!c.busy || c.session==session || c.cancelling) continue;
            c.cancelling=true;
            bumpDiag(communication ? NoteAbort : (n ? TxAbort : RxAbort));
            if(c.pipe->nativeAbortGated()!=kIOReturnSuccess) {
                c.cancelling=false;
                bumpDiag(Errors);
            }
        }
    }
    void sessionChanged() {
        const auto session=__atomic_load_n(&portState,__ATOMIC_ACQUIRE);
        if(rxSession==session) return;
        rxBytes=rxOffset=pendingTX=0;rxSession=session;
        const bool enabled=active && dtr();
        if(enabled!=online){ml_usb_console_set_enabled(enabled);online=enabled;}
        putDiag(Session,session);
        putDiag(Pending,0);
        retireStale();
    }
    void disconnect() {
        active=false; rxBytes=rxOffset=0;
        if (communication) terminal(false);
        else { ml_usb_console_set_enabled(false); online=false; }
        for (auto &c:channels) if(c.pipe && c.busy) {
            bumpDiag(communication ? NoteAbort : (&c==&channels[0] ? RxAbort : TxAbort));
            c.pipe->nativeAbortGated();
        }
        notificationPending=true;
    }
    void poll() {
        if (stopping) return;
        if((++polls%100)==1) {
            UInt32 state[]={polls,UInt32(active),UInt32(dtr()),UInt32(online),rxSession,
                UInt32(channels[0].busy),channels[0].session,UInt32(channels[1].busy),
                rxBytes,rxOffset,pendingTX,received,rejected};
            owner->setProperty("USBConsoleTransportState",state,sizeof(state));
        }
        if (active) {
            const bool open=dtr();
            if (communication) {
                if(open!=lastDTR) {lastDTR=open;notificationPending=true;retireStale();}
                if(notificationPending && !channels[0].busy && !channels[0].cancelling) {
                    USBConsoleFunction::notification(static_cast<UInt8 *>(channels[0].buffer->getBytesNoCopy()),interfaceNumber,open);
                    if(submit(0,10)) notificationPending=false;
                }
            } else {
                sessionChanged();retireStale();
                if(open!=online) {ml_usb_console_set_enabled(open);online=open;}
                if(open) {
                    if(rxOffset<rxBytes) {
                        auto *p=static_cast<UInt8 *>(channels[0].buffer->getBytesNoCopy());
                        rxOffset+=ml_usb_console_write_rx(p+rxOffset,rxBytes-rxOffset);
                    }
                    if(rxOffset==rxBytes && !channels[0].busy) {rxOffset=rxBytes=0;submit(0,BufferBytes);}
                    if(!channels[1].busy && !channels[1].cancelling) {
                        if(!pendingTX) pendingTX=ml_usb_console_read_tx(channels[1].buffer->getBytesNoCopy(),BufferBytes);
                        if(pendingTX && submit(1,pendingTX)) {
                            putDiag(TxBytesDiag,pendingTX);
                            pendingTX=0;putDiag(Pending,0);
                        }
                    }
                }
            }
            putDiag(Session,__atomic_load_n(&portState,__ATOMIC_ACQUIRE));
            putDiag(Pending,pendingTX);
            putDiag(RxBytesDiag,rxBytes);
        }
        timer->setTimeoutMS(5);
    }
};
// Native interfaces and pipes inherit the controller's work loop.  Keep the
// control and data functions independent: the control handler only records the
// new DTR generation.  Each timer retires its own stale pipe transfers on its
// own gate.  Calling nativeAbortGated from the Family's EP0 callback can sleep
// and complete another request while processSetupPacket() is still executing.
UInt32 QcomUSBConsole::descriptors(void *,UInt8 *out,UInt32 capacity,UInt32 number,
    UInt32 alt,UInt32 pipe,UInt32,void *context) {
    auto &s=*static_cast<State *>(context);
    if(alt || pipe!=UINT32_MAX) return 0;
    s.interfaceNumber=number;
    return s.communication?USBConsoleFunction::descriptors(out,capacity,number):0;
}
bool QcomUSBConsole::control(OSObject *target,const IOUSBDeviceFunctionSetup *setup,IOReturn *status,
    IOMemoryDescriptor **buffer,UInt64 *length,IOUSBDeviceControlCompletion *completion) {
    // The Family can deliver a control request after the function instance
    // has been stopped (re-enumeration, deactivate, unplug).  controlOwner is
    // cleared first in stop(), so a stale target never reaches fState/gate.
    auto *self=static_cast<QcomUSBConsole *>(target);
    if(!self || self!=__atomic_load_n(&controlOwner,__ATOMIC_ACQUIRE))return false;
    if(!self->fState || self->fState->stopping || !self->fState->gate)return false;
    bumpDiag(ControlCalls);
    self->retain();
    bool handled=false;
    self->fState->gated([&]()->IOReturn {
        handled=controlGated(target,setup,status,buffer,length,completion);
        return kIOReturnSuccess;
    });
    self->release();
    if(handled)bumpDiag(ControlHandled);
    return handled;
}
bool QcomUSBConsole::controlGated(OSObject *target,const IOUSBDeviceFunctionSetup *setup,IOReturn *status,
    IOMemoryDescriptor **buffer,UInt64 *length,IOUSBDeviceControlCompletion *completion) {
    auto *self=static_cast<QcomUSBConsole *>(target);
    auto *s=self->fState;
    if(!s || !s->communication || s->stopping || (setup->type&0x7f)!=0x21 || setup->index!=s->interfaceNumber) return false;
    *status=kIOReturnUnsupported; *buffer=nullptr; *length=0; *completion={};
    const bool in=(setup->type&0x80)!=0;
    if(setup->request==0x22 && !in && !setup->length && !(setup->value&~3u)) {
        self->setProperty("USBConsoleLineState",setup->value,32);
        terminal(setup->value&1);
        *status=kIOReturnSuccess; return true;
    }
    if(setup->request==0x23 && !in && !setup->length) { *status=kIOReturnSuccess; return true; }
    if((setup->request!=0x20 || in) && (setup->request!=0x21 || !in)) return true;
    if(setup->value || setup->length!=7) return true;
    auto *data=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,kIODirectionInOut,7,0);
    if(!data) {*status=kIOReturnNoMemory;return true;}
    memcpy(data->getBytesNoCopy(),s->lineCoding,7);
    *buffer=data; *length=7; *status=kIOReturnSuccess;
    *completion={self,controlCompleted,reinterpret_cast<void *>(uintptr_t(setup->request))};
    return true;
}
void QcomUSBConsole::controlCompleted(OSObject *target,void *parameter,IOReturn status,UInt64 bytes,IOMemoryDescriptor *data) {
    auto *self=static_cast<QcomUSBConsole *>(target);
    if(!self || self!=__atomic_load_n(&controlOwner,__ATOMIC_ACQUIRE))return;
    if(!self->fState || self->fState->stopping || status || uintptr_t(parameter)!=0x20 || bytes!=7 || !data) return;
    UInt8 line[7];
    if(data->readBytes(0,line,7)==7 && USBConsoleFunction::validLineCoding(line,7)) {
        self->fState->gated([&]()->IOReturn {memcpy(self->fState->lineCoding,line,7);return kIOReturnSuccess;});
    }
}
void QcomUSBConsole::completed(void *target,void *parameter,IOReturn status,UInt32 bytes) {
    auto *self=static_cast<QcomUSBConsole *>(target);
    if(!self || !self->fState) { if(self)self->release(); return; }
    auto &s=*self->fState;
    const unsigned n=unsigned(uintptr_t(parameter));
    if(n>=2) {self->release();return;}
    s.gated([&]()->IOReturn {
        auto &c=s.channels[n];
        const UInt32 session=c.session;
        const UInt32 current=__atomic_load_n(&portState,__ATOMIC_ACQUIRE);
        c.busy=c.cancelling=false;
        bumpDiag(s.communication ? NoteComplete : (n ? TxComplete : RxComplete));
        if(status)bumpDiag(Errors);
        if(!s.communication && !n) {
            UInt32 state[]={UInt32(status),bytes,session,current,s.rxSession};
            self->setProperty("USBConsoleLastReceive",state,sizeof(state));
            if(!status) {
                if(s.active && bytes<=BufferBytes && session==current)s.received+=bytes;
                else s.rejected+=bytes;
            }
        }
        if(!s.communication && !n && !status && s.active && bytes<=BufferBytes &&
            session==current) {s.rxBytes=bytes;s.rxOffset=0;}
        if(!s.communication && n) {
            if(!status && bytes<c.length && session==current) {
                auto *p=static_cast<UInt8 *>(c.buffer->getBytesNoCopy());
                s.pendingTX=c.length-bytes;memmove(p,p+bytes,s.pendingTX);
            } else if(status || session!=current) {
                // Never retransmit an aborted/stale frame into a new session.
                s.pendingTX=0;
            }
        }
        if(status && status!=kIOReturnAborted && s.active && !s.stopping) {
            self->setProperty("USBConsoleLastError",UInt32(status),32);
        }
        return kIOReturnSuccess;
    });
    self->release();
}
void QcomUSBConsole::timer(OSObject *owner,IOTimerEventSource *) {
    auto *self=static_cast<QcomUSBConsole *>(owner);
    self->fState->gated([&]()->IOReturn {self->fState->poll();return kIOReturnSuccess;});
}
IOWorkLoop *QcomUSBConsole::getWorkLoop() const {return fState?fState->loop:IOService::getWorkLoop();}
bool QcomUSBConsole::start(IOService *provider) {
    auto *interface=IOUSBDeviceInterface::fromObject(provider);
    auto *function=OSDynamicCast(OSString,provider->getProperty("USBDeviceFunction"));
    const bool communication=function && function->isEqualTo("CheeseburgerCDCControl");
    if(!interface || !function || (!communication && !function->isEqualTo("CheeseburgerCDCData")) || fState) return false;
    if(communication) {
        QcomUSBConsole *expected=nullptr;
        if(!__atomic_compare_exchange_n(&controlOwner,&expected,this,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) return false;
    }
    if(!IOService::start(provider)) {if(communication)__atomic_store_n(&controlOwner,static_cast<QcomUSBConsole *>(nullptr),__ATOMIC_RELEASE);return false;}
    fStarted=true;
    auto *loop=provider->getWorkLoop();
    if(!loop) goto fail;
    fState=new State(this,interface,loop,communication);
    if(!fState) goto fail;
    {
        auto &s=*fState;
        s.gate=IOCommandGate::commandGate(this);s.timer=IOTimerEventSource::timerEventSource(this,timer);
        if(!s.gate || !s.timer || loop->addEventSource(s.gate)!=kIOReturnSuccess) goto fail;
        s.gateAdded=true;
        if(loop->addEventSource(s.timer)!=kIOReturnSuccess) goto fail;
        s.timerAdded=true;
        for(unsigned n=0;n<(communication?1u:2u);++n) {
            s.channels[n].buffer=IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,kIODirectionInOut,BufferBytes,64);
            if(!s.channels[n].buffer) goto fail;
        }
        if(interface->nativeAddAlternateSetting(communication?2:10,communication?2:0,communication?1:0)!=0) goto fail;
        s.channels[0].pipe=interface->nativeCreatePipe(communication?3:2,communication?1:0,communication?16:-1,communication?16:0,0,0);
        if(!s.channels[0].pipe) goto fail;
        if(!communication) {s.channels[1].pipe=interface->nativeCreatePipe(2,1,-1,0,0,0);if(!s.channels[1].pipe)goto fail;}
        if(interface->nativeSetDescription(communication?"Cheeseburger USB console control":"Cheeseburger USB console data")) goto fail;
        if(interface->nativeSetDescriptorHandler(descriptors,&s)) goto fail;
        s.descriptorHandler=true;
        if(communication) {if(interface->nativeSetControlHandler(this,control))goto fail;s.handler=true;}
        if(s.gated([&]()->IOReturn {return interface->nativeFinalize();})) goto fail;
        s.timer->setTimeoutMS(5);
        setProperty("USBConsoleComposite",true);
        IOLog("CheeseburgerUsbConsole: native CDC %s function ready\n",communication?"control":"data");
        registerService(); return true;
    }
fail:
    stop(provider);
    // stop can run before State was allocated.
    if(!fState && communication) __atomic_store_n(&controlOwner,static_cast<QcomUSBConsole *>(nullptr),__ATOMIC_RELEASE);
    return false;
}
IOReturn QcomUSBConsole::message(UInt32 type,IOService *provider,void *argument) {
    if(!fState || (type!=Activated && type!=Deactivated && type!=Alternate)) return IOService::message(type,provider,argument);
    auto &s=*fState;
    return s.gated([&]()->IOReturn {
        if(type==Deactivated) s.disconnect();
        else if(type==Activated && !s.stopping) {s.active=true;s.notificationPending=true;}
        else if(type==Alternate && (!argument || *static_cast<UInt32 *>(argument))) return kIOReturnUnsupported;
        return kIOReturnSuccess;
    });
}
void QcomUSBConsole::stop(IOService *provider) {
    if(fState && !fState->stopping) {
        auto &s=*fState;
        // Close the Family handler before any gate/sleep below.  The callback
        // checks controlOwner first, so a stale request can never touch a
        // half-torn state or a recycled gate.
        s.stopping=true;
        if(s.handler){s.interface->nativeClearControlHandler(this);s.handler=false;}
        auto shutdown=[&]()->IOReturn {
            s.disconnect();if(s.timer)s.timer->cancelTimeout();
            if(s.descriptorHandler){s.interface->nativeSetDescriptorHandler(nullptr,nullptr);s.descriptorHandler=false;}
            return kIOReturnSuccess;
        };
        if(s.gateAdded)s.gated(shutdown);else shutdown();
        if(s.timerAdded){s.loop->removeEventSource(s.timer);s.timerAdded=false;}
        // Keep the gate until free: aborted native callbacks may still arrive.
        if(s.communication)__atomic_store_n(&controlOwner,static_cast<QcomUSBConsole *>(nullptr),__ATOMIC_RELEASE);
    }
    if(fStarted){fStarted=false;IOService::stop(provider);}
}
void QcomUSBConsole::free() {
    if(fState) {
        auto &s=*fState;
        for(auto &c:s.channels) OSSafeReleaseNULL(c.buffer);
        if(s.gateAdded)s.loop->removeEventSource(s.gate);
        OSSafeReleaseNULL(s.timer);OSSafeReleaseNULL(s.gate);s.loop->release();
        s.interface->service()->release();delete fState;fState=nullptr;
    }
    IOService::free();
}
