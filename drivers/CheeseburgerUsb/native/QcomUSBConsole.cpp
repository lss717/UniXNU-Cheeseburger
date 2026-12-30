// SPDX-License-Identifier: BSD-2-Clause
#include "QcomUSBConsole.h"
#include "CheeseburgerUsb.h"
#include "USBConsoleBridge.h"
#include "USBConsoleFunction.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOCommandGate.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOLib.h>
#include <kern/thread.h>
#include <libkern/c++/OSString.h>
#include <pexpert/pexpert.h>
#include <stdarg.h>

static bool androidRebootQueued;

static void rebootIntoAndroid(void *, wait_result_t)
{
    PE_Video video = {};
    IOMemoryDescriptor *memory = nullptr;
    IOMemoryMap *mapping = nullptr;
    if (PE_current_console(&video) == 0 && video.v_baseAddr == 0x9d400000ULL &&
        video.v_width == 1080 && video.v_height == 1920 &&
        video.v_rowBytes == 4320 && video.v_depth == 32 && !video.v_rotate) {
        memory = IOMemoryDescriptor::withPhysicalAddress(
            video.v_baseAddr, video.v_rowBytes * video.v_height, kIODirectionInOut);
        if (memory) mapping = memory->map(kIOMapAnywhere | kIOMapInhibitCache);
    }
    const auto paint = [&](unsigned stage, UInt32 color) {
        if (!mapping || !mapping->getVirtualAddress()) return;
        auto *pixels = reinterpret_cast<volatile UInt32 *>(mapping->getVirtualAddress());
        for (unsigned y = 200; y < 224; ++y)
            for (unsigned x = 64 + stage * 32; x < 88 + stage * 32; ++x)
                pixels[y * 1080 + x] = color;
        __asm__ volatile("dsb sy" ::: "memory");
    };
    paint(0, 0x00ffffff);
    IOSleep(350);
    IOLog("CB USB: entering platform reboot\n");
    paint(1, 0x00ffff00);
    PEHaltRestart(kPERestartCPU);
    paint(2, 0x00ff0000);
    IOLog("CB USB: platform reboot returned\n");
    if (mapping) mapping->release();
    if (memory) memory->release();
}

class UsbAndroidRebootCommand {
    UInt8 frame[16] = {};
    unsigned used = 0;

    static UInt32 readLE32(const UInt8 *p)
    {
        return UInt32(p[0]) | UInt32(p[1]) << 8 |
               UInt32(p[2]) << 16 | UInt32(p[3]) << 24;
    }

public:
    void reset() { used = 0; }

    void receive(const UInt8 *bytes, unsigned length)
    {
        static constexpr UInt8 prefix[] = {'U', 'X', 'C', '1', 1, 1, 0, 0};
        for (unsigned i = 0; i < length; ++i) {
            const UInt8 byte = bytes[i];
            if (used < sizeof(prefix) && byte != prefix[used]) {
                used = 0;
                if (byte != prefix[0]) continue;
            }
            frame[used++] = byte;
            if (used != sizeof(frame)) continue;
            used = 0;
            UInt32 crc = ~UInt32(0);
            for (unsigned j = 0; j < 12; ++j) {
                crc ^= frame[j];
                for (unsigned bit = 0; bit < 8; ++bit)
                    crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
            }
            const UInt32 request = readLE32(frame + 8);
            if (!request || ~crc != readLE32(frame + 12)) continue;
            if (__atomic_exchange_n(&androidRebootQueued, true, __ATOMIC_ACQ_REL)) continue;
            thread_t thread = THREAD_NULL;
            if (kernel_thread_start(rebootIntoAndroid, nullptr, &thread) == KERN_SUCCESS) {
                IOLog("CB USB: ack req=%u op=reboot.android\n", request);
                thread_deallocate(thread);
            } else {
                __atomic_store_n(&androidRebootQueued, false, __ATOMIC_RELEASE);
                IOLog("CB USB: reboot.android worker unavailable req=%u\n", request);
            }
        }
    }
};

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
inline void putSnap(unsigned index, UInt32 value) {
    if(index<16)__atomic_store_n(&cheeseburger_usb_panic_snapshot[index],value,__ATOMIC_RELAXED);
}
inline void markerf(UInt32 code,const char *fmt,...) {
    char text[160];
    va_list ap;va_start(ap,fmt);
    const int length=vsnprintf(text,sizeof(text),fmt,ap);
    va_end(ap);
    if(length>0)ml_usb_console_marker(code,text,static_cast<unsigned>(length));
}
// OnePlus 5 has one device controller. Separate function instances share only port
// state, never descriptors, DMA, callbacks or controller ownership.
UInt32 portState=0;
QcomUSBConsole *controlOwner=nullptr;
bool dtr() { return (__atomic_load_n(&portState,__ATOMIC_ACQUIRE)&1)!=0; }
void terminal(bool open) {
    const auto old=__atomic_load_n(&portState,__ATOMIC_RELAXED);
    if ((old&1)!=unsigned(open)) {
        __atomic_store_n(&cheeseburger_usb_console_tx_ready,0U,__ATOMIC_RELEASE);
        __atomic_store_n(&portState,((old+2)&~1u)|unsigned(open),__ATOMIC_RELEASE);
    }
}
}
extern "C" volatile uint32_t cheeseburger_usb_console_diag[16] = {};
extern "C" volatile uint32_t cheeseburger_usb_console_tx_ready = 0U;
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
    UsbAndroidRebootCommand rebootCommand;
    unsigned txFrameBytes=0, txSent=0;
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
        if(!communication)putSnap(n?kUsbSnapTxSubmit:kUsbSnapRxSubmit,cheeseburger_usb_console_diag[n?TxSubmit:RxSubmit]);
        const auto status=c.pipe->nativeIO(c.buffer,bytes,&completion,nullptr,0);
        if (status!=kIOReturnSuccess) {
            bumpDiag(Errors);putSnap(kUsbSnapLastError,UInt32(status));
            markerf(0x31,"SUBMIT-FAIL ep=%u st=%x len=%u sess=%u",n,UInt32(status),bytes,c.session);
            if(c.busy){c.busy=false;owner->release();}
            return false;
        }
        return true;
    }
    void retireStale() {
        // A closed host handle is not a bus reset. Keep the existing native
        // transfers parked on the pipe and let the next completion retire
        // them; completed() rejects any completion whose session is stale.
        // The Family's pipe abort blocks the shared work loop when called from
        // this timer (the very loop that has to deliver EndTransfer).
        const auto session=__atomic_load_n(&portState,__ATOMIC_ACQUIRE);
        const unsigned count=communication ? 1u : 2u;
        for(unsigned n=0;n<count;++n) {
            auto &c=channels[n];
            if(c.busy && c.session!=session) c.cancelling=false;
        }
    }
    void sessionChanged() {
        const auto session=__atomic_load_n(&portState,__ATOMIC_ACQUIRE);
        if(rxSession==session) return;
        rebootCommand.reset();
        rxBytes=rxOffset=0;rxSession=session;
        if(!channels[1].busy) {pendingTX=txFrameBytes=txSent=0;}
        const bool enabled=active && dtr();
        markerf(0x04,"SESS n=%u open=%u active=%u online=%u",session,enabled?1u:0u,active?1u:0u,online?1u:0u);
        if(enabled!=online){ml_usb_console_set_enabled(enabled);online=enabled;}
        putDiag(Session,session);
        putDiag(Pending,0);
        putSnap(kUsbSnapPortState,session);
        putSnap(kUsbSnapLastOperation,4);
        retireStale();
    }
    void disconnect() {
        rebootCommand.reset();
        active=false; rxBytes=rxOffset=0;
        if (communication) terminal(false);
        else { ml_usb_console_set_enabled(false); online=false; }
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
                        rebootCommand.receive(p+rxOffset,rxBytes-rxOffset);
                        rxOffset=rxBytes;
                    }
                    if(rxOffset==rxBytes && !channels[0].busy) {rxOffset=rxBytes=0;submit(0,BufferBytes);}
                    if(!channels[1].busy && !channels[1].cancelling) {
                        if(!pendingTX) {
                            const unsigned frame=ml_usb_console_read_tx(channels[1].buffer->getBytesNoCopy(),BufferBytes);
                            if(frame){pendingTX=frame;txFrameBytes=frame;txSent=0;}
                        }
                        if(pendingTX && submit(1,pendingTX)) {
                            putDiag(TxBytesDiag,pendingTX);
                            putSnap(kUsbSnapLastOperation,5);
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
// Native interfaces and pipes inherit the controller's work loop. Keep the
// control and data functions independent: the control handler only records the
// new DTR generation and each timer changes its own submission state. A host
// handle close is not a bus reset, so the single native transfer on each pipe
// is left parked until completion or real endpoint teardown; completing it
// from within the shared work loop by calling nativeAbortGated deadlocks it.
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
    putSnap(kUsbSnapLastSetup,UInt32(setup->type)|(UInt32(setup->request)<<8)|(UInt32(setup->value)<<16));
    putSnap(kUsbSnapLastOperation,1);
    markerf(0x20,"CTL obj=%x t=%02x r=%02x v=%04x i=%u l=%u sess=%u",
        UInt32(uintptr_t(target)),setup->type,setup->request,setup->value,setup->index,setup->length,portState);
    self->retain();
    bool handled=false;
    self->fState->gated([&]()->IOReturn {
        handled=controlGated(target,setup,status,buffer,length,completion);
        return kIOReturnSuccess;
    });
    if(handled) {
        bumpDiag(ControlHandled);
        putSnap(kUsbSnapLastControl,UInt32(handled?1u:0u)|(UInt32(*status)<<1));
        putSnap(kUsbSnapLastOperation,2);
        markerf(0x21,"CTL-DONE r=%02x h=%u st=%x",setup->request,handled?1u:0u,UInt32(*status));
    } else {
        putSnap(kUsbSnapLastControl,0);
    }
    putSnap(kUsbSnapPortState,portState);
    self->release();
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
        const UInt32 old=__atomic_load_n(&portState,__ATOMIC_ACQUIRE);
        const UInt32 next=(old&1u)!=(setup->value&1u)?((old+2u)&~1u)|(setup->value&1u):old;
        markerf(0x22,"DTR val=%u dtr=%u old=%u next=%u obj=%x",setup->value,setup->value&1u,old,next,UInt32(uintptr_t(target)));
        self->setProperty("USBConsoleLineState",setup->value,32);
        terminal(setup->value&1);
        putSnap(kUsbSnapPortState,portState);
        putSnap(kUsbSnapLastOperation,3);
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
        if(!s.communication)putSnap(n?kUsbSnapTxComplete:kUsbSnapRxComplete,
            cheeseburger_usb_console_diag[n?TxComplete:RxComplete]);
        if(status){bumpDiag(Errors);putSnap(kUsbSnapLastError,UInt32(status));}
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
            if(!status) {
                s.txSent+=bytes;
                if(bytes<c.length && session==current) {
                    auto *p=static_cast<UInt8 *>(c.buffer->getBytesNoCopy());
                    s.pendingTX=c.length-bytes;memmove(p,p+bytes,s.pendingTX);
                } else if(s.txFrameBytes && s.txSent>=s.txFrameBytes) {
                    if (session==current && dtr()) {
                        __atomic_store_n(&cheeseburger_usb_console_tx_ready,current,__ATOMIC_RELEASE);
                    }
                    ml_usb_console_tx_complete(true);
                    s.txFrameBytes=s.txSent=s.pendingTX=0;
                    putSnap(kUsbSnapLastOperation,6);
                } else {
                    if(bytes<c.length) {
                        markerf(0x31,"TX-PART-STALE bytes=%u sess=%u cur=%u",bytes,session,current);
                    }
                    ml_usb_console_tx_complete(false);
                    s.txFrameBytes=s.txSent=s.pendingTX=0;
                }
            } else {
                ml_usb_console_tx_complete(false);
                s.pendingTX=s.txFrameBytes=s.txSent=0;
                markerf(0x31,"TX-FAIL n=%u st=%x bytes=%u sess=%u cur=%u",n,UInt32(status),bytes,session,current);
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
        markerf(0x10,"START obj=%x comm=%u if=%u",UInt32(uintptr_t(this)),communication?1u:0u,s.interfaceNumber);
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
    markerf(type==Activated?0x30:0x32,"MSG type=%x obj=%x",type,UInt32(uintptr_t(this)));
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
        markerf(0x50,"STOP-BEGIN obj=%x comm=%u sess=%u",UInt32(uintptr_t(this)),s.communication?1u:0u,portState);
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
        markerf(0x51,"STOP-END obj=%x comm=%u",UInt32(uintptr_t(this)),s.communication?1u:0u);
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
