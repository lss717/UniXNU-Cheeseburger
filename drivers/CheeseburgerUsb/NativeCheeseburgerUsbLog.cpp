// SPDX-License-Identifier: BSD-2-Clause
// Kernel-resident UXNL1 producer for the composite CDC console.
//
// The bounded ring is written by kprintf on any CPU with a non-blocking
// try-lock.  One USB sender drains it into a private in-flight frame; a frame
// is only committed after the bulk-IN transfer completes.  There is one
// in-flight slot, so a failed/disconnected transfer is replayed with the same
// sequence number rather than being mixed with newer ring contents.
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/proc.h>
#include <kern/backtrace.h>
#include <kern/thread.h>
#include <kern/task.h>
#include <vm/vm_map.h>
#include <libkern/copyio.h>
#include <kern/clock.h>
#include <IOKit/IOService.h>
#include <IOKit/IONotifier.h>
#include <pexpert/pexpert.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include "UniXNULogFormat.h"
#include "UniXNULogRing.h"
#include "CheeseburgerUsb.h"
#include "USBConsoleBridge.h"
#include "CheeseburgerUsbDebugCal.h"
#include "CheeseburgerUsbLogDrop.h"
#include "CheeseburgerUsbLogLock.h"
#include "CheeseburgerUsbRpmBundle.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h"

extern "C" int unixnu_log_sample_processes(char *, size_t, uint64_t *);
extern "C" int cheeseburger_pairfs_tail(char *, unsigned int);
extern "C" int native_ui_com_telemetry(char *, unsigned long);
extern "C" volatile unsigned int unixnu_log_lockdownd_pid;
extern "C" thread_t get_firstthread(task_t);

namespace {
constexpr unsigned RingBytes=32768;
constexpr unsigned MarkerCount=64;
constexpr unsigned MarkerBytes=192;
constexpr unsigned FrameMax=UNIXNU_LOG_USB_MAX_FRAME;
constexpr unsigned MaxPayload=UNIXNU_LOG_USB_MAX_PAYLOAD; // 1984
struct MarkerRecord { uint16_t length; uint8_t text[MarkerBytes]; };

uint8_t ringBytes[RingBytes];
UniXNULogRing ring = { ringBytes, RingBytes, 0, 0, 0 };
MarkerRecord markers[MarkerCount];
unsigned markerHead, markerCount;
CheeseburgerUsbLogLock ringLock;
CheeseburgerUsbLogLock markerLock;
volatile uint64_t ringLockDrops;
volatile uint64_t markerLockDrops;
volatile uint64_t ringLockWriterDrops;
volatile uint64_t ringLockDrainerDrops;
volatile uint64_t ringLockUnknownDrops;
volatile uint64_t markerLockWriterDrops;
volatile uint64_t markerLockDrainerDrops;
volatile uint64_t markerLockUnknownDrops;
volatile uint64_t markerDrops;
CheeseburgerUsbLogDropReportState dropReportState;
volatile uint32_t logArmed, txEnabled;
CheeseburgerUsbDebugCalCore debugCalCore;
CheeseburgerUsbRpmBundleCore rpmBundleCore;
CheeseburgerUsbRpmTailCore rpmTailCore;
volatile uint64_t cpuLastTicks[8];
volatile uint64_t cpuTicks[8];
volatile uint32_t cpuState[8]; // 0 unsampled, 1 idle, 2 active
uint32_t bootId, nextSequence=1, eventSequence, statusHeartbeat;
uint8_t payloadScratch[MaxPayload];
uint8_t inFlight[FrameMax];
unsigned inFlightLength;
uint32_t inFlightSequence;
uint32_t inFlightType;
uint32_t inFlightSession;
bool inFlightActive;
uint64_t lastStatusUs;
uint32_t pollCount;
char cpuSummary[384];
uint64_t cpuSummaryUs;
char processSummary[256];
uint64_t processSummaryUs;
char uiSummary[1024];
uint64_t uiSummaryUs;

char lastMuxLog[128];
char firstMuxError[128];
char firstMuxIgnore[128];
char firstMuxSendTrace[128];
char firstMuxData[128];
char firstMuxOut[128];
uint32_t muxSubmitAtData[4];
uint32_t muxFailAtData[4];
uint32_t muxCompleteAtData[4];
volatile uint32_t muxEventsSeen;
volatile uint32_t muxEventsAtData;
volatile uint32_t muxGateAtData[2];
IOService *volatile muxService;
volatile uintptr_t muxSessionAtData;
volatile uint32_t muxSockPeek;
volatile uint32_t muxHostAttachReposts;
volatile uint64_t muxHostAttachLastUs;
constexpr unsigned LockdownFrameSlots=5;
volatile uint32_t lockdowndOffsets[LockdownFrameSlots];
volatile uint32_t lockdowndFrames[LockdownFrameSlots];
volatile unsigned int lastMuxSeq;
bool muxLogCaptured;
IONotifier *volatile muxDebugNotifier;
volatile uint32_t muxDebugArming;
volatile uint32_t muxDebugState;

bool containsText(const char *line,unsigned long length,const char *needle) {
    unsigned long n=0,i;
    while(needle[n])n++;
    if(!n||n>length)return false;
    for(i=0;i+n<=length;i++){
        unsigned long j=0;
        while(j<n&&line[i+j]==needle[j])j++;
        if(j==n)return true;
    }
    return false;
}

void copyMuxLine(char *destination,size_t capacity,const char *line,
                 unsigned long length) {
    unsigned long i=0;
    while(i+1U<capacity&&i<length) {
        const char c=line[i];
        if(c=='\r'||c=='\n')break;
        destination[i]=c;
        ++i;
    }
    destination[i]=0;
}

extern "C" int sock_getsockopt(void *so,int level,int optname,
    void *optval,int *optlen);

inline uint32_t loadMuxU32(const volatile uint8_t *base,size_t offset) {
    return __atomic_load_n(reinterpret_cast<const volatile uint32_t *>(base + offset),__ATOMIC_ACQUIRE);
}

inline uintptr_t loadMuxPointer(const volatile uint8_t *base,size_t offset) {
    return __atomic_load_n(reinterpret_cast<const volatile uintptr_t *>(base + offset),__ATOMIC_ACQUIRE);
}

inline uint8_t loadMuxU8(const volatile uint8_t *base,size_t offset) {
    return __atomic_load_n(base + offset,__ATOMIC_ACQUIRE);
}

/* Read-only, bounded snapshot of the exact 20G81 AppleUSBDeviceMux fields
 * checked at entry to sendMuxSegment.  The service is retained by the match
 * callback before this snapshot runs, and the callback is invoked from the
 * mux input thread while its session list is live. */
void snapshotMuxGate() {
    IOService *mux=__atomic_load_n(&muxService,__ATOMIC_ACQUIRE);
    if(mux==nullptr) {
        __atomic_store_n(&muxGateAtData[0],0U,__ATOMIC_RELEASE);
        return;
    }
    const volatile uint8_t *muxBytes=reinterpret_cast<const volatile uint8_t *>(mux);
    const uintptr_t session=loadMuxPointer(muxBytes,0x178);
    const uint32_t inflight=loadMuxU32(muxBytes,0xf4);
    const uintptr_t writeHead=loadMuxPointer(muxBytes,0x100);
    const uint32_t active=loadMuxU32(muxBytes,0xc0);
    const uint8_t blocked=loadMuxU8(muxBytes,0xd8);
    uint32_t state=0;
    uintptr_t socket=0;
    uintptr_t receiveData=0;
    if(session!=0) {
        const volatile uint8_t *sessionBytes=reinterpret_cast<const volatile uint8_t *>(session);
        state=loadMuxU32(sessionBytes,0x20);
        socket=loadMuxPointer(sessionBytes,0x40);
        receiveData=loadMuxPointer(sessionBytes,0x58);
    }
    uint32_t mask=0x80U; /* retained mux service */
    if(state==2U)mask|=1U;
    if(inflight<=1U)mask|=2U;
    if(writeHead!=0)mask|=4U;
    if(socket!=0)mask|=8U;
    if(active!=0)mask|=16U;
    if(blocked==0)mask|=32U;
    if(receiveData!=0)mask|=64U;
    const uint32_t packed=mask | ((inflight>15U?15U:inflight)<<8) |
        ((state>15U?15U:state)<<12);
    __atomic_store_n(&muxGateAtData[0],packed,__ATOMIC_RELEASE);
    __atomic_store_n(&muxSessionAtData,session,__ATOMIC_RELEASE);
    __atomic_store_n(&muxSockPeek,0x00ff0000U,__ATOMIC_RELEASE);
}

/* Read-only follow-up of the session captured at the first data segment.
 * Verify it is still linked in the mux session list, read the 0x48 flag
 * word and query the socket receive queue (SOL_SOCKET/SO_NREAD=0x1020).
 * A non-zero count proves the local listener wrote a reply the mux has
 * not delivered yet.  The socket call is only made while the session is
 * still linked and in state 2. */
/* Diagnostic experiment: re-post the host-attached message (0xe3ff8201)
 * that AppleUSBDeviceMux itself sends to its clients on interface
 * activation.  The payload is the same speed word the mux stored in
 * mux+0xc0.  Sent at most 30 times, at most once a second. */
inline uint64_t nowTicks();
inline uint64_t ticksToUs(uint64_t ticks);

void repostMuxHostAttached() {
    IOService *mux=__atomic_load_n(&muxService,__ATOMIC_ACQUIRE);
    if(mux==nullptr)return;
    if(__atomic_load_n(&muxHostAttachReposts,__ATOMIC_ACQUIRE)>=30U)return;
    const volatile uint8_t *b=reinterpret_cast<const volatile uint8_t *>(mux);
    uint32_t speed=loadMuxU32(b,0xc0);
    if(speed==0)return;
    const uint64_t us=ticksToUs(nowTicks());
    const uint64_t last=__atomic_load_n(&muxHostAttachLastUs,__ATOMIC_ACQUIRE);
    if(last!=0&&us>=last&&us-last<1000000ULL)return;
    __atomic_store_n(&muxHostAttachLastUs,us,__ATOMIC_RELEASE);
    __atomic_add_fetch(&muxHostAttachReposts,1U,__ATOMIC_ACQ_REL);
    mux->messageClients(0xe3ff8201U,&speed,4);
}

void sampleMuxSessionSocket() {
    const uintptr_t session=__atomic_load_n(&muxSessionAtData,__ATOMIC_ACQUIRE);
    IOService *mux=__atomic_load_n(&muxService,__ATOMIC_ACQUIRE);
    if(session==0||mux==nullptr)return;
    const volatile uint8_t *muxBytes=reinterpret_cast<const volatile uint8_t *>(mux);
    uintptr_t node=loadMuxPointer(muxBytes,0x178);
    bool live=false;
    for(unsigned i=0;i<32U&&node!=0;++i) {
        if(node==session){live=true;break;}
        node=loadMuxPointer(reinterpret_cast<const volatile uint8_t *>(node),0);
    }
    if(!live)return;
    const volatile uint8_t *sessionBytes=reinterpret_cast<const volatile uint8_t *>(session);
    const uint32_t state=loadMuxU32(sessionBytes,0x20);
    const uint32_t flags=loadMuxU32(sessionBytes,0x48);
    const uintptr_t socket=loadMuxPointer(sessionBytes,0x40);
    if(socket==0||state!=2U)return;
    int value=0;
    int length=static_cast<int>(sizeof(value));
    if(sock_getsockopt(reinterpret_cast<void *>(socket),0xffff,0x1020,
            &value,&length)!=0||value<0)return;
    const uint32_t nread=value>0xfe?0xfeU:static_cast<uint32_t>(value);
    const uint32_t peek=(flags&0xffU)|((state&0xfU)<<8)|(nread<<16);
    __atomic_store_n(&muxSockPeek,peek,__ATOMIC_RELEASE);
}

void noteMuxEvents(const char *line,unsigned long length) {
    uint32_t bits=0;
    if(containsText(line,length,"handleConnectResult"))bits|=1U<<0;
    if(containsText(line,length,"newSession"))bits|=1U<<1;
    if(containsText(line,length,"sessionUpcall"))bits|=1U<<2;
    if(containsText(line,length,"sock_receive returned errno"))bits|=1U<<3;
    if(containsText(line,length,"OUT "))bits|=1U<<4;
    if(containsText(line,length,"send error"))bits|=1U<<5;
    if(containsText(line,length,"socketIsClosed"))bits|=1U<<6;
    if(containsText(line,length,"handleMuxTCPInput"))bits|=1U<<7;
    if(containsText(line,length,"Copying"))bits|=1U<<8;
    if(containsText(line,length,"Injecting"))bits|=1U<<9;
    if(bits!=0)__atomic_fetch_or(&muxEventsSeen,bits,__ATOMIC_RELEASE);
}

bool isMuxFailure(const char *line,unsigned long length) {
    return containsText(line,length,"send error")||
           containsText(line,length,"short tcp header")||
           containsText(line,length,"th.th_flags")||
           containsText(line,length,"th.th_seq")||
           containsText(line,length,"advertised window")||
           containsText(line,length,"I don't know why");
}

bool isMuxIgnored(const char *line,unsigned long length) {
    return containsText(line,length,"duplicate ack");
}

bool isMuxSendTrace(const char *line,unsigned long length) {
    return containsText(line,length,"Injecting")||
           containsText(line,length,"Copying");
}

bool hasMuxPayload(const char *line,unsigned long length) {
    if(!containsText(line,length,"IN  "))return false;
    for(unsigned long i=0;i<length;++i) {
        if(line[i]!='(')continue;
        unsigned long value=0;
        unsigned long j=i+1U;
        while(j<length&&line[j]>='0'&&line[j]<='9') {
            value=value*10U+static_cast<unsigned long>(line[j]-'0');
            ++j;
        }
        if(j>i+1U&&j<length&&line[j]==')'&&value>0U)return true;
    }
    return false;
}

void captureMuxLine(const char *line,unsigned long length) {
    if(!containsText(line,length,"handleMuxTCPInput")&&
       !containsText(line,length,"handleConnectResult")&&
       !containsText(line,length,"newSession")&&
       !containsText(line,length,"sessionUpcall")&&
       !containsText(line,length,"sock_")&&
       !containsText(line,length,"IN  ")&&
       !containsText(line,length,"OUT "))return;
    noteMuxEvents(line,length);
    copyMuxLine(lastMuxLog,sizeof(lastMuxLog),line,length);
    if(firstMuxError[0]==0&&isMuxFailure(line,length)) {
        copyMuxLine(firstMuxError,sizeof(firstMuxError),line,length);
    }
    if(firstMuxIgnore[0]==0&&isMuxIgnored(line,length)) {
        copyMuxLine(firstMuxIgnore,sizeof(firstMuxIgnore),line,length);
    }
    if(firstMuxSendTrace[0]==0&&isMuxSendTrace(line,length)) {
        if(containsText(line,length,"Copying"))snapshotMuxGate();
        copyMuxLine(firstMuxSendTrace,sizeof(firstMuxSendTrace),line,length);
    }
    if(firstMuxData[0]==0&&hasMuxPayload(line,length)) {
        for(unsigned int i=0;i<4U;++i) {
            __atomic_store_n(&muxSubmitAtData[i],
                __atomic_load_n(&cheeseburger_usb_mux_ep_submit[i],__ATOMIC_ACQUIRE),__ATOMIC_RELEASE);
            __atomic_store_n(&muxFailAtData[i],
                __atomic_load_n(&cheeseburger_usb_mux_ep_fail[i],__ATOMIC_ACQUIRE),__ATOMIC_RELEASE);
            __atomic_store_n(&muxCompleteAtData[i],
                __atomic_load_n(&cheeseburger_usb_mux_ep_complete[i],__ATOMIC_ACQUIRE),__ATOMIC_RELEASE);
        }
        __atomic_store_n(&muxEventsAtData,__atomic_load_n(&muxEventsSeen,__ATOMIC_ACQUIRE),__ATOMIC_RELEASE);
        copyMuxLine(firstMuxData,sizeof(firstMuxData),line,length);
    }
    if(firstMuxOut[0]==0&&firstMuxData[0]!=0&&containsText(line,length,"OUT ")) {
        copyMuxLine(firstMuxOut,sizeof(firstMuxOut),line,length);
    }
    muxLogCaptured=true;
    __atomic_add_fetch(&lastMuxSeq,1u,__ATOMIC_RELEASE);
}

inline uint64_t nowTicks() { return mach_absolute_time(); }
inline uint64_t ticksToUs(uint64_t ticks) {
    uint64_t ns=0;
    absolutetime_to_nanoseconds(ticks,&ns);
    return ns/1000u;
}
uint32_t makeBootId() {
    uint32_t value=__atomic_load_n(&bootId,__ATOMIC_ACQUIRE);
    if(value) return value;
    uint32_t candidate=static_cast<uint32_t>(nowTicks()>>12)^0x020A8101u;
    if(!candidate) candidate=1;
    uint32_t expected=0;
    if(__atomic_compare_exchange_n(&bootId,&expected,candidate,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))
        return candidate;
    return expected;
}
bool lockRingWriter(uint32_t *observed) {
    return CheeseburgerUsbLogLockTryRole(
        &ringLock,CHEESEBURGER_USB_LOG_LOCK_WRITER,observed)!=0;
}
void unlockRingWriter() {
    (void)CheeseburgerUsbLogLockReleaseRole(
        &ringLock,CHEESEBURGER_USB_LOG_LOCK_WRITER);
}
bool lockRingDrainer() {
    return CheeseburgerUsbLogLockTryRole(
        &ringLock,CHEESEBURGER_USB_LOG_LOCK_DRAINER,nullptr)!=0;
}
void unlockRingDrainer() {
    (void)CheeseburgerUsbLogLockReleaseRole(
        &ringLock,CHEESEBURGER_USB_LOG_LOCK_DRAINER);
}
bool lockMarkerWriter(uint32_t *observed) {
    return CheeseburgerUsbLogLockTryRole(
        &markerLock,CHEESEBURGER_USB_LOG_LOCK_WRITER,observed)!=0;
}
void unlockMarkerWriter() {
    (void)CheeseburgerUsbLogLockReleaseRole(
        &markerLock,CHEESEBURGER_USB_LOG_LOCK_WRITER);
}
bool lockMarkerDrainer() {
    return CheeseburgerUsbLogLockTryRole(
        &markerLock,CHEESEBURGER_USB_LOG_LOCK_DRAINER,nullptr)!=0;
}
void unlockMarkerDrainer() {
    (void)CheeseburgerUsbLogLockReleaseRole(
        &markerLock,CHEESEBURGER_USB_LOG_LOCK_DRAINER);
}
void accountRingLockFailure(uint32_t observed,uint64_t bytes) {
    switch(CheeseburgerUsbLogLockHeldClass(observed)) {
        case CHEESEBURGER_USB_LOG_LOCK_HELD_WRITER:
            CheeseburgerUsbLogDropCounterAdd(&ringLockWriterDrops,bytes);break;
        case CHEESEBURGER_USB_LOG_LOCK_HELD_DRAINER:
            CheeseburgerUsbLogDropCounterAdd(&ringLockDrainerDrops,bytes);break;
        default:
            CheeseburgerUsbLogDropCounterAdd(&ringLockUnknownDrops,bytes);break;
    }
    /* Bucket first, aggregate second: a concurrent snapshot may briefly mark
       the role split invalid but cannot observe a changed aggregate total that
       has no matching role classification. */
    CheeseburgerUsbLogDropCounterAdd(&ringLockDrops,bytes);
}
void accountMarkerLockFailure(uint32_t observed,uint64_t bytes) {
    switch(CheeseburgerUsbLogLockHeldClass(observed)) {
        case CHEESEBURGER_USB_LOG_LOCK_HELD_WRITER:
            CheeseburgerUsbLogDropCounterAdd(&markerLockWriterDrops,bytes);break;
        case CHEESEBURGER_USB_LOG_LOCK_HELD_DRAINER:
            CheeseburgerUsbLogDropCounterAdd(&markerLockDrainerDrops,bytes);break;
        default:
            CheeseburgerUsbLogDropCounterAdd(&markerLockUnknownDrops,bytes);break;
    }
    CheeseburgerUsbLogDropCounterAdd(&markerLockDrops,bytes);
}
inline void putSnapshot(unsigned index,uint32_t value) {
    if(index<16)__atomic_store_n(&cheeseburger_usb_panic_snapshot[index],value,__ATOMIC_RELAXED);
}
inline void bumpSnapshot() {
    __atomic_add_fetch(&cheeseburger_usb_panic_snapshot[1],1u,__ATOMIC_RELAXED);
}
char *appendText(char *out,const char *text) {
    while(*text)*out++=*text++;
    return out;
}
char *appendTextLimited(char *out,const char *end,const char *text) {
    while(out<end&&*text)*out++=*text++;
    return out;
}
char *appendU32(char *out,uint32_t value) {
    char digits[10];unsigned count=0;
    do{digits[count++]=char('0'+value%10);value/=10;}while(value);
    while(count)*out++=digits[--count];
    return out;
}
char *appendU64(char *out,uint64_t value) {
    char digits[20];unsigned count=0;
    do{digits[count++]=char('0'+value%10);value/=10;}while(value);
    while(count)*out++=digits[--count];
    return out;
}
inline uint32_t consoleSession() {
    return __atomic_load_n(&cheeseburger_usb_console_diag[12],__ATOMIC_ACQUIRE);
}
void appendRpmBundleDiag(char *&p,uint64_t nowUs) {
    (void)nowUs;
    const CheeseburgerUsbRpmBundleDiag d=
        CheeseburgerUsbRpmBundleSnapshot(&rpmBundleCore);
    p=appendText(p," rpmb=st");p=appendU32(p,d.Accepted);
    p=appendText(p,",fl");p=appendU32(p,d.Failure);
    p=appendText(p,",of");p=appendU32(p,d.Offers);
    p=appendText(p,",ac");p=appendU32(p,d.Accepts);
    p=appendText(p,",rj");p=appendU32(p,d.Rejects);
    p=appendText(p,",sb");p=appendU32(p,d.Submitted);
    p=appendText(p,",rt");p=appendU32(p,d.Retries);
    p=appendText(p,",tx");p=appendU32(p,d.TxComplete);
    p=appendText(p,",tf");p=appendU32(p,d.TxFail);
    p=appendText(p,",ef");p=appendU32(p,d.EncodeFail);
    p=appendText(p,",ls");p=appendU32(p,d.LastSequence);
    p=appendText(p,",se");p=appendU32(p,d.SessionReady);
}
char *appendHex32(char *out,uint32_t value) {
    static const char hex[]="0123456789abcdef";
    for(int shift=28;shift>=0;shift-=4)*out++=hex[(value>>shift)&15];
    return out;
}

char appendHexNibble(char *&out,uint32_t value) {
    static const char hex[]="0123456789abcdef";
    if(value>15U)value=15U;
    *out++=hex[value];
    return hex[value];
}

/* Prefix of dyld_all_image_infos and dyld_image_info, as defined by the
 * 64-bit user ABI in <kdp/kdp_dyld.h>.  Only infoArray[0] (the main
 * executable) is needed here. */
struct LockdownDyldAllImageInfosHead {
    uint32_t version;
    uint32_t infoArrayCount;
    uint64_t infoArray;
};
struct LockdownDyldImageInfo {
    uint64_t imageLoadAddress;
    uint64_t imageFilePath;
    uint64_t imageFileModDate;
};

bool readLockdownImageBase(task_t task,uint64_t *base) {
    if(task==nullptr||base==nullptr)return false;
    const uint64_t infoAddress=
        static_cast<uint64_t>(task_get_all_image_info_addr(task));
    if(infoAddress==0U)return false;
    vm_map_t map=get_task_map_reference(task);
    if(map==nullptr)return false;
    vm_map_t oldMap=vm_map_switch(map);
    LockdownDyldAllImageInfosHead head={0,0,0};
    LockdownDyldImageInfo first={0,0,0};
    uint32_t magic=0;
    bool ok=false;
    if(copyin(static_cast<user_addr_t>(infoAddress),&head,sizeof(head))==0&&
       head.infoArrayCount>0U&&head.infoArray!=0U&&
       copyin(static_cast<user_addr_t>(head.infoArray),&first,sizeof(first))==0&&
       first.imageLoadAddress!=0U&&
       copyin(static_cast<user_addr_t>(first.imageLoadAddress),&magic,sizeof(magic))==0&&
       magic==0xfeedfacfU) {
        *base=first.imageLoadAddress;
        ok=true;
    }
    vm_map_switch(oldMap);
    vm_map_deallocate(map);
    return ok;
}

/* Diagnostic: sample lockdownd's main thread user backtrace at most once a
 * second.  Record up to five frames that fall inside the lockdownd __TEXT
 * (0xec000 bytes) with their five-digit offsets and backtrace indices. */
void sampleLockdowndThreads() {
    static uint64_t lastUs;
    const uint64_t us=ticksToUs(nowTicks());
    if(lastUs!=0&&us>=lastUs&&us-lastUs<1000000ULL)return;
    lastUs=us;
    const unsigned int pid=__atomic_load_n(&unixnu_log_lockdownd_pid,__ATOMIC_ACQUIRE);
    if(pid==0)return;
    proc_t p=proc_find(static_cast<int>(pid));
    if(p==nullptr)return;
    task_t task=proc_task(p);
    if(task!=nullptr) {
        for(unsigned int i=0;i<LockdownFrameSlots;++i) {
            __atomic_store_n(&lockdowndOffsets[i],0x000fffffU,__ATOMIC_RELEASE);
            __atomic_store_n(&lockdowndFrames[i],0xffU,__ATOMIC_RELEASE);
        }
        uint64_t imageBase=0;
        const bool haveBase=readLockdownImageBase(task,&imageBase);
        thread_t th=get_firstthread(task);
        if(th!=nullptr) {
            uintptr_t bt[8];
            struct backtrace_user_info info=BTUINFO_INIT;
            struct backtrace_control ctl=BTCTL_INIT;
            ctl.btc_user_thread=th;
            unsigned int frames=backtrace_user(bt,8,&ctl,&info);
            if(frames>0U) {
                if(haveBase) {
                    unsigned int matches=0;
                    for(unsigned int i=0;i<frames&&matches<LockdownFrameSlots;++i) {
                        const uintptr_t raw=bt[i]&0x0000ffffffffffffULL;
                        if(raw>=imageBase&&raw-imageBase<0x00000000000ec000ULL) {
                            __atomic_store_n(&lockdowndOffsets[matches],
                                static_cast<uint32_t>(raw-imageBase),__ATOMIC_RELEASE);
                            __atomic_store_n(&lockdowndFrames[matches],i,__ATOMIC_RELEASE);
                            ++matches;
                        }
                    }
                }
            }
            thread_deallocate(th);
        }
    }
    proc_rele(p);
}

void formatMuxCounterLine(char *out,size_t capacity) {
    if(out==nullptr||capacity==0)return;
    repostMuxHostAttached();
    sampleMuxSessionSocket();
    sampleLockdowndThreads();
    char line[64];char *p=line;
    const auto nibble = [](char *&at,uint32_t value) {
        (void)appendHexNibble(at,value);
    };
    for(unsigned int i=0;i<LockdownFrameSlots;++i) {
        if(i!=0U)*p++=' ';
        *p++='O';
        const uint32_t offset=__atomic_load_n(&lockdowndOffsets[i],__ATOMIC_ACQUIRE);
        for(int shift=16;shift>=0;shift-=4)nibble(p,(offset>>shift)&15U);
        *p++='/';
        const uint32_t frame=__atomic_load_n(&lockdowndFrames[i],__ATOMIC_ACQUIRE);
        nibble(p,frame>15U?15U:frame);
    }
    *p=0;
    strlcpy(out,line,capacity);
}

void setMuxDebugState(uint32_t state,const char *note) {
    const uint32_t previous=__atomic_exchange_n(&muxDebugState,state,__ATOMIC_ACQ_REL);
    if(previous==state||muxLogCaptured||note==nullptr)return;
    unsigned long length=0;
    while(note[length]&&length<sizeof(lastMuxLog)-1U) {
        lastMuxLog[length]=note[length];
        ++length;
    }
    lastMuxLog[length]=0;
    __atomic_add_fetch(&lastMuxSeq,1u,__ATOMIC_RELEASE);
}

void configureMuxDebug(IOService *mux) {
    if(mux==nullptr)return;
    if(__atomic_load_n(&muxService,__ATOMIC_ACQUIRE)==nullptr) {
        mux->retain();
        IOService *expected=nullptr;
        if(!__atomic_compare_exchange_n(&muxService,&expected,mux,false,
            __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))mux->release();
    }
    OSDictionary *properties=OSDictionary::withCapacity(1);
    OSNumber *level=OSNumber::withNumber(static_cast<unsigned long long>(15U),32U);
    bool prepared=false;
    if(properties!=nullptr&&level!=nullptr) {
        prepared=properties->setObject("DebugLevel",level);
    }
    if(level!=nullptr)level->release();
    IOReturn result=kIOReturnNoMemory;
    if(prepared)result=mux->setProperties(properties);
    if(properties!=nullptr)properties->release();
    if(result==kIOReturnSuccess) {
        setMuxDebugState(0x30000000U,"mux DebugLevel=15 ok");
    } else {
        setMuxDebugState(0x20000000U|(static_cast<uint32_t>(result)&0x0fffffffU),
            "mux DebugLevel set failed");
    }
}

bool muxDebugMatched(void *,void *,IOService *newService,IONotifier *) {
    configureMuxDebug(newService);
    return true;
}

void appendTimePrefix(char *&p,uint64_t us) {
    p=appendText(p,"t=");p=appendU64(p,us);*p++=' ';
}
void queueMarkerLocked(uint32_t code,const char *text,unsigned length) {
    if(!text||!length)return;
    if(!logArmed)return;
    uint64_t us=ticksToUs(nowTicks());
    char line[MarkerBytes];
    char *p=line;
    appendTimePrefix(p,us);
    unsigned room=MarkerBytes-static_cast<unsigned>(p-line);
    if(length>room)length=room;
    memcpy(p,text,length);p+=length;
    if(!length||p[-1]!='\n')*p++='\n';
    unsigned n=static_cast<unsigned>(p-line);
    uint32_t observed=0;
    if(!lockMarkerWriter(&observed)) {
        accountMarkerLockFailure(observed,n);
    } else {
        if(markerCount==MarkerCount) {
            CheeseburgerUsbLogDropCounterAdd(&markerDrops,markers[markerHead].length);
            markerHead=(markerHead+1)%MarkerCount;
            --markerCount;
        }
        unsigned tail=(markerHead+markerCount)%MarkerCount;
        markers[tail].length=static_cast<uint16_t>(n);
        memcpy(markers[tail].text,line,n);
        ++markerCount;
        unlockMarkerWriter();
    }
    uint32_t seq=__atomic_add_fetch(&eventSequence,1u,__ATOMIC_RELAXED);
    putSnapshot(4,seq);putSnapshot(14,code);putSnapshot(15,n);bumpSnapshot();
}
void buildCpuSummary(uint64_t nowUs,uint64_t now) {
    char *p=cpuSummary;
    p=appendText(p,"on=");
    unsigned online=0,idle=0;
    for(unsigned i=0;i<8;++i) {
        uint32_t state=__atomic_load_n(&cpuState[i],__ATOMIC_RELAXED);
        if(state)++online;
        if(state==1)++idle;
    }
    p=appendU32(p,online);p=appendText(p," idle=");p=appendU32(p,idle);p=appendText(p," ");
    for(unsigned i=0;i<8;++i) {
        if(i)*p++=',';
        p=appendU32(p,i);*p++=':';
        uint64_t last=__atomic_load_n(&cpuLastTicks[i],__ATOMIC_RELAXED);
        uint64_t count=__atomic_load_n(&cpuTicks[i],__ATOMIC_RELAXED);
        uint32_t state=__atomic_load_n(&cpuState[i],__ATOMIC_RELAXED);
        if(!count||!last) {p=appendText(p,"O");p=appendText(p,"/0");continue;}
        uint64_t ageMs=last<=now?ticksToUs(now-last)/1000u:0;
        char code='X';
        if(state==1)code=ageMs>2000?'S':'I';
        else if(state==2)code=ageMs>2000?'X':'R';
        else code='U';
        *p++=code;*p++='/';p=appendU64(p,count);*p++='/';p=appendU64(p,ageMs);
    }
    *p=0;
    cpuSummaryUs=nowUs;
}
bool buildDropDiagnosticFrame(uint64_t nowUs) {
    CheeseburgerUsbLogDropSnapshot now,previous;
    CheeseburgerUsbLogDropSampleClassified(&ring.dropped_bytes,&markerDrops,
        &ringLockDrops,&markerLockDrops,
        &ringLockWriterDrops,&ringLockDrainerDrops,&ringLockUnknownDrops,
        &markerLockWriterDrops,&markerLockDrainerDrops,&markerLockUnknownDrops,
        &now);
    const uint32_t session=consoleSession();
    if(!CheeseburgerUsbLogDropNeedsReport(&dropReportState,&now,session))return false;
    CheeseburgerUsbLogDropPrevious(&dropReportState,&previous);
    const uint32_t cause=CheeseburgerUsbLogDropCause(&previous,&now);
    const size_t length=CheeseburgerUsbLogDropFormatMarker(
        reinterpret_cast<char *>(payloadScratch),MaxPayload,nowUs,session,
        makeBootId(),cause,&previous,&now);
    if(length==0u)return false;
    const uint32_t seq=__atomic_load_n(&nextSequence,__ATOMIC_RELAXED);
    const size_t encoded=unixnu_log_encode_usb(inFlight,sizeof(inFlight),
        UNIXNU_LOG_USB_TYPE_MARKER,UNIXNU_LOG_FLAG_INCREMENTAL,makeBootId(),seq,
        CheeseburgerUsbLogDropClamp32(now.total_bytes),payloadScratch,length);
    if(!encoded)return false;
    inFlightLength=static_cast<unsigned>(encoded);inFlightSequence=seq;
    inFlightType=UNIXNU_LOG_USB_TYPE_MARKER;inFlightSession=session;
    inFlightActive=true;
    CheeseburgerUsbLogDropAcceptReport(&dropReportState,&now,session);
    __atomic_store_n(&nextSequence,seq+1u,__ATOMIC_RELEASE);
    putSnapshot(2,makeBootId());putSnapshot(3,seq);
    putSnapshot(4,__atomic_load_n(&eventSequence,__ATOMIC_RELAXED));
    bumpSnapshot();
    return true;
}
bool buildLogFrame(uint64_t nowUs,uint64_t timeoutNanos) {
    (void)timeoutNanos;
    char *p=reinterpret_cast<char *>(payloadScratch);
    p=appendText(p,"tx=");p=appendU64(p,nowUs);*p++='\n';
    const size_t prefix=static_cast<size_t>(p-reinterpret_cast<char *>(payloadScratch));
    if(prefix>=MaxPayload)return false;
    if(!lockRingDrainer()) return false;
    if(ring.used==0) {unlockRingDrainer();return false;}
    size_t length=ring.used;
    if(length>MaxPayload-prefix)length=MaxPayload-prefix;
    if(length>UNIXNU_LOG_DRAIN_CHUNK_BYTES)length=UNIXNU_LOG_DRAIN_CHUNK_BYTES;
    if(UniXNULogRingPeek(&ring,
            reinterpret_cast<uint8_t *>(payloadScratch)+prefix,length)!=length) {
        unlockRingDrainer();return false;
    }
    UniXNULogRingConsume(&ring,length);
    unlockRingDrainer();
    const uint32_t dropped=CheeseburgerUsbLogDropHeaderDropped(&dropReportState);
    uint32_t seq=__atomic_load_n(&nextSequence,__ATOMIC_RELAXED);
    size_t encoded=unixnu_log_encode_usb(inFlight,sizeof(inFlight),UNIXNU_LOG_USB_TYPE_LOG,
        UNIXNU_LOG_FLAG_INCREMENTAL,makeBootId(),seq,
        dropped,payloadScratch,prefix+length);
    if(!encoded)return false;
    inFlightLength=static_cast<unsigned>(encoded);inFlightSequence=seq;
    inFlightType=UNIXNU_LOG_USB_TYPE_LOG;inFlightSession=consoleSession();
    inFlightActive=true;
    __atomic_store_n(&nextSequence,seq+1,__ATOMIC_RELEASE);
    putSnapshot(2,makeBootId());putSnapshot(3,seq);putSnapshot(4,__atomic_load_n(&eventSequence,__ATOMIC_RELAXED));
    bumpSnapshot();
    return true;
}
bool popMarker(uint64_t nowUs) {
    if(!lockMarkerDrainer()) return false;
    if(markerCount==0) {unlockMarkerDrainer();return false;}
    MarkerRecord record=markers[markerHead];
    markerHead=(markerHead+1)%MarkerCount;--markerCount;
    unlockMarkerDrainer();
    const uint32_t dropped=CheeseburgerUsbLogDropHeaderDropped(&dropReportState);
    uint32_t seq=__atomic_load_n(&nextSequence,__ATOMIC_RELAXED);
    size_t encoded=unixnu_log_encode_usb(inFlight,sizeof(inFlight),UNIXNU_LOG_USB_TYPE_MARKER,
        UNIXNU_LOG_FLAG_INCREMENTAL,makeBootId(),seq,
        dropped,record.text,record.length);
    if(!encoded)return false;
    inFlightLength=static_cast<unsigned>(encoded);inFlightSequence=seq;
    inFlightType=UNIXNU_LOG_USB_TYPE_MARKER;inFlightSession=consoleSession();
    inFlightActive=true;
    __atomic_store_n(&nextSequence,seq+1,__ATOMIC_RELEASE);
    putSnapshot(2,makeBootId());putSnapshot(3,seq);putSnapshot(4,__atomic_load_n(&eventSequence,__ATOMIC_RELAXED));
    bumpSnapshot();
    (void)nowUs;
    return true;
}
bool buildStatusFrame(uint64_t nowUs,uint64_t now) {
    if(nowUs-cpuSummaryUs>=1000000u||!cpuSummary[0])buildCpuSummary(nowUs,now);
    if(nowUs-processSummaryUs>=1000000u||!processSummary[0]) {
        uint64_t processTicks=0;
        int processLength=unixnu_log_sample_processes(processSummary,sizeof(processSummary),&processTicks);
        if(processLength<0)processLength=0;
        if(static_cast<unsigned>(processLength)>=sizeof(processSummary))processLength=sizeof(processSummary)-1;
        processSummary[processLength]=0;
        processSummaryUs=ticksToUs(processTicks);
    }
    const uint32_t hb=__atomic_add_fetch(&statusHeartbeat,1u,__ATOMIC_RELAXED);
    char *p=reinterpret_cast<char *>(payloadScratch);
    const char *payloadEnd=reinterpret_cast<const char *>(payloadScratch+MaxPayload-1);
    p=appendText(p,"HB=");p=appendU32(p,hb);
    p=appendText(p," stage=");p=appendU32(p,__atomic_load_n(&cheeseburger_usb_stage,__ATOMIC_ACQUIRE));
    p=appendText(p," err=");p=appendU32(p,__atomic_load_n(&cheeseburger_usb_error,__ATOMIC_ACQUIRE));
    p=appendText(p," id=0x");p=appendHex32(p,__atomic_load_n(&cheeseburger_usb_id,__ATOMIC_ACQUIRE));
    p=appendText(p," role=");p=appendU32(p,__atomic_load_n(&cheeseburger_usb_role,__ATOMIC_ACQUIRE));
    p=appendText(p," link=");p=appendU32(p,__atomic_load_n(&cheeseburger_usb_link,__ATOMIC_ACQUIRE));
    p=appendText(p," vbus=");p=appendU32(p,__atomic_load_n(&cheeseburger_usb_vbus,__ATOMIC_ACQUIRE));
    p=appendText(p," cdc=");p=appendU32(p,__atomic_load_n(&cheeseburger_usb_cdc_requested,__ATOMIC_ACQUIRE));
    p=appendText(p," t=");p=appendU64(p,nowUs);
    p=appendText(p," evt=");p=appendU32(p,__atomic_load_n(&eventSequence,__ATOMIC_RELAXED));
    {
        CheeseburgerUsbLogDropSnapshot ds;
        CheeseburgerUsbLogDropSampleClassified(&ring.dropped_bytes,&markerDrops,
            &ringLockDrops,&markerLockDrops,
            &ringLockWriterDrops,&ringLockDrainerDrops,&ringLockUnknownDrops,
            &markerLockWriterDrops,&markerLockDrainerDrops,&markerLockUnknownDrops,
            &ds);
        p=appendText(p," rdrop=");p=appendU64(p,ds.ring_bytes);
        p=appendText(p," mdrop=");p=appendU64(p,ds.marker_bytes);
        p=appendText(p," ldrop=");p=appendU64(p,ds.lock_bytes);
        p=appendText(p," dtotal=");p=appendU64(p,ds.total_bytes);
        p=appendText(p," rlw=");p=appendU64(p,ds.lock_ring_writer_bytes);
        p=appendText(p," rld=");p=appendU64(p,ds.lock_ring_drainer_bytes);
        p=appendText(p," rlu=");p=appendU64(p,ds.lock_ring_unknown_bytes);
        p=appendText(p," mlw=");p=appendU64(p,ds.lock_marker_writer_bytes);
        p=appendText(p," mld=");p=appendU64(p,ds.lock_marker_drainer_bytes);
        p=appendText(p," mlu=");p=appendU64(p,ds.lock_marker_unknown_bytes);
    }
    p=appendText(p," op=");p=appendU32(p,__atomic_load_n(&cheeseburger_usb_panic_snapshot[8],__ATOMIC_RELAXED));
    p=appendText(p," sess=");p=appendU32(p,__atomic_load_n(&cheeseburger_usb_panic_snapshot[5],__ATOMIC_RELAXED));
    appendRpmBundleDiag(p,nowUs);
    p=appendText(p," cd=");
    for(unsigned i=0;i<8;++i)p=appendHex32(p,__atomic_load_n(&cheeseburger_usb_console_diag[i],__ATOMIC_RELAXED));
    p=appendText(p," cs=");p=appendU64(p,cpuSummaryUs);
    p=appendText(p," cpu=");p=appendTextLimited(p,payloadEnd,cpuSummary);
    if(nowUs-uiSummaryUs>=1000000u||!uiSummary[0]) {
        int uiLength=native_ui_com_telemetry(uiSummary,static_cast<unsigned long>(sizeof(uiSummary)));
        if(uiLength<0)uiLength=0;
        if(static_cast<size_t>(uiLength)>=sizeof(uiSummary))uiLength=sizeof(uiSummary)-1;
        uiSummary[uiLength]=0;
        uiSummaryUs=nowUs;
    }
    p=appendText(p," ps_t=");p=appendU64(p,processSummaryUs);
    p=appendText(p," ps=");p=appendTextLimited(p,payloadEnd,processSummary);
    p=appendText(p," ui=");p=appendTextLimited(p,payloadEnd,uiSummary);
    *p++='\n';
    uint32_t seq=__atomic_load_n(&nextSequence,__ATOMIC_RELAXED);
    size_t length=static_cast<size_t>(p-reinterpret_cast<char *>(payloadScratch));
    const uint32_t dropped=CheeseburgerUsbLogDropHeaderDropped(&dropReportState);
    size_t encoded=unixnu_log_encode_usb(inFlight,sizeof(inFlight),UNIXNU_LOG_USB_TYPE_STATUS,
        UNIXNU_LOG_FLAG_INCREMENTAL,makeBootId(),seq,
        dropped,payloadScratch,length);
    if(!encoded)return false;
    inFlightLength=static_cast<unsigned>(encoded);inFlightSequence=seq;
    inFlightType=UNIXNU_LOG_USB_TYPE_STATUS;inFlightSession=consoleSession();
    inFlightActive=true;
    __atomic_store_n(&nextSequence,seq+1,__ATOMIC_RELEASE);
    putSnapshot(2,makeBootId());putSnapshot(3,seq);putSnapshot(4,__atomic_load_n(&eventSequence,__ATOMIC_RELAXED));
    bumpSnapshot();
    return true;
}
} // namespace

extern "C" volatile uint32_t cheeseburger_usb_panic_snapshot[16] = {0x55535831u};

extern "C" void cheeseburger_usb_arm_mux_debug(void) {
    if(!__atomic_load_n(&logArmed,__ATOMIC_ACQUIRE)||
       __atomic_load_n(&cheeseburger_usb_cdc_requested,__ATOMIC_ACQUIRE)!=0U||
       __atomic_load_n(&muxDebugNotifier,__ATOMIC_ACQUIRE)!=nullptr)return;
    uint32_t expected=0;
    if(!__atomic_compare_exchange_n(&muxDebugArming,&expected,1U,false,
        __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
    OSDictionary *matching=IOService::serviceMatching("AppleUSBDeviceMux");
    if(matching==nullptr) {
        __atomic_store_n(&muxDebugArming,0U,__ATOMIC_RELEASE);
        setMuxDebugState(0x40000000U,"mux debug match alloc failed");
        return;
    }
    IONotifier *notifier=IOService::addMatchingNotification(
        gIOMatchedNotification,matching,muxDebugMatched,nullptr,nullptr,0);
    matching->release();
    if(notifier==nullptr) {
        __atomic_store_n(&muxDebugArming,0U,__ATOMIC_RELEASE);
        setMuxDebugState(0x40000000U,"mux debug notify failed");
        return;
    }
    __atomic_store_n(&muxDebugNotifier,notifier,__ATOMIC_RELEASE);
    if(__atomic_load_n(&muxDebugState,__ATOMIC_ACQUIRE)==0U) {
        setMuxDebugState(0x10000000U,"mux DebugLevel wait");
    }
}

extern "C" void ml_usb_console_arm(bool armed) {
    if(armed)makeBootId();
    CheeseburgerUsbDebugCalSetRequired(&debugCalCore,
        (armed && RpmEbsBootArgIsOne(PE_boot_args(),"cb-dbgcal"))?1u:0u);
    __atomic_store_n(&logArmed,armed?1u:0u,__ATOMIC_RELEASE);
}
extern "C" void ml_usb_console_set_enabled(bool enabled) {
    if(!enabled){
        CheeseburgerUsbRpmBundleOnSessionLost(&rpmBundleCore);
        CheeseburgerUsbRpmTailOnSessionLost(&rpmTailCore);
    }
    __atomic_store_n(&txEnabled,enabled?1u:0u,__ATOMIC_RELEASE);
}
extern "C" void ml_usb_console_marker(uint32_t code,const char *text,unsigned length) {
    queueMarkerLocked(code,text,length);
}
extern "C" void ml_usb_console_debug_cal_offer(uint32_t present,
                                                 const void *envelope,
                                                 unsigned length) {
    (void)CheeseburgerUsbDebugCalOffer(&debugCalCore,present,envelope,length);
}
extern "C" int ml_usb_console_rpm_bundle_offer(uint32_t present,
                                              const void *bundle,
                                              unsigned length) {
    return static_cast<int>(CheeseburgerUsbRpmBundleOffer(
        &rpmBundleCore,present,bundle,length));
}
extern "C" int ml_usb_console_rpm_tail_offer(uint32_t present,
                                           const void *tail,
                                           unsigned length) {
    return static_cast<int>(CheeseburgerUsbRpmTailOffer(
        &rpmTailCore,present,tail,length));
}
extern "C" uint32_t unixnu_log_boot_id(void) { return makeBootId(); }
extern "C" uint64_t unixnu_log_monotonic_ticks(void) { return nowTicks(); }
extern "C" void ml_usb_console_note(uint32_t code,uint32_t arg) {
    uint32_t seq=__atomic_add_fetch(&eventSequence,1u,__ATOMIC_RELAXED);
    putSnapshot(4,seq);putSnapshot(14,code);putSnapshot(15,arg);bumpSnapshot();
}
extern "C" void unixnu_log_capture_kprintf(const char *line,unsigned long length) {
    if(!line||!length||!__atomic_load_n(&logArmed,__ATOMIC_ACQUIRE))return;
    captureMuxLine(line,length);
    if(length>240)length=240;
    uint64_t us=ticksToUs(nowTicks());
    char framed[300];char *p=framed;
    appendTimePrefix(p,us);
    memcpy(p,line,length);p+=length;
    if(p[-1]!='\n')*p++='\n';
    unsigned n=static_cast<unsigned>(p-framed);
    uint32_t observed=0;
    if(!lockRingWriter(&observed)) {
        accountRingLockFailure(observed,n);
        return;
    }
    UniXNULogRingWrite(&ring,reinterpret_cast<const uint8_t *>(framed),n);
    unlockRingWriter();
}
extern "C" void unixnu_log_cpu_tick(unsigned cpu,unsigned idle) {
    if(cpu>=8||!__atomic_load_n(&logArmed,__ATOMIC_ACQUIRE))return;
    __atomic_store_n(&cpuLastTicks[cpu],nowTicks(),__ATOMIC_RELAXED);
    __atomic_add_fetch(&cpuTicks[cpu],1u,__ATOMIC_RELAXED);
    __atomic_store_n(&cpuState[cpu],idle?1u:2u,__ATOMIC_RELAXED);
}
extern "C" int cheeseburger_iolog_tail(char *out,unsigned int capacity) {
    unsigned int i;
    if(!out||capacity<2U){
        if(out&&capacity)out[0]=0;
        return 0;
    }
    {
        const int pairfsLength=cheeseburger_pairfs_tail(out,capacity);
        if(pairfsLength>0)return pairfsLength;
    }
    cheeseburger_usb_arm_mux_debug();
    if(__atomic_load_n(&lastMuxSeq,__ATOMIC_ACQUIRE)==0U){
        out[0]=0;
        return 0;
    }
    const char *firstRow=lastMuxLog;
    if(__atomic_load_n(&cheeseburger_usb_mux_peer_ready,__ATOMIC_ACQUIRE)!=0U) {
        firstRow=const_cast<const char *>(cheeseburger_usb_mux_peer_text);
    } else if(firstMuxError[0]) {
        firstRow=firstMuxError;
    } else if(firstMuxIgnore[0]) {
        firstRow=firstMuxIgnore;
    } else if(firstMuxOut[0]) {
        firstRow=firstMuxOut;
    } else if(firstMuxSendTrace[0]) {
        firstRow=firstMuxSendTrace;
    } else if(firstMuxData[0]) {
        firstRow=firstMuxData;
    }
    char secondRow[64];
    formatMuxCounterLine(secondRow,sizeof(secondRow));
    for(i=0;i<44U&&i+1U<capacity;++i)
        out[i]=firstRow[i]?firstRow[i]:' ';
    i=44U;
    for(unsigned int j=0;j+1U<capacity-i&&secondRow[j];++j)
        out[i+j]=secondRow[j];
    i+=static_cast<unsigned int>(strlen(secondRow));
    out[i]=0;
    return (int)i;
}

extern "C" unsigned ml_usb_console_read_tx(void *destination,unsigned capacity) {
    if(!destination||capacity<128||!__atomic_load_n(&txEnabled,__ATOMIC_ACQUIRE))return 0;
    if(!__atomic_load_n(&logArmed,__ATOMIC_ACQUIRE))return 0;
    if(inFlightActive) {
        if(inFlightLength>capacity)return 0;
        memcpy(destination,inFlight,inFlightLength);
        return inFlightLength;
    }
    size_t debugCalLength=0u;
    const int debugCalResult=CheeseburgerUsbDebugCalBuildNext(
        &debugCalCore,payloadScratch,MaxPayload,&debugCalLength);
    if(debugCalResult<0)return 0;
    if(debugCalResult>0) {
        const uint32_t dropped=CheeseburgerUsbLogDropHeaderDropped(&dropReportState);
        const uint32_t seq=__atomic_load_n(&nextSequence,__ATOMIC_RELAXED);
        const size_t encoded=unixnu_log_encode_usb(
            inFlight,sizeof(inFlight),UNIXNU_LOG_USB_TYPE_DEBUG_CAL,
            UNIXNU_LOG_FLAG_INCREMENTAL,makeBootId(),seq,
            dropped,payloadScratch,debugCalLength);
        if(!encoded)return 0;
        inFlightLength=static_cast<unsigned>(encoded);
        inFlightSequence=seq;
        inFlightType=UNIXNU_LOG_USB_TYPE_DEBUG_CAL;
        inFlightSession=consoleSession();
        inFlightActive=true;
        __atomic_store_n(&nextSequence,seq+1u,__ATOMIC_RELEASE);
        putSnapshot(2,makeBootId());putSnapshot(3,seq);
        putSnapshot(4,__atomic_load_n(&eventSequence,__ATOMIC_RELAXED));
        bumpSnapshot();
        if(inFlightLength>capacity)return 0;
        memcpy(destination,inFlight,inFlightLength);
        return inFlightLength;
    }
    const uint64_t now=nowTicks();
    const uint64_t nowUs=ticksToUs(now);
    if(buildDropDiagnosticFrame(nowUs)) {
        if(inFlightLength>capacity)return 0;
        memcpy(destination,inFlight,inFlightLength);
        return inFlightLength;
    }
    const uint8_t *bundlePayload=nullptr;
    size_t bundleLength=0u;
    uint32_t bundleRetry=0u;
    if(CheeseburgerUsbRpmBundleSelect(&rpmBundleCore,nowUs,&bundlePayload,
                                      &bundleLength,&bundleRetry)) {
        if(capacity<UNIXNU_LOG_USB_HEADER_BYTES+bundleLength) {
            CheeseburgerUsbRpmBundleRecordFailure(
                &rpmBundleCore,CHEESEBURGER_RPM_BUNDLE_FAIL_CAPACITY);
        } else {
            const uint32_t dropped=CheeseburgerUsbLogDropHeaderDropped(&dropReportState);
            const uint32_t seq=__atomic_load_n(&nextSequence,__ATOMIC_RELAXED);
            const size_t encoded=unixnu_log_encode_usb(
                inFlight,sizeof(inFlight),UNIXNU_LOG_USB_TYPE_RPM_BUNDLE,
                UNIXNU_LOG_FLAG_INCREMENTAL,makeBootId(),seq,
                dropped,bundlePayload,bundleLength);
            if((encoded>0u)&&(encoded<=sizeof(inFlight))&&
               CheeseburgerUsbRpmBundleCommit(&rpmBundleCore,seq,nowUs,bundleRetry)) {
                inFlightLength=static_cast<unsigned>(encoded);
                inFlightSequence=seq;
                inFlightType=UNIXNU_LOG_USB_TYPE_RPM_BUNDLE;
                inFlightSession=consoleSession();
                inFlightActive=true;
                __atomic_store_n(&nextSequence,seq+1u,__ATOMIC_RELEASE);
                putSnapshot(2,makeBootId());putSnapshot(3,seq);
                putSnapshot(4,__atomic_load_n(&eventSequence,__ATOMIC_RELAXED));
                bumpSnapshot();
                if(inFlightLength>capacity)return 0;
                memcpy(destination,inFlight,inFlightLength);
                return inFlightLength;
            }
            CheeseburgerUsbRpmBundleRecordFailure(
                &rpmBundleCore,encoded>0u?
                    CHEESEBURGER_RPM_BUNDLE_FAIL_COMMIT:
                    CHEESEBURGER_RPM_BUNDLE_FAIL_ENCODE);
        }
        /* A rejected/failed bundle never holds back normal status, marker or
         * log frames.  The same immutable payload remains pending until a
         * later encoding/capacity/commit attempt succeeds. */
    }
    const uint8_t *rpmTailPayload=nullptr;
    size_t rpmTailLength=0u;
    uint32_t rpmTailRetry=0u;
    if(CheeseburgerUsbRpmTailSelect(&rpmTailCore,nowUs,&rpmTailPayload,
                                    &rpmTailLength,&rpmTailRetry)) {
        if(capacity<UNIXNU_LOG_USB_HEADER_BYTES+rpmTailLength) {
            CheeseburgerUsbRpmTailRecordFailure(
                &rpmTailCore,CHEESEBURGER_RPM_BUNDLE_FAIL_CAPACITY);
        } else {
            const uint32_t dropped=CheeseburgerUsbLogDropHeaderDropped(&dropReportState);
            const uint32_t seq=__atomic_load_n(&nextSequence,__ATOMIC_RELAXED);
            const size_t encoded=unixnu_log_encode_usb(
                inFlight,sizeof(inFlight),UNIXNU_LOG_USB_TYPE_RPM_TAIL_DIAG,
                UNIXNU_LOG_FLAG_INCREMENTAL,makeBootId(),seq,
                dropped,rpmTailPayload,rpmTailLength);
            if((encoded>0u)&&(encoded<=sizeof(inFlight))&&
               CheeseburgerUsbRpmTailCommit(&rpmTailCore,seq,nowUs,rpmTailRetry)) {
                inFlightLength=static_cast<unsigned>(encoded);
                inFlightSequence=seq;
                inFlightType=UNIXNU_LOG_USB_TYPE_RPM_TAIL_DIAG;
                inFlightSession=consoleSession();
                inFlightActive=true;
                __atomic_store_n(&nextSequence,seq+1u,__ATOMIC_RELEASE);
                putSnapshot(2,makeBootId());putSnapshot(3,seq);
                putSnapshot(4,__atomic_load_n(&eventSequence,__ATOMIC_RELAXED));
                bumpSnapshot();
                if(inFlightLength>capacity)return 0;
                memcpy(destination,inFlight,inFlightLength);
                return inFlightLength;
            }
            CheeseburgerUsbRpmTailRecordFailure(
                &rpmTailCore,encoded>0u?
                    CHEESEBURGER_RPM_BUNDLE_FAIL_COMMIT:
                    CHEESEBURGER_RPM_BUNDLE_FAIL_ENCODE);
        }
    }
    ++pollCount;
    bool built=false;
    if((pollCount%10u)==0u||lastStatusUs==0||nowUs-lastStatusUs>=100000u) {
        built=buildStatusFrame(nowUs,now);
        lastStatusUs=nowUs;
    }
    if(!built)built=popMarker(nowUs);
    if(!built)built=buildLogFrame(nowUs,now);
    if(!built)return 0;
    if(inFlightLength>capacity)return 0;
    memcpy(destination,inFlight,inFlightLength);
    return inFlightLength;
}
extern "C" void ml_usb_console_tx_complete(bool sent) {
    const uint32_t type=inFlightType;
    const uint32_t frameSession=inFlightSession;
    const uint32_t currentSession=consoleSession();
    const uint32_t txReady=__atomic_load_n(
        &cheeseburger_usb_console_tx_ready,__ATOMIC_ACQUIRE);
    const uint32_t enabled=__atomic_load_n(&txEnabled,__ATOMIC_ACQUIRE);
    const bool sessionGood=sent && enabled && currentSession!=0u &&
        frameSession==currentSession && txReady==currentSession;
    const uint64_t nowUs=ticksToUs(nowTicks());
    if(type==UNIXNU_LOG_USB_TYPE_STATUS) {
        if(sent && sessionGood){
            CheeseburgerUsbRpmBundleOnNormalStatusComplete(
                &rpmBundleCore,nowUs,currentSession);
            CheeseburgerUsbRpmTailOnNormalStatusComplete(
                &rpmTailCore,nowUs,currentSession);
        }
    } else if(type==UNIXNU_LOG_USB_TYPE_RPM_BUNDLE) {
        CheeseburgerUsbRpmBundleOnTransferComplete(
            &rpmBundleCore,nowUs,sent?1u:0u,sessionGood?1u:0u,
            currentSession);
    } else if(type==UNIXNU_LOG_USB_TYPE_RPM_TAIL_DIAG) {
        CheeseburgerUsbRpmTailOnTransferComplete(
            &rpmTailCore,nowUs,sent?1u:0u,sessionGood?1u:0u,
            currentSession);
    }
    if(sent) {
        inFlightActive=false;
        inFlightLength=0;
        inFlightSequence=0;
        inFlightType=0;
        inFlightSession=0;
    }
}extern "C" unsigned ml_usb_console_write_rx(const void *,unsigned length) {
    // This is a log sink; host bytes are accepted and discarded, never logged.
    return length;
}
