// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure-CPU GopFramebuffer backend for the exact iOS 16.6.1 / 20G81
// IOMobileFramebufferLegacy class. Original family code and metadata remain
// unchanged; only the already-audited vtable slots are overridden.
#include "OriginalLegacyFramebufferABI.h"
#include "NativeLegacyRequest.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMpowerState.h>
#include <kern/backtrace.h>
#include <kern/clock.h>
#include <kern/task.h>
#include <kern/thread.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>

extern "C" uint64_t mach_continuous_time(void);
extern "C" IOService *native_legacy_display_allocate(void);
extern "C" IOMemoryDescriptor *native_legacy_surface_descriptor(OSObject *);
extern "C" uint64_t native_legacy_surface_width(OSObject *), native_legacy_surface_height(OSObject *);
extern "C" uint64_t native_legacy_surface_stride(OSObject *), native_legacy_surface_allocation(OSObject *);
extern "C" uint32_t native_legacy_surface_format(OSObject *), native_legacy_surface_planes(OSObject *);
extern "C" uint32_t native_legacy_surface_bpe(OSObject *);
extern "C" uint32_t native_legacy_surface_element_width(OSObject *);
extern "C" uint32_t native_legacy_surface_element_height(OSObject *);
extern "C" void *cheeseburger_iosurface_lookup(void *, uint32_t, task_t);
extern "C" void cb_vm_shared_region_get_slide_info(task_t, uint32_t *, uint64_t *);
extern "C" void native_legacy_vsync_notify(void *display, uint64_t timestamp, uint64_t continuousTime, uint64_t interval);
extern "C" bool native_legacy_set_refresh_properties(void *display);
extern "C" IOReturn native_legacy_original_apply_state_request(void *, const OriginalLegacyStateRequest *, bool);
extern "C" int native_legacy_original_swap_prepare(void *, void *, void *);
extern "C" int native_legacy_original_swap_submit(void *, void *, IOUserClient *);
// IOUserClient::sendAsyncResult64WithOptions is the family's native Mach
// notification transport. Keep the asm label explicit so the link resolves
// against the exact XNU export used by the 20G81 family.
IOReturn nativeLegacySendAsyncResult(io_user_reference_t *reference, IOReturn result,
    io_user_reference_t *args, UInt32 count, IOOptionBits options)
    __asm("__ZN12IOUserClient28sendAsyncResult64WithOptionsEPyiS0_jj");
extern "C" int proc_selfpid(void);
extern "C" void cb_obs_redraw_status(void);
extern "C" int cb_obs_error_tail(unsigned int which, char *out, unsigned int capacity);
extern "C" volatile unsigned int cb_obs_err_writes, cb_obs_sb_err_writes;
extern "C" volatile unsigned int cb_obs_setup_err_writes, cb_obs_ls_err_writes;
extern "C" volatile unsigned int cb_obs_scaler_err_matches, cb_obs_scaler_bt_count;
extern "C" volatile unsigned int cb_obs_scaler_err_slide;
extern "C" volatile int cb_obs_scaler_bt_error;
extern "C" volatile unsigned long long cb_obs_scaler_err_tid, cb_obs_scaler_err_tick;
extern "C" uintptr_t cb_obs_scaler_bt[];
extern "C" void proc_selfname(char *, int);

// Bounded screen-visible and image-embedded observations (generic symbols).
extern "C" {
volatile uint32_t native_legacy_stage;
volatile int native_legacy_meta_status = -1;
volatile uint32_t native_legacy_init_result;
volatile uint32_t native_legacy_probe_match;
volatile uint32_t native_legacy_start_result;
volatile int native_legacy_super_start_result = -1;
volatile uint32_t native_legacy_provider_applearmio;
volatile uint32_t native_legacy_provider_ioplatform;
volatile uint32_t native_legacy_start_hardware_calls;
volatile uint32_t native_legacy_start_hardware_result;
volatile uint32_t native_legacy_registration_result;
volatile uint32_t native_legacy_client_success;
volatile uint32_t native_legacy_registration_calls;
volatile uint32_t native_legacy_client_calls;
volatile int native_legacy_client_status = -1;
volatile uint32_t native_legacy_external_gate_calls;
volatile uint32_t native_legacy_external_last_selector;
volatile uint64_t native_legacy_external_selector_bits[2];
volatile uint32_t native_legacy_gate_swap_begin_calls;
volatile uint32_t native_legacy_gate_swap_end_calls;
volatile uint32_t native_legacy_gate_swap_cancel_calls;
volatile uint32_t native_legacy_gate_bb_swap_begin_calls;
volatile uint32_t native_legacy_gate_bb_swap_end_calls;
volatile uint32_t native_legacy_gate_bb_swap_cancel_calls;
char native_legacy_client_names[4][9];
char native_legacy_gate_first_name[9];
char native_legacy_gate_last_name[9];
volatile uint32_t native_legacy_client_pids[4];
volatile uint32_t native_legacy_client_types[4];
volatile uint32_t native_legacy_gate_first_pid;
volatile uint32_t native_legacy_gate_last_pid;
volatile uint32_t native_legacy_gate_first_selector;
volatile uint32_t native_legacy_dot_pitch_calls;
volatile uint32_t native_legacy_dot_pitch_value;
volatile int native_legacy_dot_pitch_status = -1;
volatile uint32_t native_legacy_live_width;
volatile uint32_t native_legacy_live_height;
volatile uint32_t native_legacy_refresh_calls;
volatile uint32_t native_legacy_refresh_fixed_calls;
volatile uint32_t native_legacy_refresh_ok;
volatile uint32_t native_legacy_swap_prepare_calls;
volatile int native_legacy_swap_prepare_status = -1;
volatile uint32_t native_legacy_swap_submit_calls;
volatile int native_legacy_swap_submit_status = -1;
volatile uint32_t native_legacy_swap_submit_id;
volatile uint32_t native_legacy_swap_submit_words[8];
volatile uint32_t native_legacy_swap_last_rects[8];
volatile uint32_t native_legacy_swap_last_options[3];
volatile uint32_t native_legacy_swap_last_extra;
volatile uint64_t native_legacy_swap_last_submit_tick;
volatile uint64_t native_legacy_swap_last_accept_tick;
volatile uint32_t native_legacy_state_request_calls;
volatile uint32_t native_legacy_state_request_last[5];
volatile int native_legacy_state_request_status = -1;
volatile uint32_t native_legacy_state_after[2];
volatile uint32_t native_legacy_state_display_zero_calls;
volatile uint32_t native_legacy_state_power_zero_calls;
volatile uint32_t native_legacy_live_scheduling;
volatile uint32_t native_legacy_live_power;
volatile uint32_t native_legacy_timer_ticks;
volatile uint32_t native_legacy_swap_validation_calls;
volatile uint32_t native_legacy_swap_validation_accepted;
volatile uint32_t native_legacy_swap_validation_reason;
volatile uint32_t native_legacy_swap_last_masks[3];
volatile uint32_t native_legacy_swap_last_dims[2];
volatile uint32_t native_legacy_swap_last_surface[4];
volatile uint64_t native_legacy_swap_last_stride;
volatile uint64_t native_legacy_swap_last_allocation;
volatile uint64_t native_legacy_swap_last_descriptor_length;
volatile uint32_t native_legacy_swap_last_descriptor_present;
volatile uint32_t native_legacy_swap_last_descriptor_metacast;
volatile uint32_t native_legacy_swap_last_bounds_ok;
// Coherent snapshot of the most recent IOSurface mapping used by the software
// path.  The XNU exception probe reads this while diagnosing a backboardd
// write fault (it never dereferences the user address).
volatile uint32_t native_legacy_surface_probe_seq = 0;
volatile uint32_t native_legacy_surface_probe_valid = 0;
volatile uint64_t native_legacy_surface_probe_pa_lo = 0;
volatile uint64_t native_legacy_surface_probe_pa_hi = 0;
volatile uint64_t native_legacy_surface_probe_length = 0;
volatile uint64_t native_legacy_surface_probe_kva = 0;
volatile uint64_t native_legacy_surface_probe_klen = 0;
volatile uint64_t native_legacy_surface_probe_allocation = 0;
volatile uint64_t native_legacy_surface_probe_stride = 0;
volatile uint32_t native_legacy_surface_probe_format = 0;
volatile uint32_t native_legacy_surface_probe_planes = 0;
volatile uint32_t native_legacy_surface_probe_segments = 0;
volatile uint32_t native_legacy_surface_probe_complete = 0;
volatile uint32_t native_legacy_surface_probe_mapopts = 0;
volatile uint32_t native_legacy_transfer_calls;
volatile uint32_t native_legacy_transfer_ok;
volatile int native_legacy_transfer_status = -1;
volatile uint64_t native_legacy_transfer_bytes;
volatile uint32_t native_legacy_retirement_calls;
// Completed swaps are recorded after completeCurrentSwap() returns.  The ring
// is a bounded history used only for real interval/FPS telemetry; retirement
// and selector-entry counters above are intentionally not reused as frames.
volatile uint32_t native_legacy_swap_complete_calls = 0;
volatile uint64_t native_legacy_swap_complete_ticks[128] = {};
volatile uint64_t native_legacy_swap_last_complete_tick = 0;
volatile uint32_t native_legacy_vsync_calls;
volatile uint32_t native_legacy_frameinfo_mask_calls;
volatile uint32_t native_legacy_frameinfo_mask_last;
volatile uint32_t native_legacy_frameinfo_state_calls;
volatile uint32_t native_legacy_frameinfo_state_last;
volatile uint32_t native_legacy_frameinfo_notify_calls;
volatile uint32_t native_legacy_frameinfo_notify_sent;
volatile uint32_t native_legacy_frameinfo_notify_ok;
volatile int native_legacy_frameinfo_notify_last = -1;
volatile uint32_t native_legacy_notification_state_calls;
volatile uint32_t native_legacy_pm_calls;
volatile int native_legacy_pm_status = -1;
volatile uint32_t native_legacy_kick_calls;
volatile uint32_t native_legacy_kick_ready;
volatile uint32_t native_legacy_kick_activate_fail;
volatile uint32_t native_legacy_queue_mask;
volatile uint64_t native_legacy_gop_base;
volatile uint64_t native_legacy_gop_bytes;
volatile uint32_t native_legacy_gop_width;
volatile uint32_t native_legacy_gop_height;
volatile uint64_t native_legacy_object;
volatile uint32_t native_legacy_object_size;
volatile uint32_t native_legacy_parent_match;
// Bounded CPU-frame sampling (NativeLegacyRequest.h). The reserved rectangle
// matches the top-left heartbeat and APFS guard overlays in the XNU patch.
volatile uint32_t native_legacy_present_busy = 0;
volatile uint32_t native_legacy_diag_epoch = 0;
extern "C" void cb_obs_compact_redraw(bool presented);
extern "C" void cb_obs_overlay_barrier(void);
volatile uint32_t native_legacy_sample_frames = 0;
volatile uint32_t native_legacy_sample_frame = 0;
volatile uint32_t native_legacy_sample_retire = 0;
volatile uint32_t native_legacy_sample_state = 0;
volatile uint32_t native_legacy_sample_points = 0;
volatile uint32_t native_legacy_sample_src_nonblack = 0;
volatile uint32_t native_legacy_sample_dst_nonblack = 0;
volatile uint32_t native_legacy_sample_src_points = 0;
volatile uint32_t native_legacy_sample_dst_points = 0;
volatile uint32_t native_legacy_sample_src_peak = 0;
volatile uint32_t native_legacy_sample_dst_peak = 0;
volatile uint32_t native_legacy_sample_blank_frames = 0;
volatile uint64_t native_legacy_sample_src_first_tick = 0;
volatile uint64_t native_legacy_sample_dst_first_tick = 0;
volatile uint32_t native_legacy_sample_src_changes = 0;
volatile uint32_t native_legacy_sample_dst_changes = 0;
volatile uint32_t native_legacy_sample_src_fail = 0;
volatile uint32_t native_legacy_sample_dst_fail = 0;
volatile uint64_t native_legacy_first_surface_tick = 0;
volatile uint64_t native_legacy_last_surface_tick = 0;
volatile uint64_t native_legacy_first_blank_tick = 0;
volatile uint64_t native_legacy_last_nonblack_tick = 0;
volatile uint32_t native_legacy_sample_match = 0;
volatile uint64_t native_legacy_sample_src_hash = 0;
volatile uint64_t native_legacy_sample_dst_hash = 0;
volatile uint32_t native_legacy_sample_src_format = 0;
volatile uint64_t native_legacy_sample_src_stride = 0;
volatile uint64_t native_legacy_sample_dst_stride = 0;
volatile uint32_t native_legacy_sample_submit_pid = 0;
char native_legacy_sample_submit_name[16] = {};
/* Bounded counters from the optional software IOSurfaceAccelerator. */
volatile int native_legacy_scaler_start_result = -1;
volatile uint32_t native_legacy_scaler_open_calls = 0;
volatile uint32_t native_legacy_scaler_open_ok = 0;
volatile uint32_t native_legacy_scaler_port_calls = 0;
volatile uint32_t native_legacy_scaler_port_ok = 0;
volatile uint32_t native_legacy_scaler_xform_calls = 0;
volatile uint32_t native_legacy_scaler_xform_ok = 0;
volatile uint32_t native_legacy_scaler_xform_fail = 0;
volatile int native_legacy_scaler_last_status = -1;
volatile uint32_t native_legacy_scaler_stage = 0;
volatile uint32_t native_legacy_scaler_last_selector = 0;
volatile uint64_t native_legacy_scaler_last_flags = 0;
volatile uint32_t native_legacy_scaler_src_id = 0;
volatile uint32_t native_legacy_scaler_dst_id = 0;
volatile uint64_t native_legacy_scaler_sx = 0, native_legacy_scaler_sy = 0;
volatile uint64_t native_legacy_scaler_sw = 0, native_legacy_scaler_sh = 0;
volatile uint32_t native_legacy_scaler_dx = 0, native_legacy_scaler_dy = 0;
volatile uint32_t native_legacy_scaler_dw = 0, native_legacy_scaler_dh = 0;
volatile uint32_t native_legacy_scaler_src_w = 0, native_legacy_scaler_src_h = 0;
volatile uint32_t native_legacy_scaler_dst_w = 0, native_legacy_scaler_dst_h = 0;
volatile uint64_t native_legacy_scaler_src_stride = 0, native_legacy_scaler_dst_stride = 0;
volatile uint64_t native_legacy_scaler_src_len = 0, native_legacy_scaler_dst_len = 0;
volatile uint32_t native_legacy_scaler_src_format = 0, native_legacy_scaler_dst_format = 0;
volatile uint32_t native_legacy_scaler_src_bpp = 0, native_legacy_scaler_dst_bpp = 0;
volatile uint32_t native_legacy_scaler_src_ew = 0, native_legacy_scaler_src_eh = 0;
volatile uint32_t native_legacy_scaler_dst_ew = 0, native_legacy_scaler_dst_eh = 0;
volatile uint32_t native_legacy_scaler_src_planes = 0, native_legacy_scaler_dst_planes = 0;
volatile uint32_t native_legacy_scaler_lookup_ok = 0;
volatile uint32_t native_legacy_scaler_lookup_fail = 0;
volatile uint32_t native_legacy_scaler_copy_ok = 0;
volatile uint32_t native_legacy_scaler_copy_fail = 0;
volatile uint64_t native_legacy_scaler_copy_bytes = 0;
volatile uint32_t native_legacy_scaler_callback_needed = 0;
volatile uint32_t native_legacy_scaler_callback_sent = 0;
volatile uint32_t native_legacy_scaler_callback_ok = 0;
volatile int native_legacy_scaler_callback_last = -1;
volatile uint32_t native_legacy_scaler_src_nonblack = 0;
volatile uint32_t native_legacy_scaler_dst_nonblack = 0;
volatile uint64_t native_legacy_scaler_src_hash = 0;
volatile uint64_t native_legacy_scaler_dst_hash = 0;
volatile uint64_t native_legacy_scaler_src_first_tick = 0;
volatile uint64_t native_legacy_scaler_dst_first_tick = 0;
volatile uint32_t native_legacy_scaler_src_changes = 0;
volatile uint32_t native_legacy_scaler_dst_changes = 0;
}

static void legacyProbeSurfaceMapping(IOMemoryDescriptor *memory,
    IOMemoryMap *source, uint32_t format, uint32_t planes,
    uint64_t stride, uint64_t allocation, uint32_t mapOptions) {
    if (!memory || !source) return;
    const uint64_t total = (uint64_t)source->getLength();
    uint64_t offset = 0, low = ~0ULL, high = 0;
    uint32_t segments = 0;
    while (offset < total && segments < 16) {
        IOByteCount length = 0;
        const uint64_t physical = (uint64_t)memory->getPhysicalSegment(offset, &length,
            kIOMemoryMapperNone);
        if (!physical || !length) break;
        if (length > total - offset) length = (IOByteCount)(total - offset);
        if (physical < low) low = physical;
        if (physical + length > high) high = physical + length;
        offset += length;
        ++segments;
    }
    const uint32_t seq = __atomic_load_n(&native_legacy_surface_probe_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_seq, seq + 1U, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_surface_probe_valid, segments != 0 ? 1U : 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_pa_lo, segments ? low : 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_pa_hi, segments ? high : 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_length, total, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_kva,
        (uint64_t)(uintptr_t)source->getVirtualAddress(), __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_klen, total, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_allocation, allocation, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_stride, stride, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_format, format, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_planes, planes, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_segments, segments, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_complete,
        offset >= total ? 1U : 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_mapopts, mapOptions, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_surface_probe_seq, seq + 2U, __ATOMIC_RELEASE);
}

enum : uint32_t {
    kLegacySampleSrcOk = 1U,
    kLegacySampleDstOk = 2U,
    kLegacySampleBlank = 4U,
    kLegacySampleSrcFail = 8U,
    kLegacySampleDstFail = 16U,
    kLegacyDiagWidth = 726U,
    kLegacyDiagHeight = 238U
};
static uint64_t legacy_previous_src_hash = 0, legacy_previous_dst_hash = 0;
static uint32_t legacy_previous_src_points = 0, legacy_previous_dst_points = 0;
static bool legacy_previous_src_valid = false, legacy_previous_dst_valid = false;

static inline void legacyRaisePeak(volatile uint32_t *slot, uint32_t value) {
    uint32_t current = __atomic_load_n(slot, __ATOMIC_RELAXED);
    while (current < value &&
        !__atomic_compare_exchange_n(slot, &current, value, false,
            __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
    }
}

static inline void legacyNoteFirstNonblack(volatile uint64_t *slot) {
    uint64_t zero = 0;
    const uint64_t now = mach_absolute_time();
    (void)__atomic_compare_exchange_n(slot, &zero, now, false,
        __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

static void legacyPublishSample(uint32_t state, uint32_t srcNonblack,
    uint32_t srcPoints, uint64_t srcHash, uint32_t srcFormat,
    uint64_t srcStride, uint32_t dstNonblack, uint32_t dstPoints,
    uint64_t dstHash, uint64_t dstStride, uint32_t frame, uint32_t retire) {
    const bool srcOk = (state & kLegacySampleSrcOk) != 0;
    const bool dstOk = (state & kLegacySampleDstOk) != 0;
    const bool blank = (state & kLegacySampleBlank) != 0;
    if (blank) {
        __atomic_add_fetch(&native_legacy_sample_blank_frames, 1, __ATOMIC_RELAXED);
    }
    if (srcOk) {
        if (legacy_previous_src_valid && legacy_previous_src_points == srcPoints &&
            legacy_previous_src_hash != srcHash) {
            __atomic_add_fetch(&native_legacy_sample_src_changes, 1, __ATOMIC_RELAXED);
        }
        legacy_previous_src_valid = true;
        legacy_previous_src_points = srcPoints;
        legacy_previous_src_hash = srcHash;
        __atomic_store_n(&native_legacy_sample_src_points, srcPoints, __ATOMIC_RELAXED);
        if (srcNonblack != 0) {
            legacyRaisePeak(&native_legacy_sample_src_peak, srcNonblack);
            legacyNoteFirstNonblack(&native_legacy_sample_src_first_tick);
        }
    } else {
        if (!blank) {
            __atomic_add_fetch(&native_legacy_sample_src_fail, 1, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&native_legacy_sample_src_points, 0, __ATOMIC_RELAXED);
    }
    if (dstOk) {
        if (legacy_previous_dst_valid && legacy_previous_dst_points == dstPoints &&
            legacy_previous_dst_hash != dstHash) {
            __atomic_add_fetch(&native_legacy_sample_dst_changes, 1, __ATOMIC_RELAXED);
        }
        legacy_previous_dst_valid = true;
        legacy_previous_dst_points = dstPoints;
        legacy_previous_dst_hash = dstHash;
        __atomic_store_n(&native_legacy_sample_dst_points, dstPoints, __ATOMIC_RELAXED);
        if (dstNonblack != 0) {
            legacyRaisePeak(&native_legacy_sample_dst_peak, dstNonblack);
            legacyNoteFirstNonblack(&native_legacy_sample_dst_first_tick);
        }
    } else {
        if (!blank) {
            __atomic_add_fetch(&native_legacy_sample_dst_fail, 1, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&native_legacy_sample_dst_points, 0, __ATOMIC_RELAXED);
    }
    __atomic_fetch_add(&native_legacy_sample_frames, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_sample_frame, frame, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_sample_retire, retire, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_points, dstOk ? dstPoints : srcPoints, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_src_nonblack, srcOk ? srcNonblack : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_dst_nonblack, dstOk ? dstNonblack : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_src_hash, srcOk ? srcHash : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_dst_hash, dstOk ? dstHash : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_src_format, srcOk ? srcFormat : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_src_stride, srcOk ? srcStride : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_dst_stride, dstOk ? dstStride : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_match,
        (srcOk && dstOk && srcPoints == dstPoints && srcHash == dstHash) ? 1U : 0U,
        __ATOMIC_RELEASE);
    __atomic_store_n(&native_legacy_sample_state, state, __ATOMIC_RELEASE);
    if ((srcOk && srcNonblack != 0) || (dstOk && dstNonblack != 0)) {
        __atomic_store_n(&native_legacy_last_nonblack_tick, mach_absolute_time(),
            __ATOMIC_RELEASE);
    }
}

static uint32_t legacySwapStackLogs[3] = {};
static void legacyCaptureSwapStack(uint32_t selector, uint32_t pid) {
    const unsigned index = selector == 4 ? 0U : (selector == 5 ? 1U : 2U);
    const uint32_t seen = __atomic_add_fetch(&legacySwapStackLogs[index], 1,
        __ATOMIC_RELAXED);
    if (seen > 2) return;
    uintptr_t bt[10] = {};
    struct backtrace_user_info info = BTUINFO_INIT;
    const unsigned frames = backtrace_user(bt, 10, NULL, &info);
    uint32_t slide = 0;
    uint64_t base = 0;
    cb_vm_shared_region_get_slide_info(current_task(), &slide, &base);
    IOLog("CB-SWAP-BT sel=%u i=%u pid=%u tid=%llu tick=%llu slide=%x err=%d n=%u: "
          "%llx %llx %llx %llx %llx %llx %llx %llx\n",
        selector, seen, pid,
        (unsigned long long)thread_tid(current_thread()),
        (unsigned long long)mach_absolute_time(), slide, info.btui_error, frames,
        (unsigned long long)bt[0], (unsigned long long)bt[1],
        (unsigned long long)bt[2], (unsigned long long)bt[3],
        (unsigned long long)bt[4], (unsigned long long)bt[5],
        (unsigned long long)bt[6], (unsigned long long)bt[7]);
}

static volatile uintptr_t legacyFrameInfoWakePort = 0;
static volatile uintptr_t legacyFrameInfoWakeTask = 0;

class NativeLegacyDisplay : public IOMobileFramebufferLegacy {
    OSDeclareDefaultStructors(NativeLegacyDisplay)
    IOMemoryMap *mapping;
    IOTimerEventSource *vsyncTimer;
    uint64_t vsyncInterval;
    uint64_t vsyncNext;
    unsigned vsyncHz;
    bool logicalPM;
    bool primary;
    const OriginalLegacySwapRequest *validated[8];

    static unsigned refreshHz() {
        unsigned hz = 0;
        if (PE_parse_boot_argn("vsync", &hz, sizeof(hz)) && hz) return hz;
        hz = 0;
        if (PE_parse_boot_argn("sheng-vsync", &hz, sizeof(hz)) && hz) return hz;
        return 0;
    }
    bool isValidated(const OriginalLegacySwapRequest *request) const {
        if (!request) return false;
        for (unsigned i = 0; i < 8; ++i) if (validated[i] == request) return true;
        return false;
    }
    void addValidated(const OriginalLegacySwapRequest *request) {
        if (!request || isValidated(request)) return;
        for (unsigned i = 0; i < 8; ++i) if (!validated[i]) { validated[i] = request; return; }
        validated[0] = request;
    }
    void removeValidated(const OriginalLegacySwapRequest *request) {
        for (unsigned i = 0; i < 8; ++i) if (validated[i] == request) validated[i] = nullptr;
    }
    void sampleRawState() {
        uint32_t scheduling = 0, power = 0, width = 0, height = 0;
        memcpy(&scheduling, reinterpret_cast<const unsigned char *>(this) + kLegacyScheduling, sizeof(scheduling));
        memcpy(&power, reinterpret_cast<const unsigned char *>(this) + kLegacyPower, sizeof(power));
        memcpy(&width, reinterpret_cast<const unsigned char *>(this) + kLegacyWidth, sizeof(width));
        memcpy(&height, reinterpret_cast<const unsigned char *>(this) + kLegacyHeight, sizeof(height));
        native_legacy_live_scheduling = scheduling;
        native_legacy_live_power = power;
        native_legacy_live_width = width;
        native_legacy_live_height = height;
    }
    uint32_t queueMask() const {
        const unsigned char *self = reinterpret_cast<const unsigned char *>(this);
        const void *current = nullptr, *ready = nullptr, *pending = nullptr;
        memcpy(&current, self + kLegacyCurrentSwap, sizeof(current));
        memcpy(&ready, self + kLegacyReadyHead, sizeof(ready));
        memcpy(&pending, self + kLegacyPendingHead, sizeof(pending));
        return (current ? 1U : 0U) | (ready ? 2U : 0U) | (pending ? 4U : 0U);
    }
    void publishOneLayer() {
        OSDictionary *layers = OSDictionary::withCapacity(1);
        OSNumber *count = OSNumber::withNumber(1ULL, 32);
        if (layers && count && layers->setObject("MaxNumLayers", count)) setProperty("IOMFBNumLayers", layers);
        OSSafeReleaseNULL(count);
        OSSafeReleaseNULL(layers);
    }
    void announcePoweredByFirmware() {
        // 20G81 +0x1474 (display/scheduling) and +0x1478 (power) must both
        // be nonzero before the family's submit path will call validateSwap.
        OriginalLegacyStateRequest request = {0, 1, 0, 1, 0, {0, 0, 0}};
        (void)applyStateRequest(&request, false);
        sampleRawState();
    }
    static void vsyncFired(OSObject *owner, IOTimerEventSource *) {
        static_cast<NativeLegacyDisplay *>(owner)->vsyncTick();
    }
    void vsyncTick() {
        native_legacy_timer_ticks = native_legacy_timer_ticks + 1;
        sampleRawState();
        if (!vsyncTimer) return;
        const uint64_t now = mach_absolute_time();
        const void *head = nullptr;
        memcpy(&head, reinterpret_cast<const unsigned char *>(this) + kLegacyVsyncClients, sizeof(head));
        if (head) {
            native_legacy_vsync_notify(this, now, mach_continuous_time(), vsyncInterval);
            native_legacy_vsync_calls = native_legacy_vsync_calls + 1;
        }
        const void *frameInfoHead = nullptr;
        memcpy(&frameInfoHead, reinterpret_cast<const unsigned char *>(this) + kLegacyFrameInfoClients, sizeof(frameInfoHead));
        // Deliver the 60 Hz FrameInfo wakeup on every vsync.  The former
        // divide-by-three throttle capped the compositor at 20 Hz before the
        // software scaler even ran.
        if (frameInfoHead) notifyFrameInfoClients();
        vsyncNext += vsyncInterval;
        if (vsyncNext <= now) vsyncNext = now + vsyncInterval;
        vsyncTimer->wakeAtTime(vsyncNext);
    }
    void startVsync() {
        if (vsyncTimer) return;
        const unsigned hz = refreshHz();
        if (!hz || hz > 240) return;
        IOWorkLoop *loop = getWorkLoop();
        if (!loop) return;
        IOTimerEventSource *timer = IOTimerEventSource::timerEventSource(this, &NativeLegacyDisplay::vsyncFired);
        if (!timer) return;
        if (loop->addEventSource(timer) != kIOReturnSuccess) { timer->release(); return; }
        nanoseconds_to_absolutetime(1000000000ULL / hz, &vsyncInterval);
        vsyncHz = hz;
        vsyncTimer = timer;
        vsyncNext = mach_absolute_time() + vsyncInterval;
        vsyncTimer->wakeAtTime(vsyncNext);
    }
    void stopVsync() {
        if (!vsyncTimer) return;
        vsyncTimer->cancelTimeout();
        if (IOWorkLoop *loop = getWorkLoop()) loop->removeEventSource(vsyncTimer);
        OSSafeReleaseNULL(vsyncTimer);
        vsyncInterval = 0;
        vsyncNext = 0;
        vsyncHz = 0;
    }

public:
    void free() override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void registerService(IOOptionBits options = 0) override;
    IOReturn setPowerState(unsigned long ordinal, IOService *device) override;
    IOReturn newUserClient(task_t task, void *security, UInt32 type, IOUserClient **client) override;
    int hasDefaultFBSurface(uint32_t width, uint32_t height) override;
    int externalMethodGate(uint32_t selector) override;
    int swap_prepare(void *first, void *second) override;
    int swap_submit(void *request, IOUserClient *client) override;
    IOReturn applyStateRequest(const OriginalLegacyStateRequest *request, bool suppress) override;
    bool isMainDisplay() override;
    IOReturn getDotPitch(uint32_t *pitch) override;
    IOReturn supportedFrameInfo(uint32_t index, uint32_t *count, char *key) override;
    IOReturn setNotifyTagMaskGated(uint32_t type, void *request, uint32_t mask) override;
    IOReturn notificationStateChanged(uint32_t kind, void *request, uint32_t enabled) override;
    IOReturn setFrameInfoNotificationState(void *request, bool enable) override;
    IOReturn doSwapInfoNotify(void *request, const void *blob) override;
    void notifyFrameInfoClients();
    bool startHardware() override;
    void kickSwapQueue() override;
    bool validateSwap(const OriginalLegacySwapRequest *request) override;
    bool getRefreshAttributes(uint64_t *words, bool fixed) override;
    IOReturn collectCompletionReports(uint32_t swapID, void *reports, uint32_t *count, uint32_t capacity) override;

#define LEAF(n) __attribute__((noreturn, noinline)) void opaque##n() override { \
    panic("NativeLegacyDisplay: unqualified 20G81 slot %u caller %p", n, __builtin_return_address(0)); \
}
    NATIVE_LEGACY_LEAVES(LEAF)
#undef LEAF
};

OSDefineMetaClassAndStructors(NativeLegacyDisplay, IOMobileFramebufferLegacy)

void NativeLegacyDisplay::free() {
    stopVsync();
    if (logicalPM) { PMstop(); logicalPM = false; }
    primary = false;
    OSSafeReleaseNULL(mapping);
    for (unsigned i = 0; i < 8; ++i) validated[i] = nullptr;
    IOMobileFramebufferLegacy::free();
}

bool NativeLegacyDisplay::startHardware() {
    native_legacy_start_hardware_calls = native_legacy_start_hardware_calls + 1;
    native_legacy_start_hardware_result = 0;
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("offline-legacy-gop", &enabled, sizeof(enabled)) || enabled != 1) return false;
    PE_Video video = {};
    IOService *provider = getProvider();
    if (!provider || PE_current_console(&video) || !video.v_baseAddr || !video.v_width || !video.v_height
        || video.v_depth != 32 || video.v_rotate || video.v_width > 16384 || video.v_height > 16384
        || video.v_rowBytes < (uint64_t)video.v_width * 4
        || video.v_rowBytes > UINT64_MAX / video.v_height) return false;
    IOMemoryMap *candidate = provider->mapDeviceMemoryWithIndex(0, kIOMapInhibitCache);
    if (!candidate) return false;
    const uint64_t length = (uint64_t)video.v_rowBytes * video.v_height;
    bool valid = candidate->getVirtualAddress()
        && candidate->getPhysicalAddress() == video.v_baseAddr
        && candidate->getLength() == length;
    if (valid) {
        installBootDimensions((uint32_t)video.v_width, (uint32_t)video.v_height);
        uint32_t width = 0, height = 0;
        getDisplayDimensions(&width, &height);
        valid = width == video.v_width && height == video.v_height;
    }
    if (!valid) { candidate->release(); return false; }
    OSSafeReleaseNULL(mapping);
    mapping = candidate;
    primary = true;
    native_legacy_gop_base = video.v_baseAddr;
    native_legacy_gop_bytes = length;
    native_legacy_gop_width = (uint32_t)video.v_width;
    native_legacy_gop_height = (uint32_t)video.v_height;
    native_legacy_start_hardware_result = 1;
    return true;
}

bool NativeLegacyDisplay::start(IOService *provider) {
    native_legacy_provider_applearmio = (provider && provider->metaCast("AppleARMIODevice")) ? 1U : 0U;
    native_legacy_provider_ioplatform = (provider && provider->metaCast("IOPlatformDevice")) ? 1U : 0U;
    const bool super = IOMobileFramebufferLegacy::start(provider);
    native_legacy_super_start_result = super ? 1 : 0;
    if (!super) return false;
    primary = true;
    announcePoweredByFirmware();
    publishOneLayer();
    static IOPMPowerState states[2] = {};
    states[0].version = 1;
    states[1].version = 1;
    states[1].capabilityFlags = kIOPMDeviceUsable;
    PMinit();
    logicalPM = initialized;
    if (logicalPM && provider) {
        provider->joinPMtree(this);
        IOReturn status = registerPowerDriver(this, states, 2);
        native_legacy_pm_calls = native_legacy_pm_calls + 1;
        if (status == kIOReturnSuccess) {
            status = changePowerStateToPriv(1);
            native_legacy_pm_calls = native_legacy_pm_calls + 1;
        }
        native_legacy_pm_status = status;
        if (status != kIOReturnSuccess) { PMstop(); logicalPM = false; }
    }
    startVsync();
    sampleRawState();
    native_legacy_start_result = mapping ? 1 : 0;
    return mapping != nullptr;
}

void NativeLegacyDisplay::stop(IOService *provider) {
    stopVsync();
    if (logicalPM) { PMstop(); logicalPM = false; }
    for (unsigned i = 0; i < 8; ++i) validated[i] = nullptr;
    primary = false;
    IOMobileFramebufferLegacy::stop(provider);
    OSSafeReleaseNULL(mapping);
}

void NativeLegacyDisplay::registerService(IOOptionBits options) {
    const unsigned hz = refreshHz();
    if (primary && hz > 60 && hz <= 240) (void)native_legacy_set_refresh_properties(this);
    IOService::registerService(options);
    native_legacy_registration_calls = native_legacy_registration_calls + 1;
    native_legacy_registration_result = 1;
}

IOReturn NativeLegacyDisplay::setPowerState(unsigned long ordinal, IOService *device) {
    if (logicalPM && (ordinal > 1 || !mapping)) {
        native_legacy_pm_calls = native_legacy_pm_calls + 1;
        native_legacy_pm_status = kIOReturnUnsupported;
        return kIOReturnUnsupported;
    }
    IOReturn status = IOMobileFramebufferLegacy::setPowerState(ordinal, device);
    native_legacy_pm_calls = native_legacy_pm_calls + 1;
    native_legacy_pm_status = status;
    return status;
}

IOReturn NativeLegacyDisplay::newUserClient(task_t task, void *security, UInt32 type, IOUserClient **client) {
    const unsigned index = native_legacy_client_calls & 3;
    native_legacy_client_calls = native_legacy_client_calls + 1;
    char name[16] = {};
    proc_selfname(name, (int)sizeof(name));
    memcpy(native_legacy_client_names[index], name, 9);
    native_legacy_client_names[index][8] = 0;
    native_legacy_client_pids[index] = (uint32_t)proc_selfpid();
    native_legacy_client_types[index] = type;
    IOReturn status = IOMobileFramebufferLegacy::newUserClient(task, security, type, client);
    native_legacy_client_status = status;
    if (status == kIOReturnSuccess) native_legacy_client_success = native_legacy_client_success + 1;
    return status;
}

int NativeLegacyDisplay::externalMethodGate(uint32_t selector) {
    const uint32_t pid = (uint32_t)proc_selfpid();
    char name[16] = {};
    proc_selfname(name, (int)sizeof(name));
    native_legacy_external_gate_calls = native_legacy_external_gate_calls + 1;
    native_legacy_external_last_selector = selector;
    native_legacy_gate_last_pid = pid;
    memcpy(native_legacy_gate_last_name, name, 9);
    native_legacy_gate_last_name[8] = 0;
    if (native_legacy_external_gate_calls == 1) {
        native_legacy_gate_first_pid = pid;
        native_legacy_gate_first_selector = selector;
        memcpy(native_legacy_gate_first_name, name, 9);
        native_legacy_gate_first_name[8] = 0;
    }
    if (selector < 128) {
        const unsigned word = selector >> 6;
        const uint64_t bit = 1ULL << (selector & 63);
        __atomic_fetch_or(&native_legacy_external_selector_bits[word], bit, __ATOMIC_RELAXED);
    }
    if (selector == 4 || selector == 5 || selector == 52) {
        volatile uint32_t *total = selector == 4 ? &native_legacy_gate_swap_begin_calls
            : selector == 5 ? &native_legacy_gate_swap_end_calls
            : &native_legacy_gate_swap_cancel_calls;
        __atomic_add_fetch(total, 1, __ATOMIC_RELAXED);
        if (strncmp(name, "backboardd", 10) == 0) {
            volatile uint32_t *bb = selector == 4 ? &native_legacy_gate_bb_swap_begin_calls
                : selector == 5 ? &native_legacy_gate_bb_swap_end_calls
                : &native_legacy_gate_bb_swap_cancel_calls;
            __atomic_add_fetch(bb, 1, __ATOMIC_RELAXED);
        }
        legacyCaptureSwapStack(selector, pid);
    }
    sampleRawState();
    return 0;
}

int NativeLegacyDisplay::swap_prepare(void *first, void *second) {
    native_legacy_swap_prepare_calls = native_legacy_swap_prepare_calls + 1;
    sampleRawState();
    const int status = native_legacy_original_swap_prepare(this, first, second);
    native_legacy_swap_prepare_status = status;
    sampleRawState();
    return status;
}

int NativeLegacyDisplay::swap_submit(void *request, IOUserClient *client) {
    native_legacy_swap_submit_calls = native_legacy_swap_submit_calls + 1;
    __atomic_store_n(&native_legacy_swap_last_submit_tick, mach_absolute_time(), __ATOMIC_RELEASE);
    char submitName[16] = {};
    proc_selfname(submitName, (int)sizeof(submitName));
    submitName[sizeof(submitName) - 1] = 0;
    for (unsigned i = 0; i < sizeof(submitName); ++i) {
        __atomic_store_n(&native_legacy_sample_submit_name[i], submitName[i], __ATOMIC_RELEASE);
    }
    __atomic_store_n(&native_legacy_sample_submit_pid, (uint32_t)proc_selfpid(), __ATOMIC_RELEASE);
    uint32_t words[8] = {};
    uint32_t swapId = 0;
    if (request) {
        memcpy(words, request, sizeof(words));
        memcpy(&swapId, reinterpret_cast<const unsigned char *>(request) + 0x50, sizeof(swapId));
    }
    for (unsigned i = 0; i < 8; ++i) native_legacy_swap_submit_words[i] = words[i];
    native_legacy_swap_submit_id = swapId;
    sampleRawState();
    const int status = native_legacy_original_swap_submit(this, request, client);
    native_legacy_swap_submit_status = status;
    __atomic_store_n(&native_legacy_queue_mask, queueMask(), __ATOMIC_RELEASE);
    sampleRawState();
    return status;
}

IOReturn NativeLegacyDisplay::applyStateRequest(const OriginalLegacyStateRequest *request, bool suppress) {
    native_legacy_state_request_calls = native_legacy_state_request_calls + 1;
    if (request) {
        native_legacy_state_request_last[0] = request->skipDisplay;
        native_legacy_state_request_last[1] = request->display;
        native_legacy_state_request_last[2] = request->skipPower;
        native_legacy_state_request_last[3] = request->power;
        native_legacy_state_request_last[4] = request->suppressApply;
        if (!request->skipDisplay && !request->display) {
            native_legacy_state_display_zero_calls = native_legacy_state_display_zero_calls + 1;
        }
        if (!request->skipPower && !request->power) {
            native_legacy_state_power_zero_calls = native_legacy_state_power_zero_calls + 1;
        }
    } else {
        for (unsigned i = 0; i < 5; ++i) native_legacy_state_request_last[i] = 0;
    }
    sampleRawState();
    const IOReturn status = native_legacy_original_apply_state_request(this, request, suppress);
    native_legacy_state_request_status = status;
    sampleRawState();
    native_legacy_state_after[0] = native_legacy_live_scheduling;
    native_legacy_state_after[1] = native_legacy_live_power;
    return status;
}

int NativeLegacyDisplay::hasDefaultFBSurface(uint32_t width, uint32_t height) {
    (void)width;
    (void)height;
    // IOMobileFramebufferUserClient::default_fb_surface expects a nonzero
    // return from slot 174.  The GOP mapping is our scanout surface.
    return 1;
}

bool NativeLegacyDisplay::isMainDisplay() {
    return true;
}

IOReturn NativeLegacyDisplay::getDotPitch(uint32_t *pitch) {
    IOReturn status = kIOReturnBadArgument;
    if (pitch) {
        *pitch = 0;
        IOService *provider = getProvider();
        if (!provider) {
            status = kIOReturnNotReady;
        } else {
            OSObject *property = provider->getProperty("dot-pitch");
            if (!property) {
                status = kIOReturnNotFound;
            } else {
                OSData *data = OSDynamicCast(OSData, property);
                if (!data || data->getLength() != sizeof(*pitch)) {
                    status = kIOReturnBadArgument;
                } else {
                    memcpy(pitch, data->getBytesNoCopy(), sizeof(*pitch));
                    status = kIOReturnSuccess;
                }
            }
        }
    }
    native_legacy_dot_pitch_calls = native_legacy_dot_pitch_calls + 1;
    native_legacy_dot_pitch_value = pitch ? *pitch : 0;
    native_legacy_dot_pitch_status = status;
    return status;
}

// 20G81 selector 0x4a passes only (index, count*, 64-byte key buffer). x4 is
// the caller's IOUserClient state and must never be written as a mask pointer.
// Advertise one opaque FrameInfo slot, as required by CoreAnimation's modern
// compositor path; no completion reports are advertised below.
IOReturn NativeLegacyDisplay::supportedFrameInfo(uint32_t index, uint32_t *count, char *key) {
    if (!count || !key) return kIOReturnBadArgument;
    *count = 1;
    bzero(key, 64);
    if (index != 0) return kIOReturnBadArgument;
    return kIOReturnSuccess;
}

// 20G81 kind-3 event state. Slot 210 is the family's setNotifyTagMaskGated
// entry and slot 211 is the provider callback used for the same state change.
// The async node layout initialized by the original registration action is:
//   +0x18 OSAsyncReference64, +0x74 enabled byte, +0x78 mask, +0x80 last time.
// The GOP path has no hardware event source; arm the node state locally and
// deliver FrameInfo wakeups from the existing work-loop timer below.
IOReturn NativeLegacyDisplay::setNotifyTagMaskGated(uint32_t type, void *request, uint32_t mask) {
    native_legacy_frameinfo_mask_calls = native_legacy_frameinfo_mask_calls + 1;
    native_legacy_frameinfo_mask_last = mask;
    if (type >= 6 || !request) return kIOReturnBadArgument;
    if (type == 3) {
        auto *node = static_cast<unsigned char *>(request);
        memcpy(node + kLegacyNotifyMask, &mask, sizeof(mask));
        uint64_t reference0 = 0;
        memcpy(&reference0, node + kLegacyNotifyAsyncReference, sizeof(reference0));
        const uintptr_t wakePort = (uintptr_t)(reference0 & ~3ULL);
        if (wakePort) {
            __atomic_store_n(&legacyFrameInfoWakePort, wakePort, __ATOMIC_RELEASE);
            __atomic_store_n(&legacyFrameInfoWakeTask, (uintptr_t)current_task(),
                __ATOMIC_RELEASE);
        }
    }
    if (native_legacy_frameinfo_mask_calls <= 4) {
        IOLog("NativeLegacyDisplay: notify mask kind=%u mask=%x\n", type, mask);
    }
    return kIOReturnSuccess;
}

IOReturn NativeLegacyDisplay::notificationStateChanged(uint32_t kind, void *request, uint32_t enabled) {
    (void)request;
    native_legacy_notification_state_calls = native_legacy_notification_state_calls + 1;
    if (kind >= 6) return kIOReturnBadArgument;
    if (native_legacy_notification_state_calls <= 4) {
        IOLog("NativeLegacyDisplay: notify callback kind=%u enabled=%u\n", kind, enabled);
    }
    return kIOReturnSuccess;
}

IOReturn NativeLegacyDisplay::setFrameInfoNotificationState(void *request, bool enable) {
    native_legacy_frameinfo_state_calls = native_legacy_frameinfo_state_calls + 1;
    native_legacy_frameinfo_state_last = enable ? 1U : 0U;
    if (!enable && request) {
        auto *node = static_cast<unsigned char *>(request);
        uint32_t zeroMask = 0;
        uint64_t zeroTime = 0;
        memcpy(node + kLegacyNotifyMask, &zeroMask, sizeof(zeroMask));
        memcpy(node + kLegacyNotifyLastTime, &zeroTime, sizeof(zeroTime));
    }
    if (native_legacy_frameinfo_state_calls <= 4) {
        IOLog("NativeLegacyDisplay: frameinfo state enable=%u\n", enable ? 1U : 0U);
    }
    return kIOReturnSuccess;
}

IOReturn NativeLegacyDisplay::doSwapInfoNotify(void *request, const void *blob) {
    (void)blob;
    native_legacy_frameinfo_notify_calls = native_legacy_frameinfo_notify_calls + 1;
    if (!request) return kIOReturnBadArgument;
    auto *node = static_cast<unsigned char *>(request);
    uint64_t reference0 = 0;
    memcpy(&reference0, node + kLegacyNotifyAsyncReference, sizeof(reference0));
    if ((reference0 & ~3ULL) == 0) {
        if (native_legacy_frameinfo_notify_calls <= 4) {
            IOLog("NativeLegacyDisplay: frameinfo notify no-port n=%u\n", native_legacy_frameinfo_notify_calls);
        }
        return kIOReturnSuccess;
    }
    io_user_reference_t args[2] = {0, 0};
    const IOReturn status = nativeLegacySendAsyncResult(
        reinterpret_cast<io_user_reference_t *>(node + kLegacyNotifyAsyncReference),
        kIOReturnSuccess, args, 2, 1);
    native_legacy_frameinfo_notify_sent = native_legacy_frameinfo_notify_sent + 1;
    native_legacy_frameinfo_notify_last = status;
    if (status == kIOReturnSuccess) native_legacy_frameinfo_notify_ok = native_legacy_frameinfo_notify_ok + 1;
    if (native_legacy_frameinfo_notify_calls <= 4 ||
        (native_legacy_frameinfo_notify_calls & (native_legacy_frameinfo_notify_calls - 1)) == 0) {
        IOLog("NativeLegacyDisplay: frameinfo notify n=%u status=%x\n",
            native_legacy_frameinfo_notify_calls, (unsigned)status);
    }
    return status;
}

void NativeLegacyDisplay::notifyFrameInfoClients() {
    const void *node = nullptr;
    memcpy(&node, reinterpret_cast<const unsigned char *>(this) + kLegacyFrameInfoClients, sizeof(node));
    unsigned visited = 0;
    while (node && visited++ < 64) {
        const void *next = nullptr;
        memcpy(&next, node, sizeof(next));
        (void)doSwapInfoNotify(const_cast<void *>(node), nullptr);
        if (next == node) break;
        node = next;
    }
}

IOReturn NativeLegacyDisplay::collectCompletionReports(uint32_t swapID, void *reports, uint32_t *count, uint32_t capacity) {
    (void)swapID;
    (void)reports;
    (void)capacity;
    if (count) *count = 0;
    return kIOReturnUnsupported;
}

bool NativeLegacyDisplay::getRefreshAttributes(uint64_t *words, bool fixed) {
    native_legacy_refresh_calls = native_legacy_refresh_calls + 1;
    if (fixed) native_legacy_refresh_fixed_calls = native_legacy_refresh_fixed_calls + 1;
    if (!IOMobileFramebufferLegacy::getRefreshAttributes(words, fixed) || !words) {
        native_legacy_refresh_ok = 0;
        return false;
    }
    native_legacy_refresh_ok = 1;
    const unsigned hz = refreshHz();
    if (hz <= 60 || hz > 240) return true;
    const uint64_t interval = (1ULL << 32) / hz;
    uint64_t machTime = 0;
    nanoseconds_to_absolutetime(interval * 1000000000ULL >> 32, &machTime);
    words[0] = interval;
    words[1] = machTime;
    if (fixed) {
        words[2] = interval;
        words[3] = machTime;
    }
    return true;
}

bool NativeLegacyDisplay::validateSwap(const OriginalLegacySwapRequest *request) {
    native_legacy_swap_validation_calls = native_legacy_swap_validation_calls + 1;
    bool accepted = false;
    uint32_t reason = 1;
    native_legacy_swap_last_masks[0] = 0;
    native_legacy_swap_last_masks[1] = 0;
    native_legacy_swap_last_masks[2] = 0;
    native_legacy_swap_last_dims[0] = 0;
    native_legacy_swap_last_dims[1] = 0;
    native_legacy_swap_last_surface[0] = 0;
    native_legacy_swap_last_surface[1] = 0;
    native_legacy_swap_last_surface[2] = 0;
    native_legacy_swap_last_surface[3] = 0;
    native_legacy_swap_last_stride = 0;
    native_legacy_swap_last_allocation = 0;
    native_legacy_swap_last_descriptor_length = 0;
    native_legacy_swap_last_descriptor_present = 0;
    native_legacy_swap_last_descriptor_metacast = 0;
    native_legacy_swap_last_bounds_ok = 0;
    for (unsigned i = 0; i < 8; ++i) native_legacy_swap_last_rects[i] = 0;
    for (unsigned i = 0; i < 3; ++i) native_legacy_swap_last_options[i] = 0;
    native_legacy_swap_last_extra = 0;
    if (request && mapping) {
        const auto *bytes = reinterpret_cast<const unsigned char *>(request);
        auto word = [&](unsigned offset) {
            uint32_t value = 0;
            memcpy(&value, bytes + offset, 4);
            return value;
        };
        const uint32_t updated = word(kRequestMasks), disabled = word(kRequestMasks + 4), background = word(kRequestMasks + 8);
        native_legacy_swap_last_masks[0] = updated;
        native_legacy_swap_last_masks[1] = disabled;
        native_legacy_swap_last_masks[2] = background;
        const uint32_t reqWidth = word(kRequestDims), reqHeight = word(kRequestDims + 4);
        native_legacy_swap_last_dims[0] = reqWidth;
        native_legacy_swap_last_dims[1] = reqHeight;
        OSObject *surfaces[4] = {};
        memcpy(surfaces, bytes + kRequestSurfaces, sizeof(surfaces));
        OSObject *surface = surfaces[0];
        uint32_t rect0[4] = {}, rect1[4] = {};
        memcpy(rect0, bytes + kRequestRect0, sizeof(rect0));
        memcpy(rect1, bytes + kRequestRect1, sizeof(rect1));
        for (unsigned i = 0; i < 4; ++i) {
            native_legacy_swap_last_rects[i] = rect0[i];
            native_legacy_swap_last_rects[4 + i] = rect1[i];
        }
        for (unsigned i = 0; i < 3; ++i) {
            native_legacy_swap_last_options[i] = word(kRequestOptions + i * 4);
        }
        native_legacy_swap_last_extra = (surfaces[1] ? 1U : 0U)
            | (surfaces[2] ? 2U : 0U) | (surfaces[3] ? 4U : 0U);
        uint32_t width = 0, height = 0;
        getDisplayDimensions(&width, &height);
        const bool singleLayer = native_legacy_single_layer_state(updated, disabled, background);
        const bool blankState = native_legacy_blank_state(updated, disabled, background);
        const bool dimsOk = width && height && reqWidth == width && reqHeight == height;
        const bool geometry = dimsOk
            && rect0[0] == 0 && rect0[1] == 0 && rect0[2] == width && rect0[3] == height
            && rect1[0] == 0 && rect1[1] == 0 && rect1[2] == width && rect1[3] == height;
        const bool options = word(kRequestOptions) == 0 && word(kRequestOptions + 4) == 0 && word(kRequestOptions + 8) == 0;
        const bool noExtra = !surfaces[1] && !surfaces[2] && !surfaces[3];
        bool surfaceMeta = false, descriptorPresent = false, descriptorMetaCast = false, boundsOk = false, bgra = false;
        uint32_t surfaceWidth = 0, surfaceHeight = 0, format = 0, planes = 0;
        uint64_t stride = 0, allocation = 0, descriptorLength = 0;
        if (singleLayer && geometry && options && noExtra && surface &&
            surface->metaCast("IOSurface")) {
            surfaceMeta = true;
            surfaceWidth = native_legacy_surface_width(surface);
            surfaceHeight = native_legacy_surface_height(surface);
            format = native_legacy_surface_format(surface);
            planes = native_legacy_surface_planes(surface);
            IOMemoryDescriptor *memory = native_legacy_surface_descriptor(surface);
            stride = native_legacy_surface_stride(surface);
            allocation = native_legacy_surface_allocation(surface);
            descriptorLength = memory ? (uint64_t)memory->getLength() : 0;
            descriptorPresent = memory != nullptr;
            descriptorMetaCast = descriptorPresent && memory->metaCast("IOMemoryDescriptor");
            // 20G81's IOSurface allocation field can be zero even when the backing
            // descriptor is valid; use the descriptor extent actually mapped.
            boundsOk = descriptorMetaCast
                && native_legacy_surface_bounds(width, height, stride, descriptorLength, descriptorLength);
            bgra = (format == 0x42475241U && planes == 0) || (format == 0x26424741U && planes <= 1);
            native_legacy_swap_last_surface[0] = surfaceWidth;
            native_legacy_swap_last_surface[1] = surfaceHeight;
            native_legacy_swap_last_surface[2] = format;
            native_legacy_swap_last_surface[3] = planes;
            native_legacy_swap_last_stride = stride;
            native_legacy_swap_last_allocation = allocation;
            native_legacy_swap_last_descriptor_length = descriptorLength;
            native_legacy_swap_last_descriptor_present = descriptorPresent ? 1U : 0U;
            native_legacy_swap_last_descriptor_metacast = descriptorMetaCast ? 1U : 0U;
            native_legacy_swap_last_bounds_ok = boundsOk ? 1U : 0U;
        }
        if (!(singleLayer || blankState)) {
            reason = 2;
        } else if (blankState && !surface && dimsOk && options && noExtra) {
            /* A blank swap carries no surface and may use zero rectangles. */
            accepted = true;
            reason = 0;
        } else if (!geometry) {
            reason = 3;
        } else if (!options) {
            reason = 4;
        } else if (!noExtra) {
            reason = 5;
        } else if (surface) {
            if (!singleLayer) {
                reason = 5;
            } else if (!surfaceMeta) {
                reason = 6;
            } else if (surfaceWidth >= width && surfaceHeight >= height && bgra && boundsOk) {
                accepted = true;
                reason = 0;
            } else {
                reason = 7;
            }
        } else if (blankState) {
            accepted = true;
            reason = 0;
        } else {
            reason = 5;
        }
    }
    native_legacy_swap_validation_reason = reason;
    if (accepted) {
        addValidated(request);
        native_legacy_swap_validation_accepted = native_legacy_swap_validation_accepted + 1;
        __atomic_store_n(&native_legacy_swap_last_accept_tick, mach_absolute_time(), __ATOMIC_RELEASE);
    } else {
        removeValidated(request);
    }
    return accepted;
}

void NativeLegacyDisplay::kickSwapQueue() {
    if (!mapping) return;
    __atomic_add_fetch(&native_legacy_present_busy, 1, __ATOMIC_ACQ_REL);
    cb_obs_overlay_barrier();
    native_legacy_kick_calls = native_legacy_kick_calls + 1;
    bool transferred = false;
    for (unsigned spin = 0; spin < 8; ++spin) {
        const OriginalLegacySwapRequest *request = readySwapRequest();
        if (!request || !isValidated(request)) break;
        native_legacy_kick_ready = native_legacy_kick_ready + 1;
        OSObject *surfaces[4] = {};
        memcpy(surfaces, reinterpret_cast<const unsigned char *>(request) + kRequestSurfaces, sizeof(surfaces));
        OSObject *surface = surfaces[0];
        PE_Video video = {};
        uint32_t width = 0, height = 0;
        getDisplayDimensions(&width, &height);
        native_legacy_transfer_calls = native_legacy_transfer_calls + 1;
        if (PE_current_console(&video) || !video.v_baseAddr || video.v_width != width || video.v_height != height
            || video.v_depth != 32 || video.v_rotate || video.v_rowBytes < (uint64_t)width * 4
            || (uint64_t)video.v_rowBytes * height > mapping->getLength()) {
            native_legacy_transfer_status = kIOReturnNotReady;
            break;
        }
        uint32_t sampleState = 0, srcNonblack = 0, srcPoints = 0, srcFormat = 0;
        uint32_t dstNonblack = 0, dstPoints = 0;
        uint64_t srcHash = 0, dstHash = 0, srcStride = 0, dstStride = video.v_rowBytes;
        const uint32_t diagEpoch = __atomic_load_n(&native_legacy_diag_epoch, __ATOMIC_ACQUIRE);
        bool ok = false;
        if (!surface) {
            ok = native_legacy_fill_pixels(reinterpret_cast<volatile void *>(mapping->getVirtualAddress()),
                mapping->getLength(), video.v_rowBytes, width, height, 0xFF000000U) != 0;
            __asm__ volatile("dsb sy" ::: "memory");
            if (ok) {
                sampleState |= kLegacySampleBlank;
                if (native_legacy_sample_grid((const volatile void *)(uintptr_t)mapping->getVirtualAddress(),
                    mapping->getLength(), video.v_rowBytes, width, height, video.v_depth >> 3,
                    kLegacyDiagWidth, kLegacyDiagHeight, &dstNonblack, &dstPoints, &dstHash)) {
                    sampleState |= kLegacySampleDstOk;
                } else {
                    sampleState |= kLegacySampleDstFail;
                }
            }
        } else {
            IOMemoryDescriptor *memory = native_legacy_surface_descriptor(surface);
            const uint64_t stride = native_legacy_surface_stride(surface);
            const uint64_t allocation = native_legacy_surface_allocation(surface);
            srcStride = stride;
            srcFormat = native_legacy_surface_format(surface);
            const uint64_t descriptorLength = memory ? (uint64_t)memory->getLength() : 0;
            if (!memory || !memory->metaCast("IOMemoryDescriptor")
                || !native_legacy_surface_bounds(width, height, stride, descriptorLength, descriptorLength)) {
                native_legacy_transfer_status = kIOReturnBadArgument;
                break;
            }
            IOReturn prepare = memory->prepare();
            if (prepare != kIOReturnSuccess) {
                native_legacy_transfer_status = prepare;
                break;
            }
            IOMemoryMap *source = memory->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapCopybackCache);
            if (source && source->getVirtualAddress() && source->getLength() >= descriptorLength && mapping->getVirtualAddress()) {
                legacyProbeSurfaceMapping(memory, source, srcFormat,
                    native_legacy_surface_planes(surface), stride, allocation,
                    kIOMapAnywhere | kIOMapReadOnly | kIOMapCopybackCache);
                __asm__ volatile("dsb sy" ::: "memory");
                const uint32_t srcBpp = native_legacy_sample_bpp(srcFormat);
                if (native_legacy_sample_grid((const volatile void *)(uintptr_t)source->getVirtualAddress(),
                    source->getLength(), stride, width, height, srcBpp,
                    kLegacyDiagWidth, kLegacyDiagHeight, &srcNonblack, &srcPoints, &srcHash)) {
                    sampleState |= kLegacySampleSrcOk;
                } else {
                    sampleState |= kLegacySampleSrcFail;
                }
                ok = native_legacy_copy_pixels(reinterpret_cast<volatile void *>(mapping->getVirtualAddress()),
                    mapping->getLength(), video.v_rowBytes,
                    reinterpret_cast<const void *>((uintptr_t)source->getVirtualAddress()), source->getLength(),
                    stride, width, height) != 0;
                __asm__ volatile("dsb sy" ::: "memory");
                if (ok) {
                    if (native_legacy_sample_grid((const volatile void *)(uintptr_t)mapping->getVirtualAddress(),
                        mapping->getLength(), video.v_rowBytes, width, height, video.v_depth >> 3,
                        kLegacyDiagWidth, kLegacyDiagHeight, &dstNonblack, &dstPoints, &dstHash)) {
                        sampleState |= kLegacySampleDstOk;
                    } else {
                        sampleState |= kLegacySampleDstFail;
                    }
                }
                if (ok) native_legacy_transfer_bytes = (uint64_t)width * height * 4;
            }
            OSSafeReleaseNULL(source);
            memory->complete();
        }
        if (__atomic_load_n(&native_legacy_diag_epoch, __ATOMIC_ACQUIRE) != diagEpoch) {
            sampleState = (sampleState & ~kLegacySampleDstOk) | kLegacySampleDstFail;
            dstNonblack = dstPoints = 0;
            dstHash = 0;
        }
        if (ok) cb_obs_compact_redraw(surface != nullptr && dstNonblack != 0);
        if (!ok) {
            native_legacy_transfer_status = kIOReturnIOError;
            break;
        }
        native_legacy_transfer_status = kIOReturnSuccess;
        native_legacy_transfer_ok = native_legacy_transfer_ok + 1;
        const uint32_t frame = native_legacy_transfer_ok;
        const uint64_t transfer_tick = mach_absolute_time();
        if (surface) {
            uint64_t zero = 0;
            (void)__atomic_compare_exchange_n(&native_legacy_first_surface_tick,
                &zero, transfer_tick, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
            __atomic_store_n(&native_legacy_last_surface_tick, transfer_tick,
                __ATOMIC_RELEASE);
        } else {
            uint64_t zero = 0;
            (void)__atomic_compare_exchange_n(&native_legacy_first_blank_tick,
                &zero, transfer_tick, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        }
        transferred = true;
        legacyPublishSample(sampleState, srcNonblack, srcPoints, srcHash, srcFormat, srcStride,
            dstNonblack, dstPoints, dstHash, dstStride, frame, native_legacy_retirement_calls);
        if (!activateOnlyReadySwap(request)) {
            native_legacy_kick_activate_fail = native_legacy_kick_activate_fail + 1;
            break;
        }
        IOMobileFramebufferLegacy::completeCurrentSwap();
        const uint64_t completeTick = mach_absolute_time();
        const uint32_t completeSeq = __atomic_fetch_add(
            &native_legacy_swap_complete_calls, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&native_legacy_swap_last_complete_tick, completeTick,
            __ATOMIC_RELEASE);
        __atomic_store_n(
            &native_legacy_swap_complete_ticks[completeSeq & 127U],
            completeTick, __ATOMIC_RELEASE);
        removeValidated(request);
        native_legacy_retirement_calls = native_legacy_retirement_calls + 1;
        if (__atomic_load_n(&native_legacy_sample_frame, __ATOMIC_ACQUIRE) == frame) {
            __atomic_store_n(&native_legacy_sample_retire, native_legacy_retirement_calls, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&native_legacy_queue_mask, queueMask(), __ATOMIC_RELEASE);
    }
    __atomic_store_n(&native_legacy_queue_mask, queueMask(), __ATOMIC_RELEASE);
    __atomic_sub_fetch(&native_legacy_present_busy, 1, __ATOMIC_ACQ_REL);
    if (transferred) cb_obs_redraw_status();
}

extern "C" int native_ui_com_telemetry(char *out, unsigned long capacity) {
    if (!out || capacity < 64) return 0;
    const uint32_t stage = __atomic_load_n(&native_legacy_stage, __ATOMIC_RELAXED);
    const uint32_t started = __atomic_load_n(&native_legacy_start_result, __ATOMIC_RELAXED);
    const int super = __atomic_load_n(&native_legacy_super_start_result, __ATOMIC_RELAXED);
    const uint32_t hwCalls = __atomic_load_n(&native_legacy_start_hardware_calls, __ATOMIC_RELAXED);
    const uint32_t hwResult = __atomic_load_n(&native_legacy_start_hardware_result, __ATOMIC_RELAXED);
    const uint32_t apple = __atomic_load_n(&native_legacy_provider_applearmio, __ATOMIC_RELAXED);
    const uint32_t plat = __atomic_load_n(&native_legacy_provider_ioplatform, __ATOMIC_RELAXED);
    const uint32_t reg = __atomic_load_n(&native_legacy_registration_calls, __ATOMIC_RELAXED);
    const uint32_t regResult = __atomic_load_n(&native_legacy_registration_result, __ATOMIC_RELAXED);
    const uint32_t clients = __atomic_load_n(&native_legacy_client_calls, __ATOMIC_RELAXED);
    const int clientStatus = __atomic_load_n(&native_legacy_client_status, __ATOMIC_RELAXED);
    const uint32_t clientOk = __atomic_load_n(&native_legacy_client_success, __ATOMIC_RELAXED);
    const uint32_t clientType = __atomic_load_n(&native_legacy_client_types[0], __ATOMIC_RELAXED);
    const uint32_t clientPid = __atomic_load_n(&native_legacy_client_pids[0], __ATOMIC_RELAXED);
    const uint32_t prep = __atomic_load_n(&native_legacy_swap_prepare_calls, __ATOMIC_RELAXED);
    const int prepStatus = __atomic_load_n(&native_legacy_swap_prepare_status, __ATOMIC_RELAXED);
    const uint32_t submit = __atomic_load_n(&native_legacy_swap_submit_calls, __ATOMIC_RELAXED);
    const int submitStatus = __atomic_load_n(&native_legacy_swap_submit_status, __ATOMIC_RELAXED);
    const uint32_t submitId = __atomic_load_n(&native_legacy_swap_submit_id, __ATOMIC_RELAXED);
    const uint32_t val = __atomic_load_n(&native_legacy_swap_validation_calls, __ATOMIC_RELAXED);
    const uint32_t valOk = __atomic_load_n(&native_legacy_swap_validation_accepted, __ATOMIC_RELAXED);
    const uint32_t valReason = __atomic_load_n(&native_legacy_swap_validation_reason, __ATOMIC_RELAXED);
    const uint32_t transfer = __atomic_load_n(&native_legacy_transfer_calls, __ATOMIC_RELAXED);
    const uint32_t transferOk = __atomic_load_n(&native_legacy_transfer_ok, __ATOMIC_RELAXED);
    const int transferStatus = __atomic_load_n(&native_legacy_transfer_status, __ATOMIC_RELAXED);
    const uint32_t retire = __atomic_load_n(&native_legacy_retirement_calls, __ATOMIC_RELAXED);
    const uint32_t kicks = __atomic_load_n(&native_legacy_kick_calls, __ATOMIC_RELAXED);
    const uint32_t kickReady = __atomic_load_n(&native_legacy_kick_ready, __ATOMIC_RELAXED);
    const uint32_t kickFail = __atomic_load_n(&native_legacy_kick_activate_fail, __ATOMIC_RELAXED);
    const uint32_t queue = __atomic_load_n(&native_legacy_queue_mask, __ATOMIC_RELAXED);
    const uint32_t pmCalls = __atomic_load_n(&native_legacy_pm_calls, __ATOMIC_RELAXED);
    const int pmStatus = __atomic_load_n(&native_legacy_pm_status, __ATOMIC_RELAXED);
    const uint32_t ticks = __atomic_load_n(&native_legacy_timer_ticks, __ATOMIC_RELAXED);
    const uint32_t vsync = __atomic_load_n(&native_legacy_vsync_calls, __ATOMIC_RELAXED);
    const uint32_t liveS = __atomic_load_n(&native_legacy_live_scheduling, __ATOMIC_RELAXED);
    const uint32_t liveP = __atomic_load_n(&native_legacy_live_power, __ATOMIC_RELAXED);
    const uint32_t sw = __atomic_load_n(&native_legacy_live_width, __ATOMIC_RELAXED);
    const uint32_t sh = __atomic_load_n(&native_legacy_live_height, __ATOMIC_RELAXED);
    const uint32_t frames = __atomic_load_n(&native_legacy_sample_frames, __ATOMIC_RELAXED);
    const uint32_t frame = __atomic_load_n(&native_legacy_sample_frame, __ATOMIC_RELAXED);
    const uint32_t sret = __atomic_load_n(&native_legacy_sample_retire, __ATOMIC_RELAXED);
    const uint32_t state = __atomic_load_n(&native_legacy_sample_state, __ATOMIC_RELAXED);
    const uint32_t snb = __atomic_load_n(&native_legacy_sample_src_nonblack, __ATOMIC_RELAXED);
    const uint32_t dnb = __atomic_load_n(&native_legacy_sample_dst_nonblack, __ATOMIC_RELAXED);
    const uint32_t sp = __atomic_load_n(&native_legacy_sample_src_points, __ATOMIC_RELAXED);
    const uint32_t dp = __atomic_load_n(&native_legacy_sample_dst_points, __ATOMIC_RELAXED);
    const uint32_t spk = __atomic_load_n(&native_legacy_sample_src_peak, __ATOMIC_RELAXED);
    const uint32_t dpk = __atomic_load_n(&native_legacy_sample_dst_peak, __ATOMIC_RELAXED);
    const uint32_t sch = __atomic_load_n(&native_legacy_sample_src_changes, __ATOMIC_RELAXED);
    const uint32_t dch = __atomic_load_n(&native_legacy_sample_dst_changes, __ATOMIC_RELAXED);
    const uint32_t match = __atomic_load_n(&native_legacy_sample_match, __ATOMIC_RELAXED);
    const uint32_t fmt = __atomic_load_n(&native_legacy_sample_src_format, __ATOMIC_RELAXED);
    const uint64_t sfstride = __atomic_load_n(&native_legacy_sample_src_stride, __ATOMIC_RELAXED);
    const uint64_t dfstride = __atomic_load_n(&native_legacy_sample_dst_stride, __ATOMIC_RELAXED);
    const uint32_t surfW = __atomic_load_n(&native_legacy_swap_last_surface[0], __ATOMIC_RELAXED);
    const uint32_t surfH = __atomic_load_n(&native_legacy_swap_last_surface[1], __ATOMIC_RELAXED);
    const uint32_t surfF = __atomic_load_n(&native_legacy_swap_last_surface[2], __ATOMIC_RELAXED);
    const uint32_t surfP = __atomic_load_n(&native_legacy_swap_last_surface[3], __ATOMIC_RELAXED);
    const uint64_t surfAlloc = __atomic_load_n(&native_legacy_swap_last_allocation, __ATOMIC_RELAXED);
    const uint64_t surfDesc = __atomic_load_n(&native_legacy_swap_last_descriptor_length, __ATOMIC_RELAXED);
    const uint32_t surfPres = __atomic_load_n(&native_legacy_swap_last_descriptor_present, __ATOMIC_RELAXED);
    const uint32_t surfMeta = __atomic_load_n(&native_legacy_swap_last_descriptor_metacast, __ATOMIC_RELAXED);
    const uint32_t surfBound = __atomic_load_n(&native_legacy_swap_last_bounds_ok, __ATOMIC_RELAXED);
    const uint32_t reqW = __atomic_load_n(&native_legacy_swap_last_dims[0], __ATOMIC_RELAXED);
    const uint32_t reqH = __atomic_load_n(&native_legacy_swap_last_dims[1], __ATOMIC_RELAXED);
    const uint32_t rect0x = __atomic_load_n(&native_legacy_swap_last_rects[0], __ATOMIC_RELAXED);
    const uint32_t rect0y = __atomic_load_n(&native_legacy_swap_last_rects[1], __ATOMIC_RELAXED);
    const uint32_t rect0w = __atomic_load_n(&native_legacy_swap_last_rects[2], __ATOMIC_RELAXED);
    const uint32_t rect0h = __atomic_load_n(&native_legacy_swap_last_rects[3], __ATOMIC_RELAXED);
    const uint32_t rect1x = __atomic_load_n(&native_legacy_swap_last_rects[4], __ATOMIC_RELAXED);
    const uint32_t rect1y = __atomic_load_n(&native_legacy_swap_last_rects[5], __ATOMIC_RELAXED);
    const uint32_t rect1w = __atomic_load_n(&native_legacy_swap_last_rects[6], __ATOMIC_RELAXED);
    const uint32_t rect1h = __atomic_load_n(&native_legacy_swap_last_rects[7], __ATOMIC_RELAXED);
    const uint32_t reqMask0 = __atomic_load_n(&native_legacy_swap_last_masks[0], __ATOMIC_RELAXED);
    const uint32_t reqMask1 = __atomic_load_n(&native_legacy_swap_last_masks[1], __ATOMIC_RELAXED);
    const uint32_t reqMask2 = __atomic_load_n(&native_legacy_swap_last_masks[2], __ATOMIC_RELAXED);
    const uint32_t reqOpt0 = __atomic_load_n(&native_legacy_swap_last_options[0], __ATOMIC_RELAXED);
    const uint32_t reqOpt1 = __atomic_load_n(&native_legacy_swap_last_options[1], __ATOMIC_RELAXED);
    const uint32_t reqOpt2 = __atomic_load_n(&native_legacy_swap_last_options[2], __ATOMIC_RELAXED);
    const uint32_t reqExtra = __atomic_load_n(&native_legacy_swap_last_extra, __ATOMIC_RELAXED);
    const uint32_t gateBegin = __atomic_load_n(&native_legacy_gate_swap_begin_calls, __ATOMIC_RELAXED);
    const uint32_t gateEnd = __atomic_load_n(&native_legacy_gate_swap_end_calls, __ATOMIC_RELAXED);
    const uint32_t gateCancel = __atomic_load_n(&native_legacy_gate_swap_cancel_calls, __ATOMIC_RELAXED);
    const uint32_t bbBegin = __atomic_load_n(&native_legacy_gate_bb_swap_begin_calls, __ATOMIC_RELAXED);
    const uint32_t bbEnd = __atomic_load_n(&native_legacy_gate_bb_swap_end_calls, __ATOMIC_RELAXED);
    const uint32_t bbCancel = __atomic_load_n(&native_legacy_gate_bb_swap_cancel_calls, __ATOMIC_RELAXED);
    const uint32_t fiMaskCalls = __atomic_load_n(&native_legacy_frameinfo_mask_calls, __ATOMIC_RELAXED);
    const uint32_t fiMaskLast = __atomic_load_n(&native_legacy_frameinfo_mask_last, __ATOMIC_RELAXED);
    const uint32_t fiStateCalls = __atomic_load_n(&native_legacy_frameinfo_state_calls, __ATOMIC_RELAXED);
    const uint32_t fiStateLast = __atomic_load_n(&native_legacy_frameinfo_state_last, __ATOMIC_RELAXED);
    const uint32_t fiNotifyCalls = __atomic_load_n(&native_legacy_frameinfo_notify_calls, __ATOMIC_RELAXED);
    const uint32_t fiNotifySent = __atomic_load_n(&native_legacy_frameinfo_notify_sent, __ATOMIC_RELAXED);
    const uint32_t fiNotifyOk = __atomic_load_n(&native_legacy_frameinfo_notify_ok, __ATOMIC_RELAXED);
    const int fiNotifyLast = __atomic_load_n(&native_legacy_frameinfo_notify_last, __ATOMIC_RELAXED);
    const uint32_t fiCallbackCalls = __atomic_load_n(&native_legacy_notification_state_calls, __ATOMIC_RELAXED);
    const int scStart = __atomic_load_n(&native_legacy_scaler_start_result, __ATOMIC_RELAXED);
    const uint32_t scOpenCalls = __atomic_load_n(&native_legacy_scaler_open_calls, __ATOMIC_RELAXED);
    const uint32_t scOpenOk = __atomic_load_n(&native_legacy_scaler_open_ok, __ATOMIC_RELAXED);
    const uint32_t scPortCalls = __atomic_load_n(&native_legacy_scaler_port_calls, __ATOMIC_RELAXED);
    const uint32_t scPortOk = __atomic_load_n(&native_legacy_scaler_port_ok, __ATOMIC_RELAXED);
    const uint32_t scXformCalls = __atomic_load_n(&native_legacy_scaler_xform_calls, __ATOMIC_RELAXED);
    const uint32_t scXformOk = __atomic_load_n(&native_legacy_scaler_xform_ok, __ATOMIC_RELAXED);
    const uint32_t scXformFail = __atomic_load_n(&native_legacy_scaler_xform_fail, __ATOMIC_RELAXED);
    const int scLastStatus = __atomic_load_n(&native_legacy_scaler_last_status, __ATOMIC_RELAXED);
    const uint32_t scStage = __atomic_load_n(&native_legacy_scaler_stage, __ATOMIC_RELAXED);
    const uint32_t scLastSelector = __atomic_load_n(&native_legacy_scaler_last_selector, __ATOMIC_RELAXED);
    const uint64_t scLastFlags = __atomic_load_n(&native_legacy_scaler_last_flags, __ATOMIC_RELAXED);
    const uint32_t scSrcId = __atomic_load_n(&native_legacy_scaler_src_id, __ATOMIC_RELAXED);
    const uint32_t scDstId = __atomic_load_n(&native_legacy_scaler_dst_id, __ATOMIC_RELAXED);
    const uint32_t scSrcW = __atomic_load_n(&native_legacy_scaler_src_w, __ATOMIC_RELAXED);
    const uint32_t scSrcH = __atomic_load_n(&native_legacy_scaler_src_h, __ATOMIC_RELAXED);
    const uint32_t scDstW = __atomic_load_n(&native_legacy_scaler_dst_w, __ATOMIC_RELAXED);
    const uint32_t scDstH = __atomic_load_n(&native_legacy_scaler_dst_h, __ATOMIC_RELAXED);
    const uint64_t scSrcStride = __atomic_load_n(&native_legacy_scaler_src_stride, __ATOMIC_RELAXED);
    const uint64_t scDstStride = __atomic_load_n(&native_legacy_scaler_dst_stride, __ATOMIC_RELAXED);
    const uint32_t scSrcFormat = __atomic_load_n(&native_legacy_scaler_src_format, __ATOMIC_RELAXED);
    const uint32_t scDstFormat = __atomic_load_n(&native_legacy_scaler_dst_format, __ATOMIC_RELAXED);
    const uint32_t scSrcBpp = __atomic_load_n(&native_legacy_scaler_src_bpp, __ATOMIC_RELAXED);
    const uint32_t scDstBpp = __atomic_load_n(&native_legacy_scaler_dst_bpp, __ATOMIC_RELAXED);
    const uint32_t scCbNeeded = __atomic_load_n(&native_legacy_scaler_callback_needed, __ATOMIC_RELAXED);
    const uint32_t scCbSent = __atomic_load_n(&native_legacy_scaler_callback_sent, __ATOMIC_RELAXED);
    const uint32_t scCbOk = __atomic_load_n(&native_legacy_scaler_callback_ok, __ATOMIC_RELAXED);
    const int scCbLast = __atomic_load_n(&native_legacy_scaler_callback_last, __ATOMIC_RELAXED);
    const uint32_t scLookupOk = __atomic_load_n(&native_legacy_scaler_lookup_ok, __ATOMIC_RELAXED);
    const uint32_t scLookupFail = __atomic_load_n(&native_legacy_scaler_lookup_fail, __ATOMIC_RELAXED);
    const uint32_t scCopyOk = __atomic_load_n(&native_legacy_scaler_copy_ok, __ATOMIC_RELAXED);
    const uint32_t scCopyFail = __atomic_load_n(&native_legacy_scaler_copy_fail, __ATOMIC_RELAXED);
    const uint64_t scCopyBytes = __atomic_load_n(&native_legacy_scaler_copy_bytes, __ATOMIC_RELAXED);
    const uint32_t scSrcNonblack = __atomic_load_n(&native_legacy_scaler_src_nonblack, __ATOMIC_RELAXED);
    const uint32_t scDstNonblack = __atomic_load_n(&native_legacy_scaler_dst_nonblack, __ATOMIC_RELAXED);
    const uint32_t scVisual = (scSrcNonblack == 0U) ?
        (scDstNonblack == 0U ? 1U : 0U) : (scDstNonblack != 0U ? 1U : 0U);
    const uint32_t scalerBtCount = __atomic_load_n(&cb_obs_scaler_bt_count, __ATOMIC_ACQUIRE);
    static uint32_t scalerBtLogged = 0;
    if (scalerBtCount && __atomic_exchange_n(&scalerBtLogged, 1, __ATOMIC_ACQ_REL) == 0) {
        IOLog("CB-SCALER-ERR-BT matches=%u tid=%llx tick=%llu slide=%x err=%d n=%u: "
              "%llx %llx %llx %llx %llx %llx %llx %llx\n",
            __atomic_load_n(&cb_obs_scaler_err_matches, __ATOMIC_RELAXED),
            __atomic_load_n(&cb_obs_scaler_err_tid, __ATOMIC_RELAXED),
            __atomic_load_n(&cb_obs_scaler_err_tick, __ATOMIC_RELAXED),
            __atomic_load_n(&cb_obs_scaler_err_slide, __ATOMIC_RELAXED),
            __atomic_load_n(&cb_obs_scaler_bt_error, __ATOMIC_RELAXED), scalerBtCount,
            (unsigned long long)cb_obs_scaler_bt[0], (unsigned long long)cb_obs_scaler_bt[1],
            (unsigned long long)cb_obs_scaler_bt[2], (unsigned long long)cb_obs_scaler_bt[3],
            (unsigned long long)cb_obs_scaler_bt[4], (unsigned long long)cb_obs_scaler_bt[5],
            (unsigned long long)cb_obs_scaler_bt[6], (unsigned long long)cb_obs_scaler_bt[7]);
    }
    uint64_t firstSrcUs = 0, firstDstUs = 0, firstSurfaceUs = 0, lastNonblackUs = 0;
    const uint32_t complete = __atomic_load_n(
        &native_legacy_swap_complete_calls, __ATOMIC_ACQUIRE);
    uint64_t nowTick = mach_absolute_time();
    uint64_t nowNs = 0;
    absolutetime_to_nanoseconds(nowTick, &nowNs);
    static uint32_t fpsPrevComplete = 0;
    static uint64_t fpsPrevNs = 0;
    uint32_t fpsMilli = 0;
    uint32_t fpsFrames = 0;
    uint64_t fpsSpanUs = 0;
    if (fpsPrevNs != 0 && nowNs > fpsPrevNs) {
        fpsFrames = complete - fpsPrevComplete;
        fpsSpanUs = (nowNs - fpsPrevNs) / 1000ULL;
        if (fpsSpanUs != 0) {
            fpsMilli = (uint32_t)(((uint64_t)fpsFrames * 1000000000000ULL) /
                (nowNs - fpsPrevNs));
        }
    }
    fpsPrevComplete = complete;
    fpsPrevNs = nowNs;
    // P50/P95 are real completion-to-completion intervals from the last two
    // seconds.  Keep this bounded to the same 128 slots as the completion ring.
    uint64_t fpsSamples[128] = {};
    unsigned int fpsSampleCount = 0;
    for (unsigned int i = 0; i < 128U; i++) {
        const uint64_t tick = __atomic_load_n(
            &native_legacy_swap_complete_ticks[i], __ATOMIC_ACQUIRE);
        if (tick == 0 || tick > nowTick) continue;
        uint64_t ageNs = 0;
        absolutetime_to_nanoseconds(nowTick - tick, &ageNs);
        if (ageNs > 2000000000ULL) continue;
        uint64_t age = ageNs;
        unsigned int j = fpsSampleCount;
        while (j > 0 && fpsSamples[j - 1] > age) {
            fpsSamples[j] = fpsSamples[j - 1];
            --j;
        }
        fpsSamples[j] = age;
        fpsSampleCount++;
    }
    unsigned int fpsIntervalCount = 0;
    if (fpsSampleCount > 1) {
        for (unsigned int i = fpsSampleCount; i-- > 1;) {
            fpsSamples[i] = fpsSamples[i] - fpsSamples[i - 1];
        }
        fpsIntervalCount = fpsSampleCount - 1;
        for (unsigned int i = 2; i <= fpsIntervalCount; i++) {
            const uint64_t value = fpsSamples[i];
            unsigned int j = i;
            while (j > 1 && fpsSamples[j - 1] > value) {
                fpsSamples[j] = fpsSamples[j - 1];
                --j;
            }
            fpsSamples[j] = value;
        }
    }
    const uint32_t fpsP50Us = fpsIntervalCount == 0 ? 0U :
        (uint32_t)(fpsSamples[1U + (fpsIntervalCount - 1U) * 50U / 100U] / 1000ULL);
    const uint32_t fpsP95Us = fpsIntervalCount == 0 ? 0U :
        (uint32_t)(fpsSamples[1U + (fpsIntervalCount - 1U) * 95U / 100U] / 1000ULL);
    char eb[40] = {}, sb[40] = {}, su[40] = {}, ls[40] = {};
    (void)cb_obs_error_tail(0, eb, sizeof(eb));
    (void)cb_obs_error_tail(1, sb, sizeof(sb));
    (void)cb_obs_error_tail(2, su, sizeof(su));
    (void)cb_obs_error_tail(3, ls, sizeof(ls));
    const uint64_t exb0 = __atomic_load_n(&native_legacy_external_selector_bits[0], __ATOMIC_RELAXED);
    const uint64_t exb1 = __atomic_load_n(&native_legacy_external_selector_bits[1], __ATOMIC_RELAXED);
    const unsigned ew0 = __atomic_load_n(&cb_obs_err_writes, __ATOMIC_RELAXED);
    const unsigned ew1 = __atomic_load_n(&cb_obs_sb_err_writes, __ATOMIC_RELAXED);
    const unsigned ew2 = __atomic_load_n(&cb_obs_setup_err_writes, __ATOMIC_RELAXED);
    const unsigned ew3 = __atomic_load_n(&cb_obs_ls_err_writes, __ATOMIC_RELAXED);
    uint64_t tick;
    uint64_t ns;
    tick = __atomic_load_n(&native_legacy_sample_src_first_tick, __ATOMIC_RELAXED);
    if (tick) { ns = 0; absolutetime_to_nanoseconds(tick, &ns); firstSrcUs = ns / 1000ULL; }
    tick = __atomic_load_n(&native_legacy_sample_dst_first_tick, __ATOMIC_RELAXED);
    if (tick) { ns = 0; absolutetime_to_nanoseconds(tick, &ns); firstDstUs = ns / 1000ULL; }
    tick = __atomic_load_n(&native_legacy_first_surface_tick, __ATOMIC_RELAXED);
    if (tick) { ns = 0; absolutetime_to_nanoseconds(tick, &ns); firstSurfaceUs = ns / 1000ULL; }
    tick = __atomic_load_n(&native_legacy_last_nonblack_tick, __ATOMIC_RELAXED);
    if (tick) { ns = 0; absolutetime_to_nanoseconds(tick, &ns); lastNonblackUs = ns / 1000ULL; }
    return snprintf(out, capacity,
        "stg=%u sr=%u sup=%d hw=%u/%u ap=%u pl=%u rg=%u/%u cl=%u/%d/%u/%s:%u/%x"
        " pp=%u/%d su=%u/%d/%x va=%u/%u/%u tr=%u/%u/%d rt=%u"
        " q=%x pm=%u/%d tk=%u vs=%u live=%u/%u/%ux%u"
        " sm=%u/%u/%u st=%u src=%u/%u pk=%u dst=%u/%u pk=%u ch=%u/%u ma=%u fmt=%x str=%llu/%llu"
        " sf=%ux%u/%x/%u al=%llu dl=%llu dm=%u/%u/%u k=%u/%u/%u"
        " rd=%ux%u r0=%u,%u,%u,%u r1=%u,%u,%u,%u mk=%x/%x/%x ox=%x/%x/%x xe=%u"
        " sg=%u/%u/%u/%u/%u/%u"
        " eg=%u/%u c1=%s:%u/%x c2=%s:%u/%x c3=%s:%u/%x"
        " fi=%u/%x/%u/%u/%u/%u/%u/%x/%u"
        " fs=%llu/%llu fsu=%llu lnb=%llu exb=%llx/%llx ew=%u/%u/%u/%u"
        " sc=%d/%u/%u/%u/%u/%u/%u/%u/%d s=%u/%u/%llx i=%u/%u w=%u/%u:%u/%u r=%llu/%llu"
        " f=%x/%x p=%u/%u c=%u/%u/%u/%d l=%u/%u y=%u/%u/%llu n=%u/%u/%u"
        " eb=%s sb=%s su=%s ls=%s"
        " fr=%u/%u/%llu/%u/%u/%u/%u/%u",
        stage, started, super, hwCalls, hwResult, apple, plat, reg, regResult,
        clients, clientStatus, clientOk, native_legacy_client_names[0], clientPid, clientType,
        prep, prepStatus, submit, submitStatus, submitId, val, valOk, valReason,
        transfer, transferOk, transferStatus, retire, queue, pmCalls, pmStatus, ticks, vsync,
        liveS, liveP, sw, sh, frames, frame, sret, state, snb, sp, spk, dnb, dp, dpk,
        sch, dch, match, fmt, sfstride, dfstride, surfW, surfH, surfF, surfP,
        surfAlloc, surfDesc, surfPres, surfMeta, surfBound, kicks, kickReady, kickFail,
        reqW, reqH, rect0x, rect0y, rect0w, rect0h, rect1x, rect1y, rect1w, rect1h,
        reqMask0, reqMask1, reqMask2, reqOpt0, reqOpt1, reqOpt2, reqExtra,
        gateBegin, gateEnd, gateCancel, bbBegin, bbEnd, bbCancel,
        __atomic_load_n(&native_legacy_external_gate_calls,__ATOMIC_RELAXED),
        __atomic_load_n(&native_legacy_external_last_selector,__ATOMIC_RELAXED),
        native_legacy_client_names[1], __atomic_load_n(&native_legacy_client_pids[1],__ATOMIC_RELAXED),
        __atomic_load_n(&native_legacy_client_types[1],__ATOMIC_RELAXED),
        native_legacy_client_names[2], __atomic_load_n(&native_legacy_client_pids[2],__ATOMIC_RELAXED),
        __atomic_load_n(&native_legacy_client_types[2],__ATOMIC_RELAXED),
        native_legacy_client_names[3], __atomic_load_n(&native_legacy_client_pids[3],__ATOMIC_RELAXED),
        __atomic_load_n(&native_legacy_client_types[3],__ATOMIC_RELAXED),
        fiMaskCalls, fiMaskLast, fiStateCalls, fiStateLast, fiNotifyCalls, fiNotifySent,
        fiNotifyOk, (unsigned)fiNotifyLast, fiCallbackCalls,
        firstSrcUs, firstDstUs, firstSurfaceUs, lastNonblackUs,
        exb0, exb1, ew0, ew1, ew2, ew3,
        scStart, scOpenCalls, scOpenOk, scPortCalls, scPortOk,
        scXformCalls, scXformOk, scXformFail, scLastStatus,
        scStage, scLastSelector, (unsigned long long)scLastFlags,
        scSrcId, scDstId, scSrcW, scSrcH, scDstW, scDstH,
        (unsigned long long)scSrcStride, (unsigned long long)scDstStride,
        scSrcFormat, scDstFormat, scSrcBpp, scDstBpp,
        scCbNeeded, scCbSent, scCbOk, scCbLast,
        scLookupOk, scLookupFail, scCopyOk, scCopyFail,
        (unsigned long long)scCopyBytes,
        scSrcNonblack, scDstNonblack, scVisual,
        eb, sb, su, ls,
        // fr = fps_milli/window_frames/span_us/p50_us/p95_us/done/cancel/fail
        fpsMilli, fpsFrames, (unsigned long long)fpsSpanUs,
        fpsP50Us, fpsP95Us, complete, gateCancel, scXformFail);
}

IOService *native_legacy_display_allocate(void) {
    return new NativeLegacyDisplay;
}


// ---------------------------------------------------------------------------
// 20G81 IOSurfaceAccelerator software backend.
//
// The original AppleM2ScalerCSCDriver is prelinked in the kernelcache.  This
// file only declares its exact 0x700-byte ABI skeleton; build-cheeseburger-
// legacy-display.py binds its metaclass and C1/C2/D1/D2 entries to the audited
// original code.  CheeseburgerSoftwareScaler is a normal subclass published
// under the class name IOSurfaceAcceleratorCreate looks up.  Pixel work is
// performed synchronously in the caller's IOSurface mappings; no hardware
// engine, fake service or fabricated completion is involved.
// ---------------------------------------------------------------------------
class AppleM2ScalerCSCDriver : public IOService {
    OSDeclareDefaultStructors(AppleM2ScalerCSCDriver)
    unsigned char originalReserved[0x700 - sizeof(IOService)];
};
static_assert(sizeof(AppleM2ScalerCSCDriver) == 0x700,
    "20G81 AppleM2ScalerCSCDriver instance extent");

enum : uint32_t {
    kCheeseburgerScalerRequestBytes = 0x170U,
    kCheeseburgerScalerMaxDimension = 4096U,
    kCheeseburgerScalerFormatBGRA = 0x42475241U,
    kCheeseburgerScalerFlagNearest = 0x80U,
    kCheeseburgerScalerFlagOptOutBlitClip = 0x100U,
    kCheeseburgerScalerFlagLockInScaler = 0x200U,
    kCheeseburgerScalerFlagSkipAsyncCallback = 0x400U,
    kCheeseburgerScalerFlagFixUpscaling = 0x1000U,
    kCheeseburgerScalerFlagDitherOne = 0x2000U,
    kCheeseburgerScalerFlagSupported = kCheeseburgerScalerFlagNearest |
        kCheeseburgerScalerFlagOptOutBlitClip | kCheeseburgerScalerFlagLockInScaler |
        kCheeseburgerScalerFlagSkipAsyncCallback | kCheeseburgerScalerFlagFixUpscaling |
        kCheeseburgerScalerFlagDitherOne,
    kCheeseburgerScalerBtFrames = 10U
};

struct CheeseburgerScalerImage {
    uint32_t width;
    uint32_t height;
    uint32_t format;
    uint32_t bpp;
    uint32_t elementWidth;
    uint32_t elementHeight;
    uint32_t planes;
    uint64_t stride;
    uint64_t memoryLength;
    IOMemoryDescriptor *memory;
};

struct CheeseburgerScalerPlan {
    uint64_t sx;
    uint64_t sy;
    uint64_t sw;
    uint64_t sh;
    uint32_t dx;
    uint32_t dy;
    uint32_t dw;
    uint32_t dh;
};

struct CheeseburgerScalerSample {
    uint32_t nonblack;
    uint32_t points;
    uint64_t digest;
};

static uint32_t legacyScalerU32(const uint8_t *p) {
    uint32_t value = 0;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint64_t legacyScalerU64(const uint8_t *p) {
    uint64_t value = 0;
    memcpy(&value, p, sizeof(value));
    return value;
}

static bool legacyScalerDescribe(OSObject *surface, CheeseburgerScalerImage *image) {
    if (!surface || !image || !surface->metaCast("IOSurface")) return false;
    IOMemoryDescriptor *memory = native_legacy_surface_descriptor(surface);
    if (!memory || !memory->metaCast("IOMemoryDescriptor")) return false;
    const uint64_t width = native_legacy_surface_width(surface);
    const uint64_t height = native_legacy_surface_height(surface);
    bzero(image, sizeof(*image));
    if (!width || !height || width > kCheeseburgerScalerMaxDimension ||
        height > kCheeseburgerScalerMaxDimension) return false;
    image->width = (uint32_t)width;
    image->height = (uint32_t)height;
    image->format = native_legacy_surface_format(surface);
    image->bpp = native_legacy_surface_bpe(surface);
    image->elementWidth = native_legacy_surface_element_width(surface);
    image->elementHeight = native_legacy_surface_element_height(surface);
    image->planes = native_legacy_surface_planes(surface);
    image->stride = native_legacy_surface_stride(surface);
    image->memoryLength = (uint64_t)memory->getLength();
    image->memory = memory;
    return true;
}

static bool legacyScalerLayoutSupported(const CheeseburgerScalerImage &image) {
    return image.format == kCheeseburgerScalerFormatBGRA && image.bpp == 4 &&
        image.elementWidth == 1 && image.elementHeight == 1 && image.planes == 0;
}

static bool legacyScalerBoundsSupported(const CheeseburgerScalerImage &image) {
    if (!image.width || !image.height || image.width > kCheeseburgerScalerMaxDimension ||
        image.height > kCheeseburgerScalerMaxDimension) return false;
    const uint64_t rowBytes = (uint64_t)image.width * 4ULL;
    if (image.stride < rowBytes || image.stride > UINT64_MAX / image.height) return false;
    const uint64_t lastRow = (uint64_t)(image.height - 1U) * image.stride;
    return lastRow <= image.memoryLength && rowBytes <= image.memoryLength - lastRow;
}

static bool legacyScalerSample(const volatile void *base,
    const CheeseburgerScalerImage &image, CheeseburgerScalerSample *result) {
    if (!base || !result || !legacyScalerBoundsSupported(image)) return false;
    bzero(result, sizeof(*result));
    const uintptr_t start = (uintptr_t)base;
    if (start > UINTPTR_MAX - image.memoryLength) return false;
    uint64_t digest = UINT64_C(14695981039346656037);
    uint32_t nonblack = 0;
    for (uint32_t gy = 0; gy < NATIVE_LEGACY_SAMPLE_GRID; ++gy) {
        const uint32_t y = (uint32_t)(((uint64_t)gy * image.height) / NATIVE_LEGACY_SAMPLE_GRID);
        const volatile unsigned char *row = (const volatile unsigned char *)
            (start + (uint64_t)y * image.stride);
        for (uint32_t gx = 0; gx < NATIVE_LEGACY_SAMPLE_GRID; ++gx) {
            const uint32_t x = (uint32_t)(((uint64_t)gx * image.width) / NATIVE_LEGACY_SAMPLE_GRID);
            const volatile unsigned char *px = row + (uint64_t)x * 4ULL;
            const uint32_t value = (uint32_t)px[0] | ((uint32_t)px[1] << 8) |
                ((uint32_t)px[2] << 16) | ((uint32_t)px[3] << 24);
            if (value & 0x00ffffffU) ++nonblack;
            digest ^= value;
            digest *= UINT64_C(1099511628211);
        }
    }
    result->nonblack = nonblack;
    result->points = NATIVE_LEGACY_SAMPLE_GRID * NATIVE_LEGACY_SAMPLE_GRID;
    result->digest = digest;
    return true;
}

// The request carries a 16.16 source rectangle.  Convert its linear sample
// centres to an initial coordinate and a per-pixel step once per axis.  The
// prior implementation performed a 64-bit division for every destination
// pixel (and then four 64-bit bilinear blends), which held the CPU compositor
// well below 30 fps.
static uint64_t legacyScalerFirstCoordinate(uint64_t origin, uint64_t span,
    uint32_t count) {
    if (!count) return origin;
    const uint64_t center = origin + span / (2ULL * count);
    const uint64_t lo = origin;
    const uint64_t hi = span >= 65536ULL ? origin + span - 65536ULL : origin;
    uint64_t value = center >= 32768ULL ? center - 32768ULL : 0ULL;
    if (value < lo) value = lo;
    if (value > hi) value = hi;
    return value;
}

static uint64_t legacyScalerStep(uint64_t span, uint32_t count) {
    return count ? span / count : 0ULL;
}

static inline uint32_t legacyScalerLoad32(const uint8_t *p) {
    uint32_t value = 0;
    memcpy(&value, p, sizeof(value));
    return value;
}

static inline void legacyScalerStore32(uint8_t *p, uint32_t value) {
    memcpy(p, &value, sizeof(value));
}

static inline uint32_t legacyScalerBlendChannel(uint32_t a, uint32_t b,
    uint32_t c, uint32_t e, uint32_t inverseX, uint32_t xWeight,
    uint32_t inverseY, uint32_t yWeight) {
    const uint32_t top = a * inverseX + b * xWeight;
    const uint32_t bottom = c * inverseX + e * xWeight;
    return (top * inverseY + bottom * yWeight + 0x8000U) >> 16;
}

static inline uint32_t legacyScalerBlend32(uint32_t a, uint32_t b,
    uint32_t c, uint32_t e, uint32_t xWeight, uint32_t yWeight) {
    const uint32_t inverseX = 256U - xWeight;
    const uint32_t inverseY = 256U - yWeight;
    return legacyScalerBlendChannel(a & 0xffU, b & 0xffU, c & 0xffU, e & 0xffU,
                   inverseX, xWeight, inverseY, yWeight) |
        (legacyScalerBlendChannel((a >> 8) & 0xffU, (b >> 8) & 0xffU,
            (c >> 8) & 0xffU, (e >> 8) & 0xffU,
            inverseX, xWeight, inverseY, yWeight) << 8) |
        (legacyScalerBlendChannel((a >> 16) & 0xffU, (b >> 16) & 0xffU,
            (c >> 16) & 0xffU, (e >> 16) & 0xffU,
            inverseX, xWeight, inverseY, yWeight) << 16) |
        (legacyScalerBlendChannel((a >> 24) & 0xffU, (b >> 24) & 0xffU,
            (c >> 24) & 0xffU, (e >> 24) & 0xffU,
            inverseX, xWeight, inverseY, yWeight) << 24);
}

static void legacyScalerCopy(uint8_t *destination, const CheeseburgerScalerImage &dst,
    const uint8_t *source, const CheeseburgerScalerImage &src,
    const CheeseburgerScalerPlan &plan, uint64_t flags) {
    const bool aligned = ((plan.sx | plan.sy | plan.sw | plan.sh) & 0xffffULL) == 0;
    if (aligned && (plan.sw >> 16) == plan.dw && (plan.sh >> 16) == plan.dh) {
        const uint64_t sx = plan.sx >> 16;
        const uint64_t sy = plan.sy >> 16;
        if (sx <= src.width - plan.dw && sy <= src.height - plan.dh) {
            const uint32_t rowBytes = plan.dw * 4U;
            for (uint32_t y = 0; y < plan.dh; ++y) {
                const unsigned char *in = source + (sy + y) * src.stride + sx * 4ULL;
                unsigned char *out = destination + (uint64_t)(plan.dy + y) * dst.stride +
                    (uint64_t)plan.dx * 4ULL;
                memcpy(out, in, rowBytes);
            }
            return;
        }
    }

    const bool nearest = (flags & kCheeseburgerScalerFlagNearest) != 0;
    const uint64_t sourceXLo = plan.sx;
    const uint64_t sourceXHi = plan.sw >= 65536ULL ?
        plan.sx + plan.sw - 65536ULL : plan.sx;
    const uint64_t sourceYLo = plan.sy;
    const uint64_t sourceYHi = plan.sh >= 65536ULL ?
        plan.sy + plan.sh - 65536ULL : plan.sy;
    const uint64_t xStep = legacyScalerStep(plan.sw, plan.dw);
    const uint64_t yStep = legacyScalerStep(plan.sh, plan.dh);
    uint64_t fy = legacyScalerFirstCoordinate(plan.sy, plan.sh, plan.dh);

    for (uint32_t y = 0; y < plan.dh; ++y) {
        if (fy < sourceYLo) fy = sourceYLo;
        if (fy > sourceYHi) fy = sourceYHi;
        uint32_t y0 = (uint32_t)(fy >> 16);
        if (nearest) {
            y0 = (uint32_t)((fy + 32768ULL) >> 16);
            if (y0 >= src.height) y0 = src.height - 1U;
        }
        const uint32_t y1 = y0 + 1U < src.height ? y0 + 1U : y0;
        const uint32_t wy = nearest ? 0U : static_cast<uint32_t>((fy >> 8) & 0xffU);
        const uint8_t *row0 = source + (uint64_t)y0 * src.stride;
        const uint8_t *row1 = source + (uint64_t)y1 * src.stride;
        uint8_t *outRow = destination + (uint64_t)(plan.dy + y) * dst.stride +
            (uint64_t)plan.dx * 4ULL;
        uint64_t fx = legacyScalerFirstCoordinate(plan.sx, plan.sw, plan.dw);

        for (uint32_t x = 0; x < plan.dw; ++x) {
            if (fx < sourceXLo) fx = sourceXLo;
            if (fx > sourceXHi) fx = sourceXHi;
            uint32_t x0 = (uint32_t)(fx >> 16);
            if (nearest) {
                x0 = (uint32_t)((fx + 32768ULL) >> 16);
                if (x0 >= src.width) x0 = src.width - 1U;
                legacyScalerStore32(outRow + (uint64_t)x * 4ULL,
                    legacyScalerLoad32(row0 + (uint64_t)x0 * 4ULL));
            } else {
                const uint32_t x1 = x0 + 1U < src.width ? x0 + 1U : x0;
                const uint32_t wx = static_cast<uint32_t>((fx >> 8) & 0xffU);
                const uint32_t a = legacyScalerLoad32(row0 + (uint64_t)x0 * 4ULL);
                const uint32_t b = legacyScalerLoad32(row0 + (uint64_t)x1 * 4ULL);
                const uint32_t c = legacyScalerLoad32(row1 + (uint64_t)x0 * 4ULL);
                const uint32_t e = legacyScalerLoad32(row1 + (uint64_t)x1 * 4ULL);
                legacyScalerStore32(outRow + (uint64_t)x * 4ULL,
                    legacyScalerBlend32(a, b, c, e, wx, wy));
            }
            fx += xStep;
        }
        fy += yStep;
    }
}

static void legacyScalerNoteFirstNonblack(volatile uint64_t *slot) {
    uint64_t zero = 0;
    (void)__atomic_compare_exchange_n(slot, &zero, mach_absolute_time(), false,
        __ATOMIC_RELEASE, __ATOMIC_RELAXED);
}

static void legacyScalerLog(uint32_t sequence, const uint8_t *request,
    const CheeseburgerScalerImage *src, const CheeseburgerScalerImage *dst,
    IOReturn status, uint64_t callback, mach_port_t notifyPort) {
    static uint32_t failureLogs = 0;
    if (!request) return;
    if (sequence > 6U) {
        if (status == kIOReturnSuccess) return;
        if (__atomic_add_fetch(&failureLogs, 1, __ATOMIC_RELAXED) > 8U) return;
    }
    const uint32_t srcId = legacyScalerU32(request);
    const uint32_t dstId = legacyScalerU32(request + 4);
    const uint64_t flags = legacyScalerU64(request + 0x20);
    const uint64_t sx = legacyScalerU64(request + 0x28);
    const uint64_t sy = legacyScalerU64(request + 0x30);
    const uint64_t sw = legacyScalerU64(request + 0x38);
    const uint64_t sh = legacyScalerU64(request + 0x40);
    const uint32_t dx = legacyScalerU32(request + 0x58);
    const uint32_t dy = legacyScalerU32(request + 0x5c);
    const uint32_t dw = legacyScalerU32(request + 0x60);
    const uint32_t dh = legacyScalerU32(request + 0x64);
    IOLog("CB-SCALER seq=%u pid=%u flags=%llx cb=%llx port=%llx ids=%u/%u "
          "rect=%llx,%llx,%llx,%llx>%u,%u,%u,%u "
          "src=%ux%u/%x/%u/%u/%u/%u/%llu/%llu dst=%ux%u/%x/%u/%u/%u/%u/%llu/%llu status=%x\n",
        sequence, (uint32_t)proc_selfpid(), (unsigned long long)flags,
        (unsigned long long)callback, (unsigned long long)(uintptr_t)notifyPort, srcId, dstId,
        (unsigned long long)sx, (unsigned long long)sy, (unsigned long long)sw,
        (unsigned long long)sh, dx, dy, dw, dh,
        src ? src->width : 0U, src ? src->height : 0U, src ? src->format : 0U,
        src ? src->bpp : 0U, src ? src->elementWidth : 0U, src ? src->elementHeight : 0U,
        src ? src->planes : 0U, (unsigned long long)(src ? src->stride : 0ULL),
        (unsigned long long)(src ? src->memoryLength : 0ULL),
        dst ? dst->width : 0U, dst ? dst->height : 0U, dst ? dst->format : 0U,
        dst ? dst->bpp : 0U, dst ? dst->elementWidth : 0U, dst ? dst->elementHeight : 0U,
        dst ? dst->planes : 0U, (unsigned long long)(dst ? dst->stride : 0ULL),
        (unsigned long long)(dst ? dst->memoryLength : 0ULL), (unsigned)status);
}

class CheeseburgerScalerClient : public IOUserClient {
    OSDeclareDefaultStructors(CheeseburgerScalerClient)
    IOLock *stateLock;
    task_t ownerTask;
    mach_port_t notifyPort;
    bool connectionClosed;
    uint64_t completed;
    IOReturn transformRequest(const uint8_t *request, size_t size);
public:
    bool initWithTask(task_t task, void *security, UInt32 type,
        OSDictionary *properties) override;
    IOReturn clientClose() override;
    void stop(IOService *provider) override;
    void free() override;
    IOReturn registerNotificationPort(mach_port_t port, UInt32 type,
        io_user_reference_t refCon) override;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *arguments,
        IOExternalMethodDispatch *dispatch = NULL, OSObject *target = NULL,
        void *reference = NULL) override;
};
OSDefineMetaClassAndStructors(CheeseburgerScalerClient, IOUserClient)

class CheeseburgerSoftwareScaler : public AppleM2ScalerCSCDriver {
    OSDeclareDefaultStructors(CheeseburgerSoftwareScaler)
public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOReturn newUserClient(task_t task, void *security, UInt32 type,
        OSDictionary *properties, IOUserClient **client) override;
};
OSDefineMetaClassAndStructors(CheeseburgerSoftwareScaler, AppleM2ScalerCSCDriver)

static IOService *legacyScalerSurfaceRoot;

class CheeseburgerScalerLock {
    IOLock *lock;
public:
    explicit CheeseburgerScalerLock(IOLock *value) : lock(value) {
        if (lock) IOLockLock(lock);
    }
    ~CheeseburgerScalerLock() {
        if (lock) IOLockUnlock(lock);
    }
};

bool CheeseburgerSoftwareScaler::start(IOService *provider) {
    native_legacy_scaler_start_result = 0;
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("offline-scaler-cpu", &enabled, sizeof(enabled)) || enabled != 1U) {
        native_legacy_scaler_start_result = 0;
        return false;
    }
    if (!provider || !IOService::start(provider)) {
        native_legacy_scaler_start_result = -2;
        return false;
    }
    OSDictionary *matching = IOService::nameMatching("IOCoreSurfaceRoot");
    IOService *root = matching ? IOService::waitForMatchingService(matching, 1000000000ULL) : nullptr;
    OSSafeReleaseNULL(matching);
    if (!root) {
        native_legacy_scaler_start_result = -3;
        IOService::stop(provider);
        return false;
    }
    OSSafeReleaseNULL(legacyScalerSurfaceRoot);
    legacyScalerSurfaceRoot = root;

    OSDictionary *caps = OSDictionary::withCapacity(8);
    if (!caps) {
        native_legacy_scaler_start_result = -4;
        IOService::stop(provider);
        return false;
    }
    static const struct {
        const char *key;
        uint64_t value;
    } capabilityFields[] = {
        {"IOSurfaceAcceleratorCapabilitiesMinSourceWidth", 1ULL},
        {"IOSurfaceAcceleratorCapabilitiesMinSourceHeight", 1ULL},
        {"IOSurfaceAcceleratorCapabilitiesMaxSourceWidth", kCheeseburgerScalerMaxDimension},
        {"IOSurfaceAcceleratorCapabilitiesMaxSourceHeight", kCheeseburgerScalerMaxDimension},
        {"IOSurfaceAcceleratorCapabilitiesMinDestWidth", 1ULL},
        {"IOSurfaceAcceleratorCapabilitiesMinDestHeight", 1ULL},
        {"IOSurfaceAcceleratorCapabilitiesMaxDestWidth", kCheeseburgerScalerMaxDimension},
        {"IOSurfaceAcceleratorCapabilitiesMaxDestHeight", kCheeseburgerScalerMaxDimension},
    };
    bool capsOk = true;
    for (unsigned i = 0; i < sizeof(capabilityFields) / sizeof(capabilityFields[0]); ++i) {
        OSNumber *number = OSNumber::withNumber(capabilityFields[i].value, 64);
        if (!number) { capsOk = false; break; }
        capsOk = caps->setObject(capabilityFields[i].key, number) && capsOk;
        number->release();
    }
    if (capsOk) capsOk = setProperty("IOSurfaceAcceleratorCapabilitiesDict", caps);
    caps->release();
    if (!capsOk) {
        native_legacy_scaler_start_result = -5;
        OSSafeReleaseNULL(legacyScalerSurfaceRoot);
        IOService::stop(provider);
        return false;
    }
    setName("AppleM2ScalerCSCDriver");
    setProperty("IOUserClientClass", "CheeseburgerScalerClient");
    /* The original sandbox profile names no IOSurfaceAccelerator user-client
     * class on this port.  Grant only the render server here; per-surface
     * ownership is still enforced by IOSurfaceRoot::lookupSurface(task). */
    setProperty("NativeSandboxGrantProcess", "backboardd");
    registerService();
    native_legacy_scaler_start_result = 1;
    IOLog("CB-SCALER started CPU BGRA8 service\n");
    return true;
}

void CheeseburgerSoftwareScaler::stop(IOService *provider) {
    OSSafeReleaseNULL(legacyScalerSurfaceRoot);
    IOService::stop(provider);
}

IOReturn CheeseburgerSoftwareScaler::newUserClient(task_t task, void *security,
    UInt32 type, OSDictionary *properties, IOUserClient **client) {
    if (!client) return kIOReturnBadArgument;
    *client = nullptr;
    __atomic_add_fetch(&native_legacy_scaler_open_calls, 1, __ATOMIC_RELAXED);
    if (type != 0 || isInactive()) return kIOReturnUnsupported;
    CheeseburgerScalerClient *connection = new CheeseburgerScalerClient;
    if (!connection) return kIOReturnNoMemory;
    if (!connection->initWithTask(task, security, type, properties) ||
        !connection->attach(this)) {
        connection->release();
        return kIOReturnError;
    }
    if (!connection->start(this)) {
        connection->detach(this);
        connection->release();
        return kIOReturnError;
    }
    *client = connection;
    __atomic_add_fetch(&native_legacy_scaler_open_ok, 1, __ATOMIC_RELAXED);
    return kIOReturnSuccess;
}

bool CheeseburgerScalerClient::initWithTask(task_t task, void *security, UInt32 type,
    OSDictionary *properties) {
    stateLock = IOLockAlloc();
    ownerTask = task;
    notifyPort = MACH_PORT_NULL;
    connectionClosed = true;
    completed = 0;
    if (!stateLock) return false;
    if (!IOUserClient::initWithTask(task, security, type, properties)) {
        IOLockFree(stateLock);
        stateLock = nullptr;
        return false;
    }
    connectionClosed = false;
    return true;
}

void CheeseburgerScalerClient::stop(IOService *provider) {
    if (stateLock) {
        CheeseburgerScalerLock guard(stateLock);
        connectionClosed = true;
        if (notifyPort != MACH_PORT_NULL) {
            const mach_port_t old = notifyPort;
            notifyPort = MACH_PORT_NULL;
            (void)releaseNotificationPort(old);
        }
    }
    IOUserClient::stop(provider);
}

IOReturn CheeseburgerScalerClient::clientClose() {
    if (stateLock) {
        CheeseburgerScalerLock guard(stateLock);
        connectionClosed = true;
        if (notifyPort != MACH_PORT_NULL) {
            const mach_port_t old = notifyPort;
            notifyPort = MACH_PORT_NULL;
            (void)releaseNotificationPort(old);
        }
    }
    terminate();
    return kIOReturnSuccess;
}

void CheeseburgerScalerClient::free() {
    if (stateLock) {
        if (notifyPort != MACH_PORT_NULL) {
            (void)releaseNotificationPort(notifyPort);
            notifyPort = MACH_PORT_NULL;
        }
        IOLockFree(stateLock);
        stateLock = nullptr;
    }
    IOUserClient::free();
}

IOReturn CheeseburgerScalerClient::registerNotificationPort(mach_port_t port, UInt32 type,
    io_user_reference_t refCon) {
    if (!stateLock) return kIOReturnNotReady;
    CheeseburgerScalerLock guard(stateLock);
    __atomic_add_fetch(&native_legacy_scaler_port_calls, 1, __ATOMIC_RELAXED);
    if (connectionClosed || isInactive()) return kIOReturnNoDevice;
    if (type != 0 || refCon != 0) return kIOReturnBadArgument;
    const mach_port_t old = notifyPort;
    notifyPort = port;
    if (old != MACH_PORT_NULL) (void)releaseNotificationPort(old);
    __atomic_add_fetch(&native_legacy_scaler_port_ok, 1, __ATOMIC_RELAXED);
    return kIOReturnSuccess;
}

IOReturn CheeseburgerScalerClient::externalMethod(uint32_t selector,
    IOExternalMethodArguments *arguments, IOExternalMethodDispatch *, OSObject *, void *) {
    if (!stateLock) return kIOReturnNotReady;
    CheeseburgerScalerLock guard(stateLock);
    if (connectionClosed || isInactive()) return kIOReturnNoDevice;
    if (!arguments) return kIOReturnBadArgument;
    __atomic_store_n(&native_legacy_scaler_last_selector, selector, __ATOMIC_RELAXED);
    if (ownerTask != current_task()) return kIOReturnNotPermitted;
    if (selector == 5U) {
        if (arguments->scalarInputCount || arguments->structureInputDescriptor ||
            arguments->structureInput || arguments->structureInputSize ||
            arguments->structureOutputSize || arguments->structureOutputDescriptor ||
            arguments->asyncReferenceCount || !arguments->scalarOutput ||
            arguments->scalarOutputCount != 1U) {
            return kIOReturnBadArgument;
        }
        arguments->scalarOutput[0] = 0;
        return kIOReturnSuccess;
    }
    if (arguments->scalarInputCount || arguments->scalarOutputCount ||
        arguments->structureOutputSize || arguments->structureOutputDescriptor ||
        arguments->asyncReferenceCount) {
        return kIOReturnBadArgument;
    }
    if (selector == 2U) {
        if (arguments->structureInputDescriptor || arguments->structureInputSize) {
            return kIOReturnBadArgument;
        }
        return kIOReturnSuccess;
    }
    if (selector != 1U) return kIOReturnUnsupported;
    if (arguments->structureInputDescriptor || !arguments->structureInput ||
        arguments->structureInputSize != kCheeseburgerScalerRequestBytes) {
        return kIOReturnBadArgument;
    }
    return transformRequest((const uint8_t *)arguments->structureInput,
        arguments->structureInputSize);
}

IOReturn CheeseburgerScalerClient::transformRequest(const uint8_t *request, size_t size) {
    const uint32_t sequence = __atomic_add_fetch(&native_legacy_scaler_xform_calls, 1,
        __ATOMIC_RELAXED);
    IOReturn status = kIOReturnBadArgument;
    CheeseburgerScalerImage srcImage = {};
    CheeseburgerScalerImage dstImage = {};
    OSObject *srcSurface = nullptr;
    OSObject *dstSurface = nullptr;
    IOMemoryMap *srcMap = nullptr;
    IOMemoryMap *dstMap = nullptr;
    bool srcPrepared = false;
    bool dstPrepared = false;
    uint64_t callback = 0, refcon = 0, argument = 0, flags = 0;
    CheeseburgerScalerPlan plan = {};
    bool callbackNeeded = false;
    bool portMissing = false;
    bool copied = false;
    mach_port_t deliveryPort = notifyPort;
    __atomic_store_n(&native_legacy_scaler_stage, 1, __ATOMIC_RELAXED);
    do {
    if (!request || size != kCheeseburgerScalerRequestBytes) break;
    const uint32_t srcId = legacyScalerU32(request);
    const uint32_t dstId = legacyScalerU32(request + 4);
    callback = legacyScalerU64(request + 8);
    refcon = legacyScalerU64(request + 16);
    argument = legacyScalerU64(request + 24);
    flags = legacyScalerU64(request + 32);
    __atomic_store_n(&native_legacy_scaler_src_id, srcId, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_id, dstId, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_last_flags, flags, __ATOMIC_RELAXED);
    if (!srcId || !dstId || srcId == dstId) break;
    if ((flags & ~(uint64_t)kCheeseburgerScalerFlagSupported) != 0ULL) {
        status = kIOReturnUnsupported;
        break;
    }
    callbackNeeded = callback != 0ULL &&
        (flags & kCheeseburgerScalerFlagSkipAsyncCallback) == 0ULL;
    if (callbackNeeded) {
        __atomic_add_fetch(&native_legacy_scaler_callback_needed, 1, __ATOMIC_RELAXED);
        if (deliveryPort == MACH_PORT_NULL) {
            const uintptr_t wakePort = __atomic_load_n(&legacyFrameInfoWakePort,
                __ATOMIC_ACQUIRE);
            const uintptr_t wakeTask = __atomic_load_n(&legacyFrameInfoWakeTask,
                __ATOMIC_ACQUIRE);
            if (wakePort && wakeTask == (uintptr_t)ownerTask) {
                deliveryPort = (mach_port_t)wakePort;
                static uint32_t borrowLogs = 0;
                if (__atomic_add_fetch(&borrowLogs, 1, __ATOMIC_RELAXED) == 1U) {
                    IOLog("CB-SCALER-PORT-BORROW owner_task=%llx wake_task=%llx port=%llx\n",
                        (unsigned long long)(uintptr_t)ownerTask,
                        (unsigned long long)wakeTask,
                        (unsigned long long)wakePort);
                }
            }
        }
        if (deliveryPort == MACH_PORT_NULL) {
            portMissing = true;
            static uint32_t portMissingLogs = 0;
            if (__atomic_add_fetch(&portMissingLogs, 1, __ATOMIC_RELAXED) == 1U) {
                uintptr_t bt[10] = {};
                struct backtrace_user_info info = BTUINFO_INIT;
                const unsigned frames = backtrace_user(bt, 10, NULL, &info);
                uint32_t slide = 0;
                uint64_t base = 0;
                cb_vm_shared_region_get_slide_info(current_task(), &slide, &base);
                IOLog("CB-SCALER-NOPORT-BT tid=%llu tick=%llu slide=%x err=%d n=%u: "
                      "%llx %llx %llx %llx %llx %llx %llx %llx\n",
                    (unsigned long long)thread_tid(current_thread()),
                    (unsigned long long)mach_absolute_time(), slide, info.btui_error, frames,
                    (unsigned long long)bt[0], (unsigned long long)bt[1],
                    (unsigned long long)bt[2], (unsigned long long)bt[3],
                    (unsigned long long)bt[4], (unsigned long long)bt[5],
                    (unsigned long long)bt[6], (unsigned long long)bt[7]);
            }
        }
    }
    __atomic_store_n(&native_legacy_scaler_stage, 2, __ATOMIC_RELAXED);
    if (!legacyScalerSurfaceRoot || !ownerTask) {
        status = kIOReturnNotReady;
        break;
    }
    srcSurface = (OSObject *)cheeseburger_iosurface_lookup(legacyScalerSurfaceRoot, srcId, ownerTask);
    if (!srcSurface) {
        __atomic_add_fetch(&native_legacy_scaler_lookup_fail, 1, __ATOMIC_RELAXED);
        status = kIOReturnNotFound;
        break;
    }
    __atomic_add_fetch(&native_legacy_scaler_lookup_ok, 1, __ATOMIC_RELAXED);
    dstSurface = (OSObject *)cheeseburger_iosurface_lookup(legacyScalerSurfaceRoot, dstId, ownerTask);
    if (!dstSurface) {
        __atomic_add_fetch(&native_legacy_scaler_lookup_fail, 1, __ATOMIC_RELAXED);
        status = kIOReturnNotFound;
        break;
    }
    __atomic_add_fetch(&native_legacy_scaler_lookup_ok, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_stage, 3, __ATOMIC_RELAXED);
    if (!legacyScalerDescribe(srcSurface, &srcImage) ||
        !legacyScalerDescribe(dstSurface, &dstImage)) {
        status = kIOReturnBadArgument;
        break;
    }
    __atomic_store_n(&native_legacy_scaler_src_w, srcImage.width, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_h, srcImage.height, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_w, dstImage.width, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_h, dstImage.height, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_stride, srcImage.stride, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_stride, dstImage.stride, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_len, srcImage.memoryLength, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_len, dstImage.memoryLength, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_format, srcImage.format, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_format, dstImage.format, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_bpp, srcImage.bpp, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_bpp, dstImage.bpp, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_ew, srcImage.elementWidth, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_eh, srcImage.elementHeight, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_ew, dstImage.elementWidth, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_eh, dstImage.elementHeight, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_planes, srcImage.planes, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_planes, dstImage.planes, __ATOMIC_RELAXED);
    if (!legacyScalerLayoutSupported(srcImage) || !legacyScalerLayoutSupported(dstImage)) {
        status = kIOReturnUnsupported;
        break;
    }
    if (!legacyScalerBoundsSupported(srcImage) || !legacyScalerBoundsSupported(dstImage)) {
        status = kIOReturnBadArgument;
        break;
    }
    if (srcImage.memory == dstImage.memory) {
        status = kIOReturnBadArgument;
        break;
    }
    plan.sx = legacyScalerU64(request + 0x28);
    plan.sy = legacyScalerU64(request + 0x30);
    plan.sw = legacyScalerU64(request + 0x38);
    plan.sh = legacyScalerU64(request + 0x40);
    plan.dx = legacyScalerU32(request + 0x58);
    plan.dy = legacyScalerU32(request + 0x5c);
    plan.dw = legacyScalerU32(request + 0x60);
    plan.dh = legacyScalerU32(request + 0x64);
    if ((plan.sx | plan.sy | plan.sw | plan.sh) == 0ULL) {
        plan.sx = 0ULL;
        plan.sy = 0ULL;
        plan.sw = (uint64_t)srcImage.width << 16;
        plan.sh = (uint64_t)srcImage.height << 16;
    }
    if ((plan.dx | plan.dy | plan.dw | plan.dh) == 0U) {
        plan.dx = 0U;
        plan.dy = 0U;
        plan.dw = dstImage.width;
        plan.dh = dstImage.height;
    }
    __atomic_store_n(&native_legacy_scaler_sx, plan.sx, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_sy, plan.sy, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_sw, plan.sw, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_sh, plan.sh, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dx, plan.dx, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dy, plan.dy, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dw, plan.dw, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dh, plan.dh, __ATOMIC_RELAXED);
    const uint64_t sxMax = (uint64_t)srcImage.width << 16;
    const uint64_t syMax = (uint64_t)srcImage.height << 16;
    if (!plan.sw || !plan.sh || plan.sx >= sxMax || plan.sy >= syMax ||
        plan.sw > sxMax - plan.sx || plan.sh > syMax - plan.sy) {
        status = kIOReturnBadArgument;
        break;
    }
    if (!plan.dw || !plan.dh || plan.dx >= dstImage.width || plan.dy >= dstImage.height ||
        plan.dw > dstImage.width - plan.dx || plan.dh > dstImage.height - plan.dy) {
        status = kIOReturnBadArgument;
        break;
    }
    __atomic_store_n(&native_legacy_scaler_stage, 4, __ATOMIC_RELAXED);
    IOReturn prep = srcImage.memory->prepare(kIODirectionIn);
    if (prep != kIOReturnSuccess) { status = prep; break; }
    srcPrepared = true;
    prep = dstImage.memory->prepare(kIODirectionOut);
    if (prep != kIOReturnSuccess) { status = prep; break; }
    dstPrepared = true;
    __atomic_store_n(&native_legacy_scaler_stage, 5, __ATOMIC_RELAXED);
    srcMap = srcImage.memory->map(kIOMapAnywhere | kIOMapReadOnly | kIOMapCopybackCache);
    dstMap = dstImage.memory->map(kIOMapAnywhere | kIOMapCopybackCache);
    if (!srcMap || !dstMap || !srcMap->getVirtualAddress() || !dstMap->getVirtualAddress() ||
        srcMap->getLength() < srcImage.memoryLength ||
        dstMap->getLength() < dstImage.memoryLength) {
        status = kIOReturnVMError;
        break;
    }
    const uintptr_t srcVa = (uintptr_t)srcMap->getVirtualAddress();
    const uintptr_t dstVa = (uintptr_t)dstMap->getVirtualAddress();
    if (srcVa > UINTPTR_MAX - srcImage.memoryLength ||
        dstVa > UINTPTR_MAX - dstImage.memoryLength ||
        !(srcVa + srcImage.memoryLength <= dstVa ||
          dstVa + dstImage.memoryLength <= srcVa)) {
        status = kIOReturnBadArgument;
        break;
    }
    __atomic_store_n(&native_legacy_scaler_stage, 6, __ATOMIC_RELAXED);
    CheeseburgerScalerSample srcSample = {};
    CheeseburgerScalerSample dstSample = {};
    (void)legacyScalerSample((const volatile void *)(uintptr_t)srcVa, srcImage, &srcSample);
    legacyScalerCopy((uint8_t *)(uintptr_t)dstVa, dstImage,
        (const uint8_t *)(uintptr_t)srcVa, srcImage, plan, flags);
    __asm__ volatile("dsb sy" ::: "memory");
    OSMemoryBarrier();
    (void)legacyScalerSample((const volatile void *)(uintptr_t)dstVa, dstImage, &dstSample);
    __atomic_store_n(&native_legacy_scaler_src_nonblack, srcSample.nonblack, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_nonblack, dstSample.nonblack, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_src_hash, srcSample.digest, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_dst_hash, dstSample.digest, __ATOMIC_RELAXED);
    if (srcSample.nonblack) legacyScalerNoteFirstNonblack(&native_legacy_scaler_src_first_tick);
    if (dstSample.nonblack) legacyScalerNoteFirstNonblack(&native_legacy_scaler_dst_first_tick);
    copied = true;
    __atomic_add_fetch(&native_legacy_scaler_copy_ok, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&native_legacy_scaler_copy_bytes,
        (uint64_t)plan.dw * plan.dh * 4ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_stage, 7, __ATOMIC_RELAXED);
    status = kIOReturnSuccess;
    } while (0);
    if (dstMap) OSSafeReleaseNULL(dstMap);
    if (srcMap) OSSafeReleaseNULL(srcMap);
    if (dstPrepared) dstImage.memory->complete(kIODirectionOut);
    if (srcPrepared) srcImage.memory->complete(kIODirectionIn);
    if (dstSurface) OSSafeReleaseNULL(dstSurface);
    if (srcSurface) OSSafeReleaseNULL(srcSurface);
    if (status == kIOReturnSuccess && callbackNeeded) {
        if (portMissing) {
            /* The board CPU copy is real; no completion can be delivered to
             * the caller because QuartzCore did not register a notification
             * port on this lazy accelerator instance.  Report that truth. */
            status = kIOReturnNotReady;
        } else {
        OSAsyncReference64 asyncReference = {};
        setAsyncReference64(asyncReference, deliveryPort, (mach_vm_address_t)callback,
            (io_user_reference_t)refcon, ownerTask);
        io_user_reference_t resultArgument = (io_user_reference_t)argument;
        const IOReturn sent = nativeLegacySendAsyncResult(asyncReference, kIOReturnSuccess,
            &resultArgument, 1, kIOUserNotifyOptionCanDrop);
        __atomic_add_fetch(&native_legacy_scaler_callback_sent, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&native_legacy_scaler_callback_last, (int)sent, __ATOMIC_RELAXED);
        if (sent == kIOReturnSuccess) {
            __atomic_add_fetch(&native_legacy_scaler_callback_ok, 1, __ATOMIC_RELAXED);
        } else {
            status = sent;
        }
        }
    }
    if (status == kIOReturnSuccess) {
        __atomic_add_fetch(&native_legacy_scaler_xform_ok, 1, __ATOMIC_RELAXED);
        completed += 1ULL;
    } else {
        __atomic_add_fetch(&native_legacy_scaler_xform_fail, 1, __ATOMIC_RELAXED);
        if (!copied) __atomic_add_fetch(&native_legacy_scaler_copy_fail, 1, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&native_legacy_scaler_last_status, (int)status, __ATOMIC_RELAXED);
    __atomic_store_n(&native_legacy_scaler_stage, status == kIOReturnSuccess ? 8U : 9U,
        __ATOMIC_RELAXED);
    legacyScalerLog(sequence, request, &srcImage, &dstImage, status, callback,
        deliveryPort);
    return status;
}

extern "C" int native_legacy_scaler_start(IOService *provider) {
    CheeseburgerSoftwareScaler *service = new CheeseburgerSoftwareScaler;
    if (!service) {
        native_legacy_scaler_start_result = -6;
        return 0;
    }
    if (!service->init() || !service->attach(provider)) {
        native_legacy_scaler_start_result = -7;
        service->release();
        return 0;
    }
    if (!service->start(provider)) {
        service->detach(provider);
        service->release();
        return 0;
    }
    service->release();
    return 1;
}
