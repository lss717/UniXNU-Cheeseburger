// SPDX-License-Identifier: MIT
#ifndef ADRENO_A5XX_V2_H
#define ADRENO_A5XX_V2_H

#include <array>
#include <cstddef>
#include <cstdint>

#include "AdrenoA5xxHost.h"

namespace adreno_a5xx_host::v2 {

inline constexpr uint32_t kMaxTargetBytes = 256u * 256u * 4u;
inline constexpr uint32_t kTargetAlignment = 64u;
inline constexpr uint32_t kGuardBytes = 0x1000u;
inline constexpr uint32_t kBlitOffset = 0x700000u;
inline constexpr uint32_t kMarkerOffset = 0x800000u;
inline constexpr uint32_t kBlitRangeBytes = 16u;
inline constexpr uint32_t kMarkerRangeBytes = 16u;
inline constexpr uint32_t kClearControlFastClear = 0xF2u;

// Mesa 25.0.7: CP_EVENT_WRITE is packet opcode 0x46; the 4-dword payload
// carries flags, low/high address and value.  BLIT (event 30) and
// CACHE_FLUSH_TS (event 4) are documented in adreno_pm4.xml.  The host
// golden completion vector deliberately adds IRQ and a fence value to the
// CACHE_FLUSH_TS packet; that is a host-model convention and is NOT the
// exact packet emitted by Mesa's fd5_event_write().  See the V2 report.
inline constexpr uint32_t kCpEventWriteOpcode = 0x46u;
inline constexpr uint32_t kMesaBlitEvent = 30u;
inline constexpr uint32_t kMesaCacheFlushTsEvent = 4u;
inline constexpr uint32_t kHostGoldenCacheFlushFlags = 0x80000004u;
inline constexpr uint32_t kMesaFd5CacheFlushFlags = 4u;

enum class PixelFormat : uint8_t {
    Rgba8 = 0,
    Bgra8 = 1,
};

enum class ClearCase : uint8_t {
    Canonical256Rgba8 = 0,
    NonCompact63x37Bgra8 = 1,
};

struct FramebufferSpec {
    uint32_t width = 0u;
    uint32_t height = 0u;
    uint32_t pitch = 0u;
    uint32_t active_row_bytes = 0u;
    uint32_t row_tail_bytes = 0u;
    uint32_t size = 0u;
    PixelFormat format = PixelFormat::Rgba8;
    uint8_t sentinel = 0xA5u;
};

struct Range {
    uint64_t first = 0u;
    uint64_t last = 0u;
    uint32_t alignment = 1u;
    bool writable = false;

    uint64_t size_bytes() const { return last >= first ? last - first + 1u : 0u; }
};

struct ResourceLayout {
    Range target_window{};
    Range target_guard_before{};
    Range target_data{};
    Range target_guard_after{};
    Range blit_window{};
    Range blit_data{};
    Range marker_window{};
    Range marker_data{};
};

struct CaseInfo {
    FramebufferSpec spec{};
    ResourceLayout layout{};
    uint64_t base = 0u;
    uint32_t clear_color_dword = 0u;
    uint32_t fence_sequence = 0u;
};

struct DecodedStream {
    uint64_t target_iova = 0u;
    uint64_t target_size = 0u;
    uint32_t pitch = 0u;
    uint32_t width = 0u;
    uint32_t height = 0u;
    PixelFormat pixel_format = PixelFormat::Rgba8;
    uint32_t render_control = 0u;
    uint32_t clear_control_at_blit = 0u;
    uint32_t clear_control_final = 0u;
    uint32_t clear_color_dword = 0u;
    uint64_t blit_address = 0u;
    uint64_t fence_address = 0u;
    uint32_t fence_value = 0u;
    uint32_t fence_flags = 0u;
    uint32_t blit_event_count = 0u;
    uint32_t fence_event_count = 0u;
    uint32_t packet_count = 0u;
};

struct Framebuffer {
    std::array<uint8_t, kMaxTargetBytes> bytes{};
    size_t size = 0u;
};

CaseInfo case_info(ClearCase clear_case);
Status validate_layout(const ResourceLayout &layout);
Status encode_clear(ClearCase clear_case, V2CommandBuffer &out);
Status decode_clear(const V2CommandBuffer &buffer, DecodedStream &out);
Status init_sentinel(ClearCase clear_case, Framebuffer &frame);
Status cpu_reference_clear(ClearCase clear_case, Framebuffer &frame);
Status apply_decoded_clear(const DecodedStream &decoded, ClearCase clear_case,
                           Framebuffer &frame);
bool tail_sentinels_intact(const Framebuffer &frame, ClearCase clear_case);

}  // namespace adreno_a5xx_host::v2

#endif