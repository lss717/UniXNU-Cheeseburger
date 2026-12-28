// SPDX-License-Identifier: MIT
#include "AdrenoA5xxV2.h"

#include <cstring>

namespace adreno_a5xx_host::v2 {
namespace {

constexpr uint32_t kRegGrasClVportXoffset0 = 0xE010u;
constexpr uint32_t kRegGrasScCntl = 0xE0A0u;
constexpr uint32_t kRegGrasScScreenScissorCntl = 0xE0A4u;
constexpr uint32_t kRegGrasScScreenScissorTl0 = 0xE0AAu;
constexpr uint32_t kRegGrasScScreenScissorBr0 = 0xE0ABu;
constexpr uint32_t kRegGrasScViewportScissorTl0 = 0xE0CAu;
constexpr uint32_t kRegGrasScViewportScissorBr0 = 0xE0CBu;
constexpr uint32_t kRegGrasScWindowScissorTl = 0xE0EAu;
constexpr uint32_t kRegGrasScWindowScissorBr = 0xE0EBu;
constexpr uint32_t kRegRbCntl = 0xE140u;
constexpr uint32_t kRegRbRenderCntl = 0xE141u;
constexpr uint32_t kRegRbMrtBufInfo0 = 0xE152u;
constexpr uint32_t kRegRbMrtPitch0 = 0xE153u;
constexpr uint32_t kRegRbMrtArrayPitch0 = 0xE154u;
constexpr uint32_t kRegRbMrtBaseLo0 = 0xE155u;
constexpr uint32_t kRegRbMrtBaseHi0 = 0xE156u;
constexpr uint32_t kRegRbBlitCntl = 0xE210u;
constexpr uint32_t kRegRbResolveCntl1 = 0xE211u;
constexpr uint32_t kRegRbClearColorDw0 = 0xE218u;
constexpr uint32_t kRegRbClearCntl = 0xE21Cu;

constexpr uint32_t kRb5R8g8b8a8Unorm = 48u;
constexpr uint32_t kTile5Linear = 0u;
constexpr uint32_t kSwapWzyx = 0u;
constexpr uint32_t kSwapWxyz = 1u;
constexpr uint32_t kRbCntlBypass = 0x00020000u;
constexpr uint32_t kGrasScCntlDefault = 0x00000008u;

bool is_power_of_two(uint32_t value)
{
    return value != 0u && (value & (value - 1u)) == 0u;
}

bool valid_range(const Range &range)
{
    return range.first <= range.last;
}

bool contains(const Range &outer, const Range &inner)
{
    return valid_range(outer) && valid_range(inner) &&
           outer.first <= inner.first && inner.last <= outer.last;
}

bool adjacent(const Range &left, const Range &right)
{
    return valid_range(left) && valid_range(right) && left.last != UINT64_MAX &&
           left.last + 1u == right.first;
}

bool overlaps(const Range &left, const Range &right)
{
    return valid_range(left) && valid_range(right) &&
           left.first <= right.last && right.first <= left.last;
}

uint32_t float_bits(float value)
{
    uint32_t bits = 0u;
    std::memcpy(&bits, &value, sizeof(bits));
    return bits;
}

Status append_event(V2CommandBuffer &out, uint32_t flags, uint64_t address,
                    uint32_t value)
{
    uint32_t header = 0u;
    if (AdrenoPM4Type7(kCpEventWriteOpcode, 4u, &header) != AdrenoPM4Success ||
        out.count > out.kCapacity || 5u > out.kCapacity - out.count)
        return Status::Capacity;
    out.words[out.count++] = header;
    out.words[out.count++] = flags;
    out.words[out.count++] = static_cast<uint32_t>(address);
    out.words[out.count++] = static_cast<uint32_t>(address >> 32);
    out.words[out.count++] = value;
    return Status::Ok;
}

struct RegisterMap {
    std::array<uint32_t, 64> regs{};
    std::array<uint32_t, 64> values{};
    size_t count = 0u;

    void set(uint32_t reg, uint32_t value)
    {
        for (size_t i = 0u; i < count; ++i) {
            if (regs[i] == reg) {
                values[i] = value;
                return;
            }
        }
        if (count < regs.size()) {
            regs[count] = reg;
            values[count] = value;
            ++count;
        }
    }

    bool get(uint32_t reg, uint32_t &value) const
    {
        for (size_t i = 0u; i < count; ++i) {
            if (regs[i] == reg) {
                value = values[i];
                return true;
            }
        }
        return false;
    }
};

Status append_register(V2CommandBuffer &out, uint32_t reg,
                       const uint32_t *values, size_t count)
{
    return out.appendRegisterWrite(reg, values, count);
}

void fill_active_rows(Framebuffer &frame, const FramebufferSpec &spec,
                      uint32_t color_dword)
{
    const uint8_t pixel[4] = {
        static_cast<uint8_t>(color_dword),
        static_cast<uint8_t>(color_dword >> 8),
        static_cast<uint8_t>(color_dword >> 16),
        static_cast<uint8_t>(color_dword >> 24),
    };
    for (uint32_t y = 0u; y < spec.height; ++y) {
        uint8_t *row = frame.bytes.data() + static_cast<size_t>(y) * spec.pitch;
        for (uint32_t x = 0u; x < spec.width; ++x)
            std::memcpy(row + x * 4u, pixel, sizeof(pixel));
    }
}

}  // namespace

CaseInfo case_info(ClearCase clear_case)
{
    CaseInfo info{};
    if (clear_case == ClearCase::Canonical256Rgba8) {
        info.base = 0x0000000200000000ULL;
        info.spec = {256u, 256u, 1024u, 1024u, 0u, 262144u,
                     PixelFormat::Rgba8, 0xA5u};
        info.clear_color_dword = 0xFF302010u;
        info.fence_sequence = 0x11110001u;
    } else {
        info.base = 0x0000000300000000ULL;
        info.spec = {63u, 37u, 320u, 252u, 68u, 11840u,
                     PixelFormat::Bgra8, 0xA5u};
        info.clear_color_dword = 0x44112233u;
        info.fence_sequence = 0x11110002u;
    }
    const uint64_t base = info.base;
    const uint64_t target_first = base + kGuardBytes;
    const uint64_t target_last = target_first + info.spec.size - 1u;
    const uint64_t target_guard_after_last = target_last + kGuardBytes;
    info.layout.target_guard_before = {base, base + kGuardBytes - 1u, 1u, false};
    info.layout.target_data = {target_first, target_last, kTargetAlignment, true};
    info.layout.target_guard_after = {target_last + 1u, target_guard_after_last, 1u, false};
    info.layout.target_window = {base, target_guard_after_last, 1u, false};
    const uint64_t blit = base + kBlitOffset;
    const uint64_t marker = base + kMarkerOffset;
    info.layout.blit_data = {blit, blit + kBlitRangeBytes - 1u, kTargetAlignment, true};
    info.layout.blit_window = {blit, blit + 0x1FFFu, 1u, false};
    info.layout.marker_data = {marker, marker + kMarkerRangeBytes - 1u, kTargetAlignment, true};
    info.layout.marker_window = {marker, marker + 0x1FFFu, 1u, false};
    return info;
}

Status validate_layout(const ResourceLayout &layout)
{
    if (!valid_range(layout.target_window) || !valid_range(layout.target_guard_before) ||
        !valid_range(layout.target_data) || !valid_range(layout.target_guard_after) ||
        !valid_range(layout.blit_window) || !valid_range(layout.blit_data) ||
        !valid_range(layout.marker_window) || !valid_range(layout.marker_data))
        return Status::IovaRange;

    const Range data_ranges[] = {layout.target_data, layout.blit_data, layout.marker_data};
    for (const Range &range : data_ranges) {
        if (!is_power_of_two(range.alignment) || range.first % range.alignment != 0u)
            return Status::IovaAlignment;
    }
    for (const Range &range : data_ranges) {
        if (!range.writable) return Status::IovaReadOnly;
    }

    if (!adjacent(layout.target_guard_before, layout.target_data) ||
        !adjacent(layout.target_data, layout.target_guard_after) ||
        layout.target_guard_before.size_bytes() != kGuardBytes ||
        layout.target_guard_after.size_bytes() != kGuardBytes ||
        !contains(layout.target_window, layout.target_guard_before) ||
        !contains(layout.target_window, layout.target_data) ||
        !contains(layout.target_window, layout.target_guard_after))
        return Status::IovaRange;
    if (layout.blit_data.size_bytes() != kBlitRangeBytes ||
        layout.marker_data.size_bytes() != kMarkerRangeBytes ||
        !contains(layout.blit_window, layout.blit_data) ||
        !contains(layout.marker_window, layout.marker_data))
        return Status::IovaRange;

    if (overlaps(layout.target_window, layout.blit_window) ||
        overlaps(layout.target_window, layout.marker_window) ||
        overlaps(layout.blit_window, layout.marker_window))
        return Status::IovaOverlap;
    return Status::Ok;
}

Status encode_clear(ClearCase clear_case, V2CommandBuffer &out)
{
    const CaseInfo info = case_info(clear_case);
    const Status layout_status = validate_layout(info.layout);
    if (layout_status != Status::Ok) return layout_status;
    out.clear();

    const FramebufferSpec &spec = info.spec;
    const uint32_t br = (spec.width - 1u) | ((spec.height - 1u) << 16);
    const uint32_t zero = 0u;
    const uint32_t scissor[2] = {0u, br};
    const uint32_t grasc = kGrasScCntlDefault;
    const float xoff = static_cast<float>(spec.width) / 2.0f;
    const float xscale = xoff;
    const float yoff = static_cast<float>(spec.height) / 2.0f;
    const float yscale = yoff;
    const uint32_t viewport[6] = {
        float_bits(xoff), float_bits(xscale), float_bits(yoff), float_bits(yscale),
        float_bits(0.5f), float_bits(0.5f),
    };
    const uint32_t rb_cntl = kRbCntlBypass;
    const uint32_t swap = spec.format == PixelFormat::Rgba8 ? kSwapWzyx : kSwapWxyz;
    const uint32_t mrt_info = kRb5R8g8b8a8Unorm | (kTile5Linear << 8) | (swap << 13);
    const uint32_t mrt_payload[5] = {
        mrt_info, spec.pitch >> 6, spec.size >> 6,
        static_cast<uint32_t>(info.layout.target_data.first),
        static_cast<uint32_t>(info.layout.target_data.first >> 32),
    };
    const uint32_t resolve[2] = {0u, br};
    const uint32_t blit_cntl = 0u;
    const uint32_t clear_cntl = kClearControlFastClear;
    const uint32_t clear_color[4] = {info.clear_color_dword, 0u, 0u, 0u};
    const uint32_t clear_off = 0u;

    Status status = Status::Ok;
#define APPEND_REG(reg, values, count) do { \
    if ((status = append_register(out, (reg), (values), (count))) != Status::Ok) return status; \
} while (0)
    APPEND_REG(kRegRbRenderCntl, &zero, 1u);
    APPEND_REG(kRegGrasScCntl, &grasc, 1u);
    APPEND_REG(kRegGrasScScreenScissorCntl, &zero, 1u);
    APPEND_REG(kRegGrasScScreenScissorTl0, scissor, 2u);
    APPEND_REG(kRegGrasScViewportScissorTl0, scissor, 2u);
    APPEND_REG(kRegGrasScWindowScissorTl, scissor, 2u);
    APPEND_REG(kRegGrasClVportXoffset0, viewport, 6u);
    APPEND_REG(kRegRbCntl, &rb_cntl, 1u);
    APPEND_REG(kRegRbMrtBufInfo0, mrt_payload, 5u);
    APPEND_REG(kRegRbResolveCntl1, resolve, 2u);
    APPEND_REG(kRegRbBlitCntl, &blit_cntl, 1u);
    APPEND_REG(kRegRbClearCntl, &clear_cntl, 1u);
    APPEND_REG(kRegRbClearColorDw0, clear_color, 4u);
    if ((status = append_event(out, kMesaBlitEvent, info.layout.blit_data.first, 0u)) != Status::Ok)
        return status;
    APPEND_REG(kRegRbClearCntl, &clear_off, 1u);
    if ((status = append_event(out, kHostGoldenCacheFlushFlags, info.layout.marker_data.first,
                               info.fence_sequence)) != Status::Ok)
        return status;
#undef APPEND_REG
    return out.count == 54u ? Status::Ok : Status::InvalidArgument;
}

Status decode_clear(const V2CommandBuffer &buffer, DecodedStream &out)
{
    out = DecodedStream{};
    RegisterMap registers{};
    AdrenoPM4Packet packets[32] = {};
    size_t packet_count = 0u;
    const AdrenoPM4Status plan_status = AdrenoPM4Plan(
        buffer.words.data(), buffer.count, packets, 32u, &packet_count);
    if (plan_status != AdrenoPM4Success)
        return plan_status == AdrenoPM4Capacity ? Status::Capacity : Status::InvalidArgument;

    for (size_t index = 0u; index < packet_count; ++index) {
        const AdrenoPM4Packet &packet = packets[index];
        if (packet.type == 4u) {
            for (uint32_t offset = 0u; offset < packet.payload_words; ++offset)
                registers.set(packet.identifier + offset,
                              buffer.words[packet.header_word + 1u + offset]);
        } else if (packet.type == 7u && packet.identifier == kCpEventWriteOpcode &&
                   packet.payload_words == 4u) {
            const uint32_t flags = buffer.words[packet.header_word + 1u];
            const uint32_t lo = buffer.words[packet.header_word + 2u];
            const uint32_t hi = buffer.words[packet.header_word + 3u];
            const uint32_t value = buffer.words[packet.header_word + 4u];
            const uint32_t event = flags & 0xFFu;
            if (event == kMesaBlitEvent) {
                ++out.blit_event_count;
                out.blit_address = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
                (void)registers.get(kRegRbClearColorDw0, out.clear_color_dword);
                (void)registers.get(kRegRbClearCntl, out.clear_control_at_blit);
            } else if (event == kMesaCacheFlushTsEvent) {
                ++out.fence_event_count;
                out.fence_address = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
                out.fence_value = value;
                out.fence_flags = flags;
            } else {
                return Status::InvalidArgument;
            }
        } else {
            return Status::InvalidArgument;
        }
    }
    out.packet_count = static_cast<uint32_t>(packet_count);

    uint32_t scissor_br = 0u, mrt_info = 0u, mrt_pitch = 0u, array_pitch = 0u;
    uint32_t base_lo = 0u, base_hi = 0u, render_cntl = 0u;
    if (!registers.get(kRegGrasScScreenScissorBr0, scissor_br) ||
        !registers.get(kRegRbMrtBufInfo0, mrt_info) ||
        !registers.get(kRegRbMrtPitch0, mrt_pitch) ||
        !registers.get(kRegRbMrtArrayPitch0, array_pitch) ||
        !registers.get(kRegRbMrtBaseLo0, base_lo) ||
        !registers.get(kRegRbMrtBaseHi0, base_hi) ||
        !registers.get(kRegRbRenderCntl, render_cntl))
        return Status::InvalidArgument;
    if ((mrt_info & 0xFFu) != kRb5R8g8b8a8Unorm) return Status::InvalidArgument;
    const uint32_t swap = (mrt_info >> 13) & 0x3u;
    if (swap == kSwapWzyx) out.pixel_format = PixelFormat::Rgba8;
    else if (swap == kSwapWxyz) out.pixel_format = PixelFormat::Bgra8;
    else return Status::InvalidArgument;
    out.width = (scissor_br & 0x7FFFu) + 1u;
    out.height = ((scissor_br >> 16) & 0x7FFFu) + 1u;
    out.pitch = mrt_pitch << 6;
    out.target_size = static_cast<uint64_t>(array_pitch) << 6;
    out.target_iova = static_cast<uint64_t>(base_lo) | (static_cast<uint64_t>(base_hi) << 32);
    out.render_control = render_cntl;
    (void)registers.get(kRegRbClearCntl, out.clear_control_final);
    if (out.blit_event_count == 0u) {
        (void)registers.get(kRegRbClearColorDw0, out.clear_color_dword);
        (void)registers.get(kRegRbClearCntl, out.clear_control_at_blit);
    }
    return Status::Ok;
}

Status init_sentinel(ClearCase clear_case, Framebuffer &frame)
{
    const CaseInfo info = case_info(clear_case);
    frame.bytes.fill(info.spec.sentinel);
    frame.size = info.spec.size;
    return Status::Ok;
}

Status cpu_reference_clear(ClearCase clear_case, Framebuffer &frame)
{
    const CaseInfo info = case_info(clear_case);
    const Status status = init_sentinel(clear_case, frame);
    if (status != Status::Ok) return status;
    fill_active_rows(frame, info.spec, info.clear_color_dword);
    return Status::Ok;
}

Status apply_decoded_clear(const DecodedStream &decoded, ClearCase clear_case,
                           Framebuffer &frame)
{
    const CaseInfo info = case_info(clear_case);
    const Status layout_status = validate_layout(info.layout);
    if (layout_status != Status::Ok) return layout_status;
    if (frame.size != info.spec.size) return Status::InvalidArgument;
    if (decoded.target_iova != info.layout.target_data.first ||
        decoded.target_size != info.spec.size ||
        decoded.pitch != info.spec.pitch ||
        decoded.width != info.spec.width ||
        decoded.height != info.spec.height ||
        decoded.pixel_format != info.spec.format ||
        decoded.clear_control_at_blit != kClearControlFastClear ||
        decoded.clear_control_final != 0u ||
        decoded.clear_color_dword != info.clear_color_dword ||
        decoded.render_control != 0u ||
        decoded.blit_event_count != 1u || decoded.fence_event_count != 1u ||
        decoded.blit_address != info.layout.blit_data.first ||
        decoded.fence_address != info.layout.marker_data.first ||
        decoded.fence_value != info.fence_sequence)
        return Status::InvalidArgument;
    fill_active_rows(frame, info.spec, decoded.clear_color_dword);
    return Status::Ok;
}

bool tail_sentinels_intact(const Framebuffer &frame, ClearCase clear_case)
{
    const CaseInfo info = case_info(clear_case);
    if (frame.size != info.spec.size) return false;
    if (info.spec.row_tail_bytes == 0u) return true;
    for (uint32_t y = 0u; y < info.spec.height; ++y) {
        const uint8_t *tail = frame.bytes.data() +
            static_cast<size_t>(y) * info.spec.pitch + info.spec.active_row_bytes;
        for (uint32_t i = 0u; i < info.spec.row_tail_bytes; ++i)
            if (tail[i] != info.spec.sentinel) return false;
    }
    return true;
}

}  // namespace adreno_a5xx_host::v2