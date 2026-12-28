// SPDX-License-Identifier: MIT
#include "AdrenoA5xxV33.h"

#include <cmath>
#include <cstring>
#include <utility>

namespace adreno_a5xx_host::v33 {
namespace {

constexpr uint64_t kU64Max = UINT64_MAX;
constexpr uint32_t kPage = adreno_a5xx_host::kPageSize;
constexpr uint32_t kTemplateDwords = v31::kStreamDwords;
constexpr uint32_t kTemplatePackets = 88u;
constexpr uint32_t kTemplateRegisters = 174u;
constexpr uint32_t kTargetValidLength = v31::kFrameBytes;
constexpr uint32_t kVertexValidLength = v31::kVertexBytes;
constexpr uint32_t kIndexValidLength = v31::kIndexBytes;
constexpr uint32_t kMarkerValidLength = v31::kMarkerBytes;
constexpr uint32_t kCodeValidLength = 128u;
constexpr uint32_t kExpectedPacketCount = 128u;

bool page_aligned(uint64_t value)
{
    return (value & (static_cast<uint64_t>(kPage) - 1u)) == 0u;
}

bool page_multiple_nonzero(uint64_t value)
{
    return value != 0u && page_aligned(value);
}

bool valid_span(uint64_t address, uint64_t size)
{
    return size != 0u && address <= kU64Max - (size - 1u);
}

bool sum_fits(uint64_t a, uint64_t b, uint64_t *out = nullptr)
{
    if (a > kU64Max - b) return false;
    if (out != nullptr) *out = a + b;
    return true;
}

uint32_t expected_owner_id(BufferKind kind)
{
    switch (kind) {
    case BufferKind::Target: return 1u;
    case BufferKind::Vertex: return 2u;
    case BufferKind::Index: return 3u;
    case BufferKind::Marker: return 4u;
    case BufferKind::VsCode: return 5u;
    case BufferKind::FsCode: return 6u;
    default: return 0u;
    }
}

uint64_t expected_valid_length(BufferKind kind)
{
    switch (kind) {
    case BufferKind::Target: return kTargetValidLength;
    case BufferKind::Vertex: return kVertexValidLength;
    case BufferKind::Index: return kIndexValidLength;
    case BufferKind::Marker: return kMarkerValidLength;
    case BufferKind::VsCode: return kCodeValidLength;
    case BufferKind::FsCode: return kCodeValidLength;
    default: return 0u;
    }
}

uint64_t expected_alignment(BufferKind kind)
{
    return (kind == BufferKind::VsCode || kind == BufferKind::FsCode) ? 128u : 64u;
}

size_t kind_index(BufferKind kind)
{
    const size_t value = static_cast<size_t>(kind);
    return value < kBufferKindCount ? value : kBufferKindCount;
}

const ControlledBuffer *find_buffer(const BufferTable &table, BufferKind kind)
{
    const size_t index = kind_index(kind);
    if (index == kBufferKindCount) return nullptr;
    for (const ControlledBuffer &buffer : table.buffers)
        if (buffer.kind == kind) return &buffer;
    return nullptr;
}

const RelocationSiteSpec &site_spec(RelocSite site)
{
    return relocation_sites()[static_cast<size_t>(site)];
}

bool site_index(RelocSite site, size_t *index)
{
    const size_t value = static_cast<size_t>(site);
    if (value >= kRelocationSiteCount) return false;
    *index = value;
    return true;
}

Status validate_layout_impl(const BufferTable &table, ResolvedLayout *resolved)
{
    std::array<const ControlledBuffer *, kBufferKindCount> by_kind{};
    for (const ControlledBuffer &buffer : table.buffers) {
        const size_t index = kind_index(buffer.kind);
        if (index == kBufferKindCount) return Status::InvalidArgument;
        if (by_kind[index] != nullptr) return Status::InvalidArgument;
        by_kind[index] = &buffer;
    }
    for (const ControlledBuffer *buffer : by_kind)
        if (buffer == nullptr) return Status::InvalidArgument;

    std::array<uint64_t, kBufferKindCount> block_first{};
    std::array<uint64_t, kBufferKindCount> block_last{};
    for (size_t i = 0u; i < kBufferKindCount; ++i) {
        const ControlledBuffer &buffer = *by_kind[i];
        if (!buffer.active || buffer.handle == 0u || buffer.generation == 0u)
            return Status::InvalidArgument;
        if (buffer.owner_id != expected_owner_id(buffer.kind))
            return Status::InvalidArgument;
        if (buffer.valid_length != expected_valid_length(buffer.kind))
            return Status::InvalidArgument;
        if (!buffer.readable && !buffer.writable) return Status::IovaInaccessible;
        if (!page_aligned(buffer.mapping_iova)) return Status::IovaAlignment;
        if (!page_multiple_nonzero(buffer.mapping_size)) return Status::IovaAlignment;
        if (!page_multiple_nonzero(buffer.guard_before) ||
            !page_multiple_nonzero(buffer.guard_after))
            return Status::IovaAlignment;
        if (buffer.guard_before < kPage || buffer.guard_after < kPage)
            return Status::IovaAlignment;
        if (buffer.data_offset % expected_alignment(buffer.kind) != 0u)
            return Status::IovaAlignment;
        if (!valid_span(buffer.mapping_iova, buffer.mapping_size))
            return Status::IovaOverflow;
        uint64_t data_end = 0u;
        if (!sum_fits(buffer.data_offset, buffer.valid_length, &data_end) ||
            data_end > buffer.mapping_size)
            return Status::IovaRange;
        uint64_t data_iova = 0u;
        if (!sum_fits(buffer.mapping_iova, buffer.data_offset, &data_iova) ||
            !valid_span(data_iova, buffer.valid_length))
            return Status::IovaOverflow;
        if (buffer.mapping_iova < buffer.guard_before)
            return Status::IovaRange;
        block_first[i] = buffer.mapping_iova - buffer.guard_before;
        const uint64_t mapping_last = buffer.mapping_iova + buffer.mapping_size - 1u;
        if (!sum_fits(mapping_last, buffer.guard_after, &block_last[i]))
            return Status::IovaOverflow;
    }
    for (size_t i = 0u; i < kBufferKindCount; ++i) {
        for (size_t j = i + 1u; j < kBufferKindCount; ++j) {
            if (by_kind[i]->handle == by_kind[j]->handle)
                return Status::InvalidArgument;
            if (!(block_last[i] < block_first[j] ||
                  block_last[j] < block_first[i]))
                return Status::IovaOverlap;
        }
    }
    if (resolved != nullptr) {
        ResolvedLayout value{};
        for (size_t i = 0u; i < kBufferKindCount; ++i) {
            const ControlledBuffer &buffer = *by_kind[i];
            ResolvedBuffer &out = value.buffers[i];
            out.kind = buffer.kind;
            out.handle = buffer.handle;
            out.generation = buffer.generation;
            out.owner_id = buffer.owner_id;
            out.mapping_iova = buffer.mapping_iova;
            out.mapping_size = buffer.mapping_size;
            out.data_offset = buffer.data_offset;
            out.valid_length = buffer.valid_length;
            out.iova = buffer.mapping_iova + buffer.data_offset;
            out.block_first = block_first[i];
            out.block_last = block_last[i];
            out.readable = buffer.readable;
            out.writable = buffer.writable;
        }
        *resolved = value;
    }
    return Status::Ok;
}

struct TemplateInfo {
    v31::DecodedStream decoded{};
    AdrenoPM4Packet packets[kExpectedPacketCount]{};
    size_t packet_count = 0u;
    std::array<std::pair<uint32_t, uint32_t>, 2u> code_spans{};
    size_t code_span_count = 0u;
};

Status validate_template(const V31CommandBuffer &buffer, TemplateInfo *info)
{
    if (info == nullptr || buffer.count != kTemplateDwords)
        return Status::InvalidArgument;
    TemplateInfo value{};
    Status s = v31::decode_triangle(buffer, value.decoded);
    if (s != Status::Ok) return s;
    if (value.decoded.packet_count != kTemplatePackets ||
        value.decoded.register_count != kTemplateRegisters)
        return Status::InvalidArgument;
    const AdrenoPM4Status plan_status = AdrenoPM4Plan(
        buffer.words.data(), buffer.count, value.packets,
        kExpectedPacketCount, &value.packet_count);
    if (plan_status != AdrenoPM4Success)
        return plan_status == AdrenoPM4Capacity ? Status::Capacity
                                                : Status::InvalidArgument;
    if (value.packet_count != kTemplatePackets) return Status::InvalidArgument;
    for (const RelocationSiteSpec &spec : relocation_sites()) {
        if (spec.packet_index >= value.packet_count)
            return Status::InvalidArgument;
        const AdrenoPM4Packet &packet = value.packets[spec.packet_index];
        if (packet.header_word != spec.packet_offset ||
            packet.type != spec.packet_type ||
            packet.identifier != spec.packet_identifier ||
            packet.payload_words != spec.payload_words)
            return Status::InvalidArgument;
        if (packet.header_word + 1u + spec.payload_offset != spec.dword_index)
            return Status::InvalidArgument;
        for (const auto &span : value.code_spans) {
            if (span.second == 0u) continue;
            if (spec.dword_index < span.second &&
                span.first < spec.dword_index + 2u)
                return Status::InvalidArgument;
        }
    }
    for (const AdrenoPM4Packet &packet : value.packets) {
        if (packet.type != 7u || packet.identifier != 0x30u ||
            packet.payload_words != 35u)
            continue;
        const uint32_t d0 = buffer.words[packet.header_word + 1u];
        const uint32_t d1 = buffer.words[packet.header_word + 2u];
        const uint32_t d2 = buffer.words[packet.header_word + 3u];
        const uint32_t src = (d0 >> 16) & 0x3u;
        const uint32_t dst = d0 & 0x3FFFu;
        const uint32_t state_type = d1 & 0x3u;
        if (src != 0u || dst != 0u || state_type != 0u || d2 != 0u)
            continue;
        if (value.code_span_count >= value.code_spans.size())
            return Status::InvalidArgument;
        const uint32_t start = static_cast<uint32_t>(packet.header_word + 4u);
        value.code_spans[value.code_span_count++] = {start, start + 32u};
    }
    if (value.code_span_count != 2u) return Status::InvalidArgument;
    if (value.code_spans[0].first > value.code_spans[1].first)
        std::swap(value.code_spans[0], value.code_spans[1]);
    *info = value;
    return Status::Ok;
}

Status resolve_relocation_iova(const ControlledBuffer &buffer,
                               const Relocation &rel, uint64_t *out)
{
    if (!buffer.active) return Status::IovaNoMapping;
    if (buffer.handle != rel.handle) return Status::IovaNoMapping;
    if (buffer.generation != rel.generation) return Status::IovaStaleGeneration;
    if (rel.write && !buffer.writable) return Status::IovaReadOnly;
    if (!rel.write && !buffer.readable) return Status::IovaInaccessible;
    if (buffer.valid_length != expected_valid_length(buffer.kind))
        return Status::InvalidArgument;
    uint64_t data_end = 0u;
    if (!sum_fits(buffer.data_offset, rel.addend, &data_end) ||
        !sum_fits(data_end, rel.access_size, &data_end))
        return Status::IovaOverflow;
    if (data_end > buffer.mapping_size ||
        rel.addend > buffer.valid_length ||
        rel.access_size > buffer.valid_length - rel.addend)
        return Status::IovaRange;
    uint64_t iova = 0u;
    if (!sum_fits(buffer.mapping_iova, buffer.data_offset, &iova) ||
        !sum_fits(iova, rel.addend, &iova))
        return Status::IovaOverflow;
    if (!valid_span(iova, rel.access_size)) return Status::IovaOverflow;
    *out = iova;
    return Status::Ok;
}

Status validate_plan_against(const TemplateInfo &info, const BufferTable &table,
                             const RelocationPlan &plan,
                             ResolvedLayout *resolved_out)
{
    ResolvedLayout resolved{};
    Status s = validate_layout_impl(table, &resolved);
    if (s != Status::Ok) return s;
    std::array<bool, kRelocationSiteCount> seen{};
    for (size_t i = 0u; i < plan.relocations.size(); ++i) {
        const Relocation &rel = plan.relocations[i];
        size_t index = 0u;
        if (!site_index(rel.site, &index)) return Status::InvalidArgument;
        if (seen[index]) return Status::InvalidArgument;
        seen[index] = true;
        const RelocationSiteSpec &spec = site_spec(rel.site);
        if (rel.word_index > kTemplateDwords - 2u)
            return Status::InvalidArgument;
        for (const auto &span : info.code_spans) {
            if (span.second == 0u) continue;
            if (rel.word_index < span.second &&
                span.first < rel.word_index + 2u)
                return Status::InvalidArgument;
        }
        if (rel.kind != spec.kind ||
            rel.word_index != spec.dword_index ||
            rel.addend != spec.addend ||
            rel.access_size != spec.access_size ||
            rel.write != spec.write)
            return Status::InvalidArgument;
        const ControlledBuffer *buffer = find_buffer(table, spec.kind);
        if (buffer == nullptr) return Status::IovaNoMapping;
        const uint64_t valid_length = expected_valid_length(spec.kind);
        if (valid_length != spec.required_valid_length)
            return Status::InvalidArgument;
        uint64_t iova = 0u;
        s = resolve_relocation_iova(*buffer, rel, &iova);
        if (s != Status::Ok) return s;
        const ResolvedBuffer &rb = resolved.by_kind(buffer->kind);
        if (iova != rb.iova + rel.addend) return Status::InvalidArgument;
        for (size_t j = 0u; j < i; ++j) {
            const Relocation &prior = plan.relocations[j];
            if (rel.word_index < prior.word_index + 2u &&
                prior.word_index < rel.word_index + 2u)
                return Status::InvalidArgument;
        }
    }
    for (bool value : seen)
        if (!value) return Status::InvalidArgument;
    if (resolved_out != nullptr) *resolved_out = resolved;
    return Status::Ok;
}

ControlledBuffer make_buffer(BufferKind kind, uint32_t handle,
                             uint32_t generation, uint64_t mapping_iova,
                             uint64_t mapping_size, uint64_t data_offset,
                             uint64_t valid_length, uint64_t guard_before,
                             uint64_t guard_after, bool writable)
{
    ControlledBuffer buffer{};
    buffer.kind = kind;
    buffer.handle = handle;
    buffer.generation = generation;
    buffer.owner_id = expected_owner_id(kind);
    buffer.mapping_iova = mapping_iova;
    buffer.mapping_size = mapping_size;
    buffer.data_offset = data_offset;
    buffer.valid_length = valid_length;
    buffer.guard_before = guard_before;
    buffer.guard_after = guard_after;
    buffer.readable = true;
    buffer.writable = writable;
    buffer.active = true;
    return buffer;
}

}  // namespace

const std::array<RelocationSiteSpec, kRelocationSiteCount> &relocation_sites()
{
    static const std::array<RelocationSiteSpec, kRelocationSiteCount> sites = {{
        {RelocSite::Target, BufferKind::Target, 38u, 96u, 4u, 0xE152u, 5u,
         3u, 100u, 0u, 11840u, true, 11840u},
        {RelocSite::VsObject, BufferKind::VsCode, 54u, 151u, 4u, 0xE5ACu, 6u,
         0u, 152u, 0u, 128u, false, 128u},
        {RelocSite::FsObject, BufferKind::FsCode, 55u, 158u, 4u, 0xE5C3u, 6u,
         0u, 159u, 0u, 128u, false, 128u},
        {RelocSite::VertexFetch0, BufferKind::Vertex, 75u, 301u, 4u, 0xE40Au,
         4u, 0u, 302u, 0u, 36u, false, 36u},
        {RelocSite::VertexFetch1, BufferKind::Vertex, 78u, 311u, 4u, 0xE40Eu,
         4u, 0u, 312u, 8u, 28u, false, 36u},
        {RelocSite::Index, BufferKind::Index, 86u, 331u, 7u, 0x38u, 7u, 4u,
         336u, 0u, 6u, false, 6u},
        {RelocSite::Fence, BufferKind::Marker, 87u, 339u, 7u, 0x46u, 4u, 1u,
         341u, 0u, 4u, true, 16u},
    }};
    return sites;
}

BufferTable layout_a()
{
    BufferTable table{};
    table.buffers[0] = make_buffer(BufferKind::Target, 0x1101u, 11u,
        0x0000001234566000ULL, 0x4000ULL, 0x80ULL, kTargetValidLength,
        0x1000ULL, 0x2000ULL, true);
    table.buffers[1] = make_buffer(BufferKind::Vertex, 0x2201u, 21u,
        0x0000003456789000ULL, 0x1000ULL, 0x40ULL, kVertexValidLength,
        0x1000ULL, 0x1000ULL, false);
    table.buffers[2] = make_buffer(BufferKind::Index, 0x3301u, 31u,
        0x00000056789AB000ULL, 0x1000ULL, 0x00ULL, kIndexValidLength,
        0x1000ULL, 0x1000ULL, false);
    table.buffers[3] = make_buffer(BufferKind::Marker, 0x4401u, 41u,
        0x000000789ABC0000ULL, 0x1000ULL, 0x40ULL, kMarkerValidLength,
        0x1000ULL, 0x1000ULL, true);
    table.buffers[4] = make_buffer(BufferKind::VsCode, 0x5501u, 51u,
        0x0000012345678000ULL, 0x1000ULL, 0x80ULL, kCodeValidLength,
        0x1000ULL, 0x1000ULL, false);
    table.buffers[5] = make_buffer(BufferKind::FsCode, 0x6601u, 61u,
        0x00000456789AB000ULL, 0x1000ULL, 0x100ULL, kCodeValidLength,
        0x1000ULL, 0x1000ULL, false);
    return table;
}

BufferTable layout_b()
{
    BufferTable table{};
    table.buffers[0] = make_buffer(BufferKind::Target, 0x1102u, 12u,
        0x0000001080000000ULL, 0x3000ULL, 0xC0ULL, kTargetValidLength,
        0x2000ULL, 0x1000ULL, true);
    table.buffers[1] = make_buffer(BufferKind::Vertex, 0x2202u, 22u,
        0x0000002123450000ULL, 0x2000ULL, 0x3C0ULL, kVertexValidLength,
        0x1000ULL, 0x1000ULL, false);
    table.buffers[2] = make_buffer(BufferKind::Index, 0x3302u, 32u,
        0x00000032ABCD0000ULL, 0x1000ULL, 0x00ULL, kIndexValidLength,
        0x1000ULL, 0x1000ULL, false);
    table.buffers[3] = make_buffer(BufferKind::Marker, 0x4402u, 42u,
        0x00000043DEAD0000ULL, 0x1000ULL, 0x80ULL, kMarkerValidLength,
        0x1000ULL, 0x1000ULL, true);
    table.buffers[4] = make_buffer(BufferKind::VsCode, 0x5502u, 52u,
        0x000000A0FFFFF000ULL, 0x2000ULL, 0x1000ULL, kCodeValidLength,
        0x1000ULL, 0x1000ULL, false);
    table.buffers[5] = make_buffer(BufferKind::FsCode, 0x6602u, 62u,
        0x000000B512345000ULL, 0x1000ULL, 0x80ULL, kCodeValidLength,
        0x1000ULL, 0x1000ULL, false);
    return table;
}

Status validate_layout(const BufferTable &table)
{
    return validate_layout_impl(table, nullptr);
}

Status resolve_layout(const BufferTable &table, ResolvedLayout *out)
{
    if (out == nullptr) return Status::InvalidArgument;
    return validate_layout_impl(table, out);
}

Status build_relocation_plan(const V31CommandBuffer &template_buffer,
                             const BufferTable &table,
                             RelocationPlan *out)
{
    if (out == nullptr) return Status::InvalidArgument;
    TemplateInfo info{};
    Status s = validate_template(template_buffer, &info);
    if (s != Status::Ok) return s;
    ResolvedLayout resolved{};
    s = validate_layout_impl(table, &resolved);
    if (s != Status::Ok) return s;
    RelocationPlan plan{};
    for (size_t i = 0u; i < kRelocationSiteCount; ++i) {
        const RelocationSiteSpec &spec = relocation_sites()[i];
        const ControlledBuffer *buffer = find_buffer(table, spec.kind);
        if (buffer == nullptr) return Status::IovaNoMapping;
        plan.relocations[i] = {spec.site, spec.kind, buffer->handle,
                               buffer->generation, spec.dword_index,
                               spec.addend, spec.access_size, spec.write};
    }
    s = validate_plan_against(info, table, plan, &resolved);
    if (s != Status::Ok) return s;
    *out = plan;
    return Status::Ok;
}

Status validate_relocation_plan(const V31CommandBuffer &template_buffer,
                                const BufferTable &table,
                                const RelocationPlan &plan)
{
    TemplateInfo info{};
    Status s = validate_template(template_buffer, &info);
    if (s != Status::Ok) return s;
    return validate_plan_against(info, table, plan, nullptr);
}

Status apply_relocation_plan(const V31CommandBuffer &template_buffer,
                             const BufferTable &table,
                             const RelocationPlan &plan,
                             V31CommandBuffer *out)
{
    if (out == nullptr) return Status::InvalidArgument;
    const V31CommandBuffer base = template_buffer;
    TemplateInfo info{};
    Status s = validate_template(base, &info);
    if (s != Status::Ok) return s;
    ResolvedLayout resolved{};
    s = validate_plan_against(info, table, plan, &resolved);
    if (s != Status::Ok) return s;
    V31CommandBuffer relocated = base;
    for (const Relocation &rel : plan.relocations) {
        const ControlledBuffer *buffer = find_buffer(table, rel.kind);
        if (buffer == nullptr) return Status::IovaNoMapping;
        uint64_t address = 0u;
        s = resolve_relocation_iova(*buffer, rel, &address);
        if (s != Status::Ok) return s;
        relocated.words[rel.word_index] = static_cast<uint32_t>(address);
        relocated.words[rel.word_index + 1u] =
            static_cast<uint32_t>(address >> 32);
    }
    v31::TriangleBindings bindings{};
    bindings.target_iova = resolved.by_kind(BufferKind::Target).iova;
    bindings.vertex_iova = resolved.by_kind(BufferKind::Vertex).iova;
    bindings.index_iova = resolved.by_kind(BufferKind::Index).iova;
    bindings.marker_iova = resolved.by_kind(BufferKind::Marker).iova;
    bindings.vs_code_iova = resolved.by_kind(BufferKind::VsCode).iova;
    bindings.fs_code_iova = resolved.by_kind(BufferKind::FsCode).iova;
    v31::DecodedStream decoded{};
    s = v31::decode_triangle_with_bindings(relocated, bindings, decoded);
    if (s != Status::Ok) return s;
    *out = relocated;
    return Status::Ok;
}

Status relocate_triangle(const V31CommandBuffer &template_buffer,
                         const BufferTable &table,
                         V31CommandBuffer *out)
{
    RelocationPlan plan{};
    Status s = build_relocation_plan(template_buffer, table, &plan);
    if (s != Status::Ok) return s;
    return apply_relocation_plan(template_buffer, table, plan, out);
}

Status enqueue_triangle(RingV31 &ring,
                        const V31CommandBuffer &template_buffer,
                        const BufferTable &table,
                        RingReservation *reservation,
                        V31CommandBuffer *out)
{
    V31CommandBuffer relocated{};
    Status s = relocate_triangle(template_buffer, table, &relocated);
    if (s != Status::Ok) return s;
    RingReservation local{};
    s = ring.allocate(relocated.words.data(), relocated.count, &local);
    if (s != Status::Ok) return s;
    if (reservation != nullptr) *reservation = local;
    if (out != nullptr) *out = relocated;
    return Status::Ok;
}

}  // namespace adreno_a5xx_host::v33
