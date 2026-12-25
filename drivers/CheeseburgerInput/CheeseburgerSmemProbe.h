#pragma once
#include <stdint.h>

// SMEM v1 private partitions, APPS=0 MPSS=1. Only uncached item headers
// and the four descriptor indices are sampled. No allocation or FIFO reads.
namespace cb_smem {
constexpr uint32_t bytes = 0x200000, toc = bytes - 4096;
struct Snapshot {
    uint32_t entries, offset, items, mask, sizes[3], indices[4];
};
enum Result : unsigned {
    ok, noTable, badTable, noPartition, badRange, badHeader, badEntry,
    changed, badDescriptor, badIndex
};

static inline Result inspect(const volatile uint32_t *base, Snapshot &s)
{
    s = {};
    auto read = [base](uint32_t off) { return base[off / 4]; };
    if (read(toc) != 0x434f5424) return noTable;
    s.entries = read(toc + 8);
    if (read(toc + 4) != 1 || s.entries > (4096 - 32) / 48) return badTable;
    uint32_t length = 0;
    for (uint32_t i = 0; i < s.entries; ++i) {
        uint32_t e = toc + 32 + i * 48;
        uint32_t hosts = read(e + 12);
        if (hosts != 0x10000 && hosts != 1) continue;
        uint32_t off = read(e), size = read(e + 4);
        if (!off || !size) continue;
        if (length || off >= toc || size > toc - off || size < 32 ||
            ((off | size) & 3)) return badRange;
        s.offset = off;
        length = size;
    }
    if (!length) return noPartition;
    uint32_t p = s.offset, hosts = read(p + 4);
    uint32_t end = read(p + 12), cached = read(p + 16);
    if (read(p) != 0x54525024 || (hosts != 1 && hosts != 0x10000) ||
        read(p + 8) != length || end < 32 || end > cached || cached > length ||
        (end & 3)) return badHeader;
    uint32_t desc = 0;
    for (uint32_t pos = 32; pos < end;) {
        if (end - pos < 16 || ++s.items > 1024) return badEntry;
        uint32_t tag = read(p + pos), size = read(p + pos + 4);
        uint32_t pad = read(p + pos + 8), skip = pad >> 16;
        pos += 16;
        if ((tag & 0xffff) != 0xa5a5 || skip > end - pos ||
            size > end - pos - skip || ((size | skip) & 3) ||
            (pad & 0xffff) > size) return badEntry;
        pos += skip;
        uint32_t id = tag >> 16;
        if (id >= 478 && id <= 480) {
            unsigned k = id - 478;
            if (s.mask & (1u << k)) return badEntry;
            s.mask |= 1u << k;
            s.sizes[k] = size - (pad & 0xffff);
            if (!k) desc = p + pos;
        }
        pos += size;
    }
    if (read(p + 12) != end || read(p + 16) != cached) return changed;
    if (desc) {
        if (s.sizes[0] != 32) return badDescriptor;
        for (unsigned i = 0; i < 4; ++i) {
            uint32_t index = read(desc + 4 * i);
            unsigned fifo = 1 + i / 2;
            if ((s.mask & (1u << fifo)) && index >= s.sizes[fifo]) return badIndex;
            s.indices[i] = index;
        }
    }
    return ok;
}
}
