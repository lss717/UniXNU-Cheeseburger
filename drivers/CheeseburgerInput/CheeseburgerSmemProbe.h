#pragma once
#include <stdint.h>

// SMEM v1 private partitions, APPS=0 MPSS=1. Only uncached item headers
// and the four descriptor indices are sampled. No allocation or FIFO reads.
namespace cb_smem {
// PVT1 RPM message RAM is separate from the APPS/MPSS SMEM partition.
// Parse only the 256-byte directory. Never dereference a firmware offset.
constexpr uint32_t rpmRamBase = 0x778000, rpmRamBytes = 0x7000;
constexpr uint32_t rpmTocOffset = rpmRamBytes - 256;
constexpr uint32_t rpmIrqBase = 0x17911008, rpmIrqMask = 1;
struct RpmLayout { uint32_t tx, txBytes, rx, rxBytes; };
static inline bool rpmPvt1(const RpmLayout &r)
{
    return r.tx == 0x200 && r.rx == 0x900 && r.txBytes == 0x6f8 && r.rxBytes == 0x6f8;
}

struct RpmPair { uint32_t tail, head; };
static inline unsigned rpmPending(RpmPair a, RpmPair b, uint32_t length, uint32_t &pending)
{
    pending = 0;
    if (a.tail != b.tail || a.head != b.head) return 1;
    if (a.tail >= length || a.head >= length || ((a.tail | a.head | length) & 7)) return 2;
    pending = a.head >= a.tail ? a.head - a.tail : length - a.tail + a.head;
    return 0;
}

// U: gate the first RPM GLINK frame on a stable, empty PVT1 queue pair.
// 0 ready, 1 indices changed between reads, 2 queue occupied, 3 layout.
static inline unsigned rpmGate(const RpmLayout &r, RpmPair tx, RpmPair tx2,
                               RpmPair rx, RpmPair rx2)
{
    if (!rpmPvt1(r)) return 3;
    if (tx.tail != tx2.tail || tx.head != tx2.head ||
        rx.tail != rx2.tail || rx.head != rx2.head) return 1;
    if (tx.tail || tx.head || rx.tail || rx.head) return 2;
    return 0;
}

static inline uint32_t rpmHeader(uint32_t cmd, uint32_t version)
{
    return (version << 16) | (cmd & 0xffffu);
}

// Decode a control command. Version frames are 8 bytes: u16 cmd, u16
// version, u32 features. Only version 1 VERSION/ACK are meaningful here.
static inline bool rpmDecodeFrame(uint32_t header, uint32_t features,
                                  uint32_t &cmd, uint32_t &version, uint32_t &feat)
{
    cmd = header & 0xffffu;
    version = header >> 16;
    feat = features;
    return cmd <= 1u && version == 1u;
}

static inline uint32_t rpmAlign8(uint32_t n)
{
    return (n + 7u) & ~7u;
}

// Padded bytes for one GLINK command. 0 ok, 1 unsupported, 2 invalid size.
static inline unsigned rpmFrameBytes(uint32_t cmd, uint32_t param2, uint32_t chunk,
                                     uint32_t &bytes)
{
    bytes = 8;
    switch (cmd) {
    case 0: case 1: case 3: case 4: case 6: case 7: case 8:
    case 11: case 13: case 14: case 15:
        return 0;
    case 2:
        bytes = 8 + rpmAlign8(param2 & 0xffffu);
        return 0;
    case 9: case 12:
        if (chunk > 0x10000u) return 2;
        bytes = 16 + rpmAlign8(chunk);
        return 0;
    default:
        return 1;
    }
}

static inline unsigned rpmDirectory(const uint32_t (&words)[64], RpmLayout &out)
{
    out = {};
    if (words[0] != 0x67727430) return 1;
    if (words[1] > 20) return 2;
    RpmLayout r = {};
    for (unsigned i = 0; i < words[1]; ++i) {
        const uint32_t *entry = words + 2 + 3*i;
        bool tx = entry[0] == 0x61703272;
        if (!tx && entry[0] != 0x72326170) continue;
        uint32_t offset = entry[1], bytes = entry[2];
        // Two index words precede each FIFO. Reserve the final TOC.
        if (((offset | bytes) & 3) || bytes < 16 || offset > 0x6ef8 ||
            bytes > 0x6ef8 - offset) return 3;
        if (tx ? r.txBytes : r.rxBytes) return 4;
        if (tx) { r.tx = offset; r.txBytes = bytes; }
        else { r.rx = offset; r.rxBytes = bytes; }
    }
    if (!r.txBytes || !r.rxBytes) return 5;
    if (r.tx < r.rx + 8 + r.rxBytes && r.rx < r.tx + 8 + r.txBytes) return 6;
    out = r;
    return 0;
}

constexpr uint32_t bytes = 0x200000, toc = bytes - 4096;
struct Snapshot {
    uint32_t inbound, inboundBytes;
    uint32_t line, cachedBytes, cachedItems, cachedMask, peerMask, peerValid, version[2];
    uint32_t entries, offset, endOffset, items, mask, sizes[3], offsets[3], indices[4];
};
enum Result : unsigned {
    ok, noTable, badTable, noPartition, badRange, badHeader, badEntry,
    changed, badDescriptor, badIndex, badCache
};

static inline Result inspect(const volatile uint32_t *base, Snapshot &s, bool extended = false)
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
        s.line = read(e + 16);
    }
    if (!length) return noPartition;
    uint32_t p = s.offset, hosts = read(p + 4);
    uint32_t end = read(p + 12), cached = read(p + 16);
    if (read(p) != 0x54525024 || (hosts != 1 && hosts != 0x10000) ||
        read(p + 8) != length || end < 32 || end > cached || cached > length ||
        (end & 3)) return badHeader;
    s.endOffset = end;
    uint32_t desc = 0;
    auto record = [&](uint32_t id, uint32_t data, uint32_t len, bool inCache) {
        if (id >= 478 && id <= 480) {
            unsigned k = id - 478;
            if (s.mask & (1u << k)) return false;
            s.mask |= 1u << k;
            if (inCache) s.cachedMask |= 1u << k;
            s.sizes[k] = len;
            s.offsets[k] = data;
            if (!k) desc = data;
        }
        // SMP2P APPS->MPSS 427+1, MPSS->APPS 435+0. Never read entries.
        if (extended && (id == 428 || id == 435)) {
            unsigned k = id == 435;
            if (s.peerMask & (1u << k)) return false;
            s.peerMask |= 1u << k;
            if (len >= 20 && read(data) == 0x504d5324 &&
                read(data + 8) == (k ? 1u : 0x10000u)) {
                s.version[k] = read(data + 4) & 255;
                if (s.version[k] == 1) {
                    s.peerValid |= 1u << k;
                    if (k && !inCache) { s.inbound = data; s.inboundBytes = len; }
                }
            }
        }
        return true;
    };
    for (uint32_t pos = 32; pos < end;) {
        if (end - pos < 16 || ++s.items > 1024) return badEntry;
        uint32_t tag = read(p + pos), size = read(p + pos + 4);
        uint32_t pad = read(p + pos + 8), skip = pad >> 16;
        pos += 16;
        if ((tag & 0xffff) != 0xa5a5 || skip > end - pos ||
            size > end - pos - skip || ((size | skip) & 3) ||
            (pad & 0xffff) > size) return badEntry;
        pos += skip;
        if (!record(tag >> 16, p + pos, size - (pad & 0xffff), false)) return badEntry;
        pos += size;
    }
    s.cachedBytes = length - cached;
    if (extended && s.cachedBytes) {
        if (!s.line || s.line > 4096 || (s.line & (s.line - 1)) || (cached & 3))
            return badCache;
        uint32_t stride = s.line < 16 ? 16 : s.line;
        for (uint32_t pos = length; pos > cached;) {
            if (pos - cached < stride || ++s.cachedItems > 1024) return badCache;
            pos -= stride;
            uint32_t tag = read(p + pos), size = read(p + pos + 4);
            uint32_t pad = read(p + pos + 8) & 0xffff;
            if ((tag & 0xffff) != 0xa5a5 || !size || (size & 3) ||
                size > pos - cached || pad > size) return badCache;
            pos -= size;
            if (!record(tag >> 16, p + pos, size - pad, true)) return badEntry;
        }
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

// H: estimate uncached GLINK allocations without taking the remote lock.
// A successful estimate is never permission to write to SMEM.
struct Layout {
    uint32_t length, start, limit, need, desc, tx;
};
enum Fit : unsigned { fits, invalidLayout, overlap, existing, tooSmall, unstable };
enum Row : unsigned { unusedRow, otherRow, targetRow, beyondSmem, touchesToc,
                      reversedHosts, wrongHosts, intersectsTarget, duplicateTarget, directoryPage };
using Trace = void (*)(unsigned, unsigned, uint32_t, uint32_t, uint32_t, Row);
static inline Fit estimate(const volatile uint32_t *base, const Snapshot &s, Layout &l, Trace trace = nullptr, unsigned sample = 0,
                           bool recognizeDirectory = false)
{
    l = {};
    auto read = [base](uint32_t off) { return base[off / 4]; };
    uint32_t p = s.offset;
    if (!p || (p & 7) || p > toc - 32 || !s.entries ||
        s.entries > (4096 - 32) / 48 || read(toc + 8) != s.entries) return invalidLayout;
    l.length = read(p + 8);
    l.start = read(p + 12);
    l.limit = read(p + 16);
    if (l.length > toc - p || l.start < 32 || l.start > l.limit ||
        l.limit > l.length || ((l.start | l.limit) & 7)) return invalidLayout;
    unsigned matches = 0;
    uint32_t targetHosts = read(p + 4);
    Fit first = fits;
    for (unsigned i = 0; i < s.entries; ++i) {
        uint32_t e = toc + 32 + i * 48;
        uint32_t off = read(e), len = read(e + 4), hosts = read(e + 12);
        // Classify only directory words. Never dereference the row's offset.
        Row row = otherRow;
        Fit error = fits;
        if (!len) row = unusedRow;
        else if (off >= bytes || len > bytes - off) {
            row = beyondSmem;
            error = invalidLayout;
        } else if (recognizeDirectory && i == 0 && off == toc &&
                   len == bytes - toc && hosts == 0xffffffffu) {
            // PVT1 row zero describes the reserved directory itself.
            // Keep toc as the upper bound for every allocatable range.
            row = directoryPage;
        } else if (off >= toc || len > toc - off) {
            row = touchesToc;
            error = invalidLayout;
        } else if (off == p && len == l.length) {
            if (hosts == targetHosts) {
                row = ++matches == 1 ? targetRow : duplicateTarget;
                if (matches > 1) error = invalidLayout;
            } else {
                row = hosts == ((targetHosts << 16) | (targetHosts >> 16))
                    ? reversedHosts : wrongHosts;
                error = overlap;
            }
        } else if (off < p + l.length && p < off + len) {
            row = intersectsTarget;
            error = overlap;
        }
        if (trace) trace(sample, i, off, len, hosts, row);
        if (first == fits && error != fits) first = error;
        if (!trace && first != fits) return first;
    }
    if (first != fits) return first;
    if (matches != 1) return invalidLayout;
    if (s.mask) return existing;
    l.need = 16 + 32 + 16 + 16384;
    if (l.limit - l.start < l.need) return tooSmall;
    if (read(p + 12) != l.start || read(p + 16) != l.limit ||
        l.limit != l.length - s.cachedBytes || read(toc + 8) != s.entries ||
        l.start != s.endOffset) return unstable;
    l.desc = p + l.start + 16;
    l.tx = l.desc + 32 + 16;
    return fits;
}

constexpr uint64_t smemBase = 0x86000000ULL;
struct Pages { unsigned managed, excluded, outside, unknown; };
template<class Valid, class Excluded>
static inline Pages checkPages(uint64_t first, uint64_t last, Valid valid, Excluded excluded)
{
    Pages r = {};
    for (uint64_t pa = smemBase; pa < smemBase + bytes; pa += 4096) {
        uint32_t pn = static_cast<uint32_t>(pa >> 12);
        if (valid(pn)) ++r.managed;
        else if (!first || last <= first || ((first | last) & 4095)) ++r.unknown;
        else if (pa < first || pa >= last) ++r.outside;
        else if (excluded(pn)) ++r.excluded;
        else ++r.unknown;
    }
    return r;
}
struct LockSample { uint32_t before, claim, confirm, after; };
enum LockResult : unsigned { busy, lostRace, lostOwner, released, stillOwned };
template<class Read, class Write, class Work>
static inline LockResult lockedOnce(Read read, Write write, LockSample &r, Work work)
{
    // No waiting, logging or dynamic allocation while holding mutex 3.
    r = {};
    r.before = read();
    if (r.before) return busy;
    write(1);
    r.claim = read();
    if (r.claim != 1) return lostRace;
    work();
    r.confirm = read();
    if (r.confirm != 1) return lostOwner;
    write(0);
    r.after = read();
    return r.after == 1 ? stillOwned : released;
}

template<class Read, class Write>
static inline LockResult tryOnce(Read read, Write write, LockSample &r)
{
    return lockedOnce(read, write, r, []() {});
}

constexpr uint32_t mpssOffset = 0xf3000, publishEnd = 0x4060;
enum Publish : unsigned { skipped, stale, ownerChanged, verifyFailed, committed, cursorFailed };
template<class Owner, class Fence>
static inline Publish publishEmpty(const volatile uint32_t *base, volatile uint32_t *part,
                                   Owner owns, Fence fence, bool smp = false)
{
    // K geometry only. Check the cursors before parsing, so a populated
    // partition never triggers a long item walk under the hardware lock.
    if (part[3] != 32 || part[4] != 0x94000 || part[1] != 0x10000 ||
        base[toc/4 + 2] != 12 || base[toc/4 + 8 + 7*12] != mpssOffset) return stale;
    Snapshot s = {};
    Layout l = {};
    if (inspect(base, s, true) != ok || s.offset != mpssOffset || s.line != 32 ||
        s.items || s.cachedBytes || estimate(base, s, l, nullptr, 0, true) != fits ||
        l.length != 0x94000 || l.start != 32 || l.limit != l.length ||
        l.desc != mpssOffset + 48 || l.tx != mpssOffset + 96 ||
        l.tx + 16384 != mpssOffset + publishEnd) return stale;
    if (!owns()) return ownerChanged;
    if (smp) {
        // 16-byte SMEM header, 340-byte SMP2P v1 payload, 4 bytes padding.
        // APPS -> MPSS, one master-kernel entry with all signals clear.
        constexpr uint32_t end = 392;
        constexpr uint32_t words[] = {
            (428u << 16) | 0xa5a5, 344, 4, 0,
            0x504d5324, 1, 0x10000, 0x10010, 0,
            0x7473616d, 0x6b2d7265, 0x656e7265, 0x6c
        };
        auto expected = [&](unsigned i) -> uint32_t {
            return i < sizeof(words)/sizeof(words[0]) ? words[i] : 0;
        };
        for (unsigned i = 8; i < end/4; ++i) part[i] = expected(i - 8);
        fence();
        for (unsigned i = 8; i < end/4; ++i)
            if (part[i] != expected(i - 8)) return verifyFailed;
        if (part[3] != 32 || part[4] != l.limit) return stale;
        if (!owns()) return ownerChanged;
        part[3] = end;
        fence();
        return part[3] == end ? committed : cursorFailed;
    }
    // Keep both entries invisible until all metadata and empty indices are valid.
    for (unsigned i = 8; i < publishEnd/4; ++i) part[i] = 0;
    part[8] = (478u << 16) | 0xa5a5;
    part[9] = 32;
    part[20] = (479u << 16) | 0xa5a5;
    part[21] = 16384;
    fence();
    if (part[8] != 0x01dea5a5 || part[9] != 32 || part[20] != 0x01dfa5a5 ||
        part[21] != 16384) return verifyFailed;
    for (unsigned i = 10; i < 24; ++i)
        if (i != 20 && i != 21 && part[i]) return verifyFailed;
    if (part[3] != 32 || part[4] != l.limit) return stale;
    if (!owns()) return ownerChanged;
    part[3] = publishEnd;
    fence();
    return part[3] == publishEnd ? committed : cursorFailed;
}

enum SendResult : unsigned { blocked, payloadMismatch, indexMismatch, notified };
template<class Fence, class Notify>
static inline SendResult sendVersion(const Snapshot &s, volatile uint32_t *part,
                                     Fence fence, Notify notify)
{
    // Only called for a fresh L publication by this boot's single producer.
    if (s.offset != mpssOffset || s.mask != 3 || s.cachedMask ||
        s.endOffset != publishEnd || s.sizes[0] != 32 || s.sizes[1] != 16384 ||
        s.offsets[0] != mpssOffset + 48 || s.offsets[1] != mpssOffset + 96 ||
        part[3] != publishEnd || part[12] || part[13] || part[14] || part[15])
        return blocked;
    part[24] = 1u << 16; // command 0, version 1, no optional features
    part[25] = 0;
    fence();
    if (part[24] != (1u << 16) || part[25]) return payloadMismatch;
    if (part[3] != publishEnd || part[12] || part[13]) return blocked;
    part[13] = 8;
    fence();
    if (part[13] != 8) return indexMismatch;
    fence();
    notify();
    return notified;
}

// Peek only the first unread, aligned command. Never advance the RX tail.
static inline bool peekVersion(const volatile uint32_t *base, const Snapshot &s,
                               uint32_t &header, uint32_t &features)
{
    uint32_t rx = s.offsets[2], len = s.sizes[2];
    if (s.offset != mpssOffset || s.mask != 7 || s.cachedMask ||
        s.offsets[0] != mpssOffset + 48 || rx < mpssOffset + publishEnd ||
        rx >= mpssOffset + 0x94000 || len > mpssOffset + 0x94000 - rx ||
        len < 16 || ((rx | len | s.indices[3]) & 7) ||
        s.indices[2] || !s.indices[3] || s.indices[3] >= len) return false;
    header = base[rx/4];
    features = base[rx/4 + 1];
    return (header & 0xffff) <= 1 && (header >> 16) != 0;
}

// N: SMP2P item 435, MPSS -> APPS. Read only the named SSR signal.
enum Signal : unsigned { absent, malformed, noSlave, foundSlave, moving };
static inline Signal slaveState(const volatile uint32_t *base, const Snapshot &s, uint32_t &state)
{
    state = 0;
    if (!(s.peerMask & 2)) return absent;
    if (!(s.peerValid & 2) || !s.inbound || (s.inbound & 3) ||
        s.inbound >= toc || s.inboundBytes > toc - s.inbound || s.inboundBytes < 20)
        return malformed;
    const volatile uint32_t *in = base + s.inbound/4;
    uint32_t counts = in[3], total = counts & 65535, used = counts >> 16;
    if (in[0] != 0x504d5324 || (in[1] & 255) != 1 || in[2] != 1 ||
        used > total || total > (s.inboundBytes - 20)/20 || used > 64) return malformed;
    for (unsigned i = 0; i < used; ++i) {
        auto entry = in + 5 + i*5;
        if (entry[0] == 0x76616c73 && entry[1] == 0x656b2d65 &&
            entry[2] == 0x6c656e72 && !(entry[3] & 255)) {
            uint32_t value = entry[4];
            if (in[3] != counts || entry[4] != value) return moving;
            state = value;
            return foundSlave;
        }
    }
    return in[3] == counts ? noSlave : moving;
}
static inline bool preFrameProbe(unsigned elapsed)
{
    return elapsed == 10 || (elapsed && elapsed <= 120 && elapsed % 30 == 0);
}
static inline bool publicationMode(unsigned probe) { return probe == 10 || probe == 11; }
}
