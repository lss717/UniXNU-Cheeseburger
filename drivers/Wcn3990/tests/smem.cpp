#include <cstring>
#include "../../CheeseburgerInput/CheeseburgerSmemProbe.h"
using namespace cb_smem;
static uint32_t mem[bytes / 4];
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
static Row rows[2];
static unsigned calls;
static void collect(unsigned sample, unsigned i, uint32_t, uint32_t, uint32_t, Row row)
{
    if (sample == 4 && i < 2) rows[i] = row;
    ++calls;
}
int main()
{
    {
        CHECK(rpmPvt1({0x200,0x6f8,0x900,0x6f8}));
        CHECK(!rpmPvt1({0x208,0x6f8,0x900,0x6f8}));
        uint32_t n = 99;
        CHECK(!rpmPending({0,0},{0,0},1784,n) && !n);
        CHECK(!rpmPending({8,32},{8,32},1784,n) && n == 24);
        CHECK(!rpmPending({1776,8},{1776,8},1784,n) && n == 16);
        CHECK(rpmPending({0,8},{0,16},1784,n) == 1 && !n);
        CHECK(rpmPending({8,8},{0,8},1784,n) == 1);
        CHECK(rpmPending({0,1784},{0,1784},1784,n) == 2);
        CHECK(rpmPending({4,8},{4,8},1784,n) == 2);
        uint32_t t[64] = {0x67727430, 2, 0x61703272, 0, 256, 0x72326170, 264, 256};
        RpmLayout r = {};
        CHECK(!rpmDirectory(t,r) && r.txBytes == 256 && r.rx == 264);
        t[6] = 260;
        CHECK(rpmDirectory(t,r) == 6 && !r.txBytes);
        t[6] = 0xfffffffc;
        CHECK(rpmDirectory(t,r) == 3);
        t[6] = 0x6e00;
        CHECK(rpmDirectory(t,r) == 3);
        t[6] = 264; t[5] = t[2];
        CHECK(rpmDirectory(t,r) == 4);
        t[5] = 0;
        CHECK(rpmDirectory(t,r) == 5);
        t[1] = 21;
        CHECK(rpmDirectory(t,r) == 2);
        t[0] = 0;
        CHECK(rpmDirectory(t,r) == 1);
        RpmLayout g = {0x200, 0x6f8, 0x900, 0x6f8};
        CHECK(rpmGate(g, {0,0}, {0,0}, {0,0}, {0,0}) == 0);
        CHECK(rpmGate(g, {0,0}, {0,0}, {0,8}, {0,8}) == 2);
        CHECK(rpmGate(g, {0,0}, {0,8}, {0,0}, {0,0}) == 1);
        CHECK(rpmGate({0x208, 0x6f8, 0x900, 0x6f8},
                      {0,0}, {0,0}, {0,0}, {0,0}) == 3);
        CHECK(rpmHeader(0, 1) == 0x10000);
        CHECK(rpmHeader(1, 1) == 0x10001);
        uint32_t cmd = 0, ver = 0, feat = 0;
        CHECK(rpmDecodeFrame(0x10000, 0, cmd, ver, feat) &&
              cmd == 0 && ver == 1 && feat == 0);
        CHECK(rpmDecodeFrame(0x10001, 0, cmd, ver, feat) &&
              cmd == 1 && ver == 1 && feat == 0);
        CHECK(rpmDecodeFrame(0x10001, 4, cmd, ver, feat) &&
              cmd == 1 && ver == 1 && feat == 4);
        CHECK(!rpmDecodeFrame(0x10002, 0, cmd, ver, feat));
        CHECK(!rpmDecodeFrame(0x20001, 0, cmd, ver, feat));
        CHECK(rpmAlign8(13) == 16);
        uint32_t fb = 0;
        CHECK(!rpmFrameBytes(0, 0, 0, fb) && fb == 8);
        CHECK(!rpmFrameBytes(1, 0, 0, fb) && fb == 8);
        CHECK(!rpmFrameBytes(2, 13, 0, fb) && fb == 24);
        CHECK(!rpmFrameBytes(2, 0x1000c, 0, fb) && fb == 24);
        CHECK(!rpmFrameBytes(9, 0, 40, fb) && fb == 56);
        CHECK(!rpmFrameBytes(12, 0, 4, fb) && fb == 24);
        CHECK(rpmFrameBytes(5, 0, 0, fb) == 1);
        CHECK(rpmFrameBytes(9, 0, 0x10001, fb) == 2);
        CHECK(rpmHeader(2, 1) == 0x10002);
        CHECK(rpmHeader(4, 3) == 0x30004);
    }
    Snapshot s = {};
    auto run = [&]() { return inspect(mem, s); };
    uint32_t *t = mem + toc / 4, *e = t + 8, *p = mem + 1024;
    CHECK(run() == noTable);
    t[0] = 0x434f5424;
    t[1] = 1;
    t[2] = 100;
    CHECK(run() == badTable);
    t[2] = 1;
    CHECK(run() == noPartition);
    e[3] = 0x10000;
    e[0] = 4096;
    e[1] = 0xffffffff;
    CHECK(run() == badRange);
    e[1] = 4096;
    CHECK(run() == badHeader);
    p[0] = 0x54525024;
    p[1] = 1;
    p[2] = p[4] = 4096;
    p[3] = 32;
    CHECK(run() == ok && !s.mask);
    unsigned pos = 8;
    for (unsigned i = 0; i < 3; ++i) {
        p[pos] = ((478 + i) << 16) | 0xa5a5;
        p[pos + 1] = i ? 64 : 32;
        pos += 4 + p[pos + 1] / 4;
    }
    p[3] = pos * 4;
    p[13] = 48;
    CHECK(run() == ok && s.mask == 7 && s.indices[1] == 48);
    p[13] = 64;
    CHECK(run() == badIndex);
    p[10] = 1;
    CHECK(run() == badDescriptor);
    p[10] = 0xffff0000;
    CHECK(run() == badEntry);
    p[10] = 0;
    p[9] = 0xfffffffc;
    CHECK(run() == badEntry);
    for (unsigned len = 0; len < 4096; ++len) {
        p[3] = len;
        if (len != 32) CHECK(run() != ok);
    }
    p[3] = 32;
    auto extended = [&]() { return inspect(mem, s, true); };
    CHECK(extended() == ok && !s.cachedItems);
    p[4] = 4096 - 128;
    CHECK(extended() == badCache);
    e[4] = 64;
    uint32_t *hdr = p + 1024 - 16;
    hdr[0] = (435u << 16) | 0xa5a5;
    hdr[1] = 64;
    hdr[-16] = 0x504d5324;
    hdr[-15] = 1;
    hdr[-14] = 1;
    CHECK(run() == ok && !s.peerMask);
    CHECK(extended() == ok && s.peerValid == 2 && s.cachedItems == 1);
    hdr[-14] = 0;
    CHECK(extended() == ok && s.peerMask == 2 && !s.peerValid);
    hdr[1] = 68;
    CHECK(extended() == badCache);
    hdr[1] = 64;
    hdr[0] = (480u << 16) | 0xa5a5;
    CHECK(extended() == ok && s.cachedMask == 4 && s.sizes[2] == 64);
    p[3] = 32 + 16 + 32;
    p[8] = (428u << 16) | 0xa5a5;
    p[9] = 32;
    p[12] = 0x504d5324;
    p[13] = 1;
    p[14] = 0x10000;
    CHECK(extended() == ok && s.peerValid == 1 && s.mask == 4);
    hdr[0] = (428u << 16) | 0xa5a5;
    CHECK(extended() == badEntry);
    e[4] = 63;
    CHECK(extended() == badCache);
    Layout l = {};
    e[4] = 32;
    p[1] = e[3];
    p[3] = 32;
    p[4] = p[2] = e[1] = 32 + 16448;
    CHECK(extended() == ok && estimate(mem, s, l) == fits);
    CHECK(l.desc == 4096 + 48 && l.tx == 4096 + 96 && l.tx + 16384 == 4096 + e[1]);
    p[4] -= 8;
    CHECK(estimate(mem, s, l) == tooSmall);
    p[4] += 8;
    t[2] = 2;
    e[12] = 4096 + 32;
    e[13] = 64;
    CHECK(extended() == ok && estimate(mem, s, l) == overlap);
    e[12] = toc - 32;
    CHECK(estimate(mem, s, l) == invalidLayout);
    auto trace = [&]() { calls = 0; return estimate(mem, s, l, collect, 4); };
    CHECK(trace() == invalidLayout && calls == 2 && rows[0] == targetRow && rows[1] == touchesToc);
    e[12] = 0xfffffff0;
    CHECK(trace() == invalidLayout && rows[1] == beyondSmem);
    e[12] = e[0];
    e[13] = e[1];
    e[15] = e[3];
    CHECK(trace() == invalidLayout && rows[1] == duplicateTarget);
    e[15] = 1;
    CHECK(trace() == overlap && rows[1] == reversedHosts);
    e[15] = 7;
    CHECK(trace() == overlap && rows[1] == wrongHosts);
    e[13] = 64;
    CHECK(trace() == overlap && rows[1] == intersectsTarget);
    e[12] = 4096 + e[1];
    CHECK(trace() == fits && rows[1] == otherRow);
    e[15] = 0;
    CHECK(estimate(mem, s, l) == fits);
    s.mask = 1;
    CHECK(estimate(mem, s, l) == existing);
    s.mask = 0;
    e[12] += 64;
    p[4] = p[2] = e[1] += 64;
    p[3] += 8;
    CHECK(estimate(mem, s, l) == unstable);
    // Identical directory fields from device I samples 2, 3 and 4.
    const uint32_t observed[][3] = {
        {0x1ff000, 0x1000, 0xffffffffu},
        {0x1cf000, 0x30000, 0x20000u},
        {0x19f000, 0x30000, 0x30000u},
        {0x193000, 0xc000, 0x30002u},
        {0x18f000, 0x4000, 0x80000u},
        {0x18b000, 0x4000, 0x80007u},
        {0x187000, 0x4000, 0x80001u},
        {0xf3000, 0x94000, 0x10000u},
        {0xd3000, 0x20000, 0x20001u},
        {0xc3000, 0x10000, 0x30001u},
        {0xc1000, 0x2000, 0x90001u},
        {0x0, 0xc1000, 0xffffffffu},
    };
    t[2] = 12;
    for (unsigned i = 0; i < 12; ++i) {
        e[12*i] = observed[i][0];
        e[12*i+1] = observed[i][1];
        e[12*i+3] = observed[i][2];
    }
    p = mem + 0xf3000/4;
    p[0] = 0x54525024;
    p[1] = 0x10000;
    p[2] = p[4] = 0x94000;
    p[3] = 32;
    CHECK(extended() == ok && trace() == invalidLayout && rows[0] == touchesToc);
    auto j = [&]() { return estimate(mem, s, l, collect, 4, true); };
    CHECK(j() == fits && rows[0] == directoryPage);
    CHECK(l.desc == 0xf3030 && l.tx == 0xf3060 && l.tx + 16384 == 0xf7060);
    CHECK(l.limit - l.start - l.need == 0x8ffa0);
    auto owner = []() { return true; };
    auto fence = []() {};
    e[7*12+4] = 32;
    p[8] = 0xcafe;
    CHECK(publishEmpty(mem, p, []() { return false; }, fence) == ownerChanged);
    CHECK(p[8] == 0xcafe && p[3] == 32);
    p[4] -= 32;
    CHECK(publishEmpty(mem, p, owner, fence) == stale && p[8] == 0xcafe);
    p[4] += 32;
    CHECK(publishEmpty(mem, p, owner, [&]() { p[20] = 0; }) == verifyFailed && p[3] == 32);
    unsigned reads = 0;
    CHECK(publishEmpty(mem, p, [&]() { return ++reads == 1; }, fence) == ownerChanged && p[3] == 32);
    p[98] = 0xbeef;
    CHECK(publishEmpty(mem, p, owner, [&]() { p[21] = 1; }, true) == verifyFailed && p[3] == 32);
    CHECK(publishEmpty(mem, p, owner, fence, true) == committed);
    CHECK(extended() == ok && s.peerValid == 1 && s.items == 1 && s.endOffset == 392);
    CHECK(p[9] == 344 && p[10] == 4 && p[15] == 0x10010 && !p[16]);
    CHECK(!std::memcmp(p+17, "master-kernel", 14) && !p[21] && !p[97] && p[98] == 0xbeef);
    CHECK(publishEmpty(mem, p, owner, fence, true) == stale && p[3] == 392);
    p[3] = 32;
    p[publishEnd/4] = 0xbeef;
    p[publishEnd/4-1] = 0xcafe;
    CHECK(publishEmpty(mem, p, owner, fence) == committed);
    CHECK(p[publishEnd/4] == 0xbeef && !p[publishEnd/4-1]);
    CHECK(extended() == ok && s.items == 2 && s.mask == 3 && s.endOffset == publishEnd);
    CHECK(s.sizes[0] == 32 && s.sizes[1] == 16384 && !s.sizes[2]);
    unsigned bells = 0;
    auto ring = [&]() { ++bells; };
    CHECK(sendVersion(s, p, [&]() { p[24] = 0; }, ring) == payloadMismatch && !bells && !p[13]);
    CHECK(sendVersion(s, p, fence, ring) == notified && bells == 1);
    CHECK(p[24] == 0x10000 && p[25] == 0 && p[13] == 8 && !p[12]);
    CHECK(sendVersion(s, p, fence, ring) == blocked && bells == 1);
    uint32_t h = 0, features = 0;
    CHECK(!peekVersion(mem, s, h, features));
    auto reply = s;
    reply.mask = 7;
    reply.offsets[2] = mpssOffset + publishEnd + 16;
    reply.sizes[2] = 16384;
    reply.indices[3] = 8;
    p[publishEnd/4+4] = 0x10001;
    CHECK(peekVersion(mem, reply, h, features) && h == 0x10001);
    p[publishEnd/4+4] = 0x10000;
    CHECK(peekVersion(mem, reply, h, features) && h == 0x10000);
    reply.indices[3] = 4;
    CHECK(!peekVersion(mem, reply, h, features));
    reply.indices[3] = 8;
    reply.offsets[2] = 0xfffffff8;
    CHECK(!peekVersion(mem, reply, h, features));
    p[24] = 0xcafe;
    CHECK(publishEmpty(mem, p, owner, fence) == stale && p[24] == 0xcafe);
    p[3] = 32;
    CHECK(extended() == ok);
    e[3] = 0;
    CHECK(j() == invalidLayout);
    e[3] = 0xffffffffu;
    e[1] -= 4;
    CHECK(j() == invalidLayout);
    e[1] += 4;
    e[0] -= 4;
    CHECK(j() == invalidLayout);
    e[0] = toc;
    e[12] = toc;
    e[13] = 4096;
    e[15] = 0xffffffffu;
    CHECK(j() == invalidLayout && rows[1] == touchesToc);
    e[12] = s.offset + 8;
    CHECK(j() == overlap);
    auto no = [](uint32_t) { return false; };
    auto yes = [](uint32_t) { return true; };
    CHECK(checkPages(0x180000000ULL, 0x280000000ULL, no, no).outside == 512);
    CHECK(checkPages(0x80000000, 0xa0000000, no, yes).excluded == 512);
    CHECK(checkPages(0x80000000, 0xa0000000, no, no).unknown == 512);
    CHECK(checkPages(0, 0, no, no).unknown == 512);
    CHECK(checkPages(0x80000000, 0xa0000000,
        [](uint32_t pn) { return pn == 0x861ff; }, yes).managed == 1);
    LockSample result = {};
    unsigned writes = 0;
    auto simulate = [&](unsigned a, unsigned b, unsigned c, unsigned d) {
        unsigned values[] = {a,b,c,d}, n = 0;
        writes = 0;
        return tryOnce([&]() { return values[n++]; },
                       [&](uint32_t v) { writes = writes * 10 + 1 + v; }, result);
    };
    CHECK(simulate(1,0,0,0) == busy && !writes);
    CHECK(simulate(0,2,0,0) == lostRace && writes == 2);
    CHECK(simulate(0,1,3,0) == lostOwner && writes == 2);
    CHECK(simulate(0,1,1,0) == released && writes == 21);
    CHECK(simulate(0,1,1,2) == released && writes == 21);
    CHECK(simulate(0,1,1,1) == stillOwned && writes == 21);
    CHECK(!publicationMode(13));
    unsigned early = 0;
    for (unsigned t = 0; t < 300; ++t) early += preFrameProbe(t);
    CHECK(early == 5 && preFrameProbe(10) && preFrameProbe(120) && !preFrameProbe(0));
    CHECK(!publicationMode(12) && publicationMode(10) && publicationMode(11));
    Snapshot n = {};
    uint32_t state = 0;
    CHECK(slaveState(mem, n, state) == absent);
    n.peerMask = n.peerValid = 2;
    n.inbound = 4096;
    n.inboundBytes = 40;
    uint32_t *in = mem + 1024;
    in[0] = 0x504d5324; in[1] = in[2] = 1; in[3] = 0x10001;
    in[5] = 0x76616c73; in[6] = 0x656b2d65; in[7] = 0x6c656e72; in[8] = 0; in[9] = 2;
    CHECK(slaveState(mem, n, state) == foundSlave && state == 2);
    in[8] = 1;
    CHECK(slaveState(mem, n, state) == noSlave && state == 0);
    in[3] = 0x20001;
    CHECK(slaveState(mem, n, state) == malformed);
    n.inbound = toc - 4;
    CHECK(slaveState(mem, n, state) == malformed);
    return 0;
}
