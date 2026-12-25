#include "../../CheeseburgerInput/CheeseburgerSmemProbe.h"
using namespace cb_smem;
static uint32_t mem[bytes / 4];
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
int main()
{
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
    return 0;
}
