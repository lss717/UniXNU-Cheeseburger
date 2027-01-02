// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "RpmEbsImage.h"
#include "RpmEbsStatus.h"
#include "RpmEbsHandoff.h"

static void put16(std::vector<uint8_t> &v, size_t off, uint16_t x)
{
    v[off] = static_cast<uint8_t>(x);
    v[off + 1] = static_cast<uint8_t>(x >> 8);
}

static void put32(std::vector<uint8_t> &v, size_t off, uint32_t x)
{
    v[off] = static_cast<uint8_t>(x);
    v[off + 1] = static_cast<uint8_t>(x >> 8);
    v[off + 2] = static_cast<uint8_t>(x >> 16);
    v[off + 3] = static_cast<uint8_t>(x >> 24);
}

static std::vector<uint8_t> make_pe(uint8_t fill = 0x5a)
{
    std::vector<uint8_t> v(0x2000, 0);
    v[0] = 'M'; v[1] = 'Z';
    const uint32_t pe = 0x80;
    put32(v, 0x3c, pe);
    v[pe] = 'P'; v[pe + 1] = 'E'; v[pe + 2] = 0; v[pe + 3] = 0;
    put16(v, pe + 4, 0xaa64);
    put16(v, pe + 6, 1);
    put16(v, pe + 20, 0xf0);
    put32(v, pe + 24, 0x20b);
    put32(v, pe + 24 + 56, 0x2000);
    const size_t sec = pe + 24 + 0xf0;
    std::memcpy(&v[sec], ".text\0\0\0", 8);
    put32(v, sec + 8, 0x180);
    put32(v, sec + 12, 0x1000);
    put32(v, sec + 16, 0x180);
    put32(v, sec + 20, 0x200);
    for (size_t i = 0; i < 0x180; ++i) v[0x200 + i] = static_cast<uint8_t>(fill + i);
    return v;
}

static void sha(const std::vector<uint8_t> &v, uint8_t out[32])
{
    RpmSha256(v.data(), static_cast<RPM_SHA_U64>(v.size()), out);
}


static bool xnu_parse_boot_arg_u32_reference(const char *args, const char *name,
                                             uint32_t *out)
{
    const size_t name_len = std::strlen(name);
    const char *p = args;
    while (p != nullptr && *p != 0) {
        while (*p != 0 && std::isspace(static_cast<unsigned char>(*p))) ++p;
        if (*p == 0) break;
        const char *token = p;
        while (*p != 0 && !std::isspace(static_cast<unsigned char>(*p)) && *p != '=') ++p;
        const size_t token_len = static_cast<size_t>(p - token);
        if (token_len == name_len && std::memcmp(token, name, name_len) == 0) {
            long long value = 0;
            if (*p == '=') {
                char *end = nullptr;
                value = std::strtoll(p + 1, &end, 0);
                if (end == p + 1) return false;
            } else {
                value = 1; // XNU PE_parse_boot_argn boolean-argument form
            }
            if (out != nullptr) *out = static_cast<uint32_t>(value);
            return true;
        }
        while (*p != 0 && !std::isspace(static_cast<unsigned char>(*p))) ++p;
    }
    return false;
}

static void test_real_entry_words()
{
    const uint8_t npa[4] = {0xfd, 0x7b, 0xbf, 0xa9};
    const uint8_t glink[4] = {0xed, 0x0d, 0x00, 0x14};
    assert(RpmEbsLoad32(npa) == 0xa9bf7bfdu);
    assert(RPM_EBS_NPA_ENTRY_WORD == 0xa9bf7bfdu);
    assert(RpmEbsLoad32(npa) != 0xfd7bbfa9u);
    assert(RpmEbsLoad32(glink) == RPM_EBS_GLINK_TRAMPOLINE_WORD);
    assert(RpmEbsGlinkEntryIsTrampoline(0x14000dedu) == 1u);
    assert(RpmEbsGlinkEntryIsTrampoline(0x14000decu) == 0u);
}

static void test_pe_identity_and_runtime_differences()
{
    std::vector<uint8_t> source = make_pe(0x37);
    uint8_t expected[32];
    sha(source, expected);
    std::vector<uint8_t> loaded(0x2000, 0);
    std::memcpy(&loaded[0x1000], &source[0x200], 0x180);

    const uint64_t handle = 0x1111222233334444ull;
    const uint64_t base = 0x0000000070000000ull;
    RPM_EBS_IMAGE_RECORD rec = {};
    assert(RpmEbsImageRecordBuildWithIdentity(
        &rec, RPM_EBS_IMAGE_KIND_NPA, handle, source.data(), source.size(),
        loaded.data(), base, loaded.size(), base + 0x100, 7u,
        expected, source.size()) == 1);
    assert(rec.Valid == 1u && rec.TextRva == 0x1000u && rec.TextSize == 0x180u);
    assert(std::memcmp(rec.RawFileSha256, expected, 32) == 0);
    assert(RpmEbsImageRecordValidate(&rec, handle, base, loaded.size(),
                                     base + 0x100, loaded.data()) == 1);

    // Normal runtime initialization and relocation alter data outside .text.
    loaded[0x100] = 0xa5;
    loaded[0x110] = 0x5a;
    uint8_t whole_runtime[32];
    sha(loaded, whole_runtime);
    assert(std::memcmp(whole_runtime, expected, 32) != 0);
    assert(RpmEbsImageRecordValidate(&rec, handle, base, loaded.size(),
                                     base + 0x100, loaded.data()) == 1);

    // A changed code byte is rejected; restoring it is accepted again.
    loaded[0x1000] ^= 0x01;
    assert(RpmEbsImageRecordValidate(&rec, handle, base, loaded.size(),
                                     base + 0x100, loaded.data()) == 0);
    loaded[0x1000] ^= 0x01;

    // Unload/reuse: invalidation removes the identity, and a new load gets a
    // new handle/serial even if it reuses the same address and same code.
    RpmEbsImageRecordInvalidate(&rec, handle, base);
    assert(rec.Valid == 0u);
    assert(RpmEbsImageRecordValidate(&rec, handle, base, loaded.size(),
                                     base + 0x100, loaded.data()) == 0);
    RPM_EBS_IMAGE_RECORD reused = {};
    assert(RpmEbsImageRecordBuildWithIdentity(
        &reused, RPM_EBS_IMAGE_KIND_NPA, 0x9999u, source.data(), source.size(),
        loaded.data(), base, loaded.size(), base + 0x100, 8u,
        expected, source.size()) == 1);
    assert(RpmEbsImageRecordValidate(&reused, 0x9999u, base, loaded.size(),
                                     base + 0x100, loaded.data()) == 1);
    assert(RpmEbsImageRecordValidate(&reused, handle, base, loaded.size(),
                                     base + 0x100, loaded.data()) == 0);

    // File-hash rejection, truncation, and malformed section tables fail closed.
    uint8_t bad_expected[32]; std::memcpy(bad_expected, expected, 32); bad_expected[0] ^= 1;
    RPM_EBS_IMAGE_RECORD bad = {};
    assert(RpmEbsImageRecordBuildWithIdentity(
        &bad, RPM_EBS_IMAGE_KIND_NPA, handle, source.data(), source.size(),
        loaded.data(), base, loaded.size(), base + 0x100, 9u,
        bad_expected, source.size()) == 0);
    std::vector<uint8_t> truncated = source; truncated.resize(0x100);
    assert(RpmEbsImageRecordBuildWithIdentity(
        &bad, RPM_EBS_IMAGE_KIND_NPA, handle, truncated.data(), truncated.size(),
        loaded.data(), base, loaded.size(), base + 0x100, 9u,
        expected, source.size()) == 0);
    std::vector<uint8_t> corrupt = source; corrupt[0x80 + 6] = 0xff;
    assert(RpmEbsImageParseTextSection(corrupt.data(), corrupt.size(), &rec.TextRva, &rec.TextSize) == 0);
}

static void make_sealed_record(RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE], uint64_t nonce)
{
    RPM_EBS_U8 npa[32] = {1};
    RPM_EBS_U8 glink[32] = {2};
    assert(RpmEbsCaptureInit(record, nonce, 0x70000000ull, RPM_EBS_NPA_IMAGE_SIZE,
                             npa, 0x70100000ull, RPM_EBS_GLINK_IMAGE_SIZE, glink) == 1u);
    assert(RpmEbsCaptureBeginAttempt(record, 1u, 100u) == 1u);
    assert(RpmEbsCaptureRecordBoundary(record, 1u, RPM_EBS_STAGE_GLINK_BEFORE, 110u,
                                       0x70100000ull, 0x70101464ull, 1u, nullptr) == 1u);
    assert(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 120u, 0u) == 1u);
    assert(RpmEbsCaptureSeal(record) == 1u);
}

static void test_status_and_handoff_failures()
{
    assert(RpmEbsBootArgIsOne("cb-rebs=1", "cb-rebs") == 1);
    assert(RpmEbsBootArgIsOne("x cb-rebs=1 y", "cb-rebs") == 1);
    assert(RpmEbsBootArgIsOne("\tcb-rebs=1\t", "cb-rebs") == 1);
    assert(RpmEbsBootArgIsOne("cb-rebs=0", "cb-rebs") == 0);
    assert(RpmEbsBootArgIsOne("xcb-rebs=1", "cb-rebs") == 0);
    assert(RpmEbsBootArgIsOne("cb-rebs=10", "cb-rebs") == 0);
    assert(RpmEbsBootArgIsOne("cb-rebs= 1", "cb-rebs") == 0);
    assert(RpmEbsBootArgIsOne("cb-rebs", "cb-rebs") == 0);
    assert(RpmEbsBootArgIsOne(nullptr, "cb-rebs") == 0);

    /* Independent reference for the XNU parser used by the reader: the actual
       parser accepts cb-rebs=1 (and boolean/hex forms), while the reader also
       requires the exact DarwinBoot token so unsupported spellings stay silent. */
    uint32_t parsed = 0U;
    assert(xnu_parse_boot_arg_u32_reference("x cb-rebs=1 y", "cb-rebs", &parsed) && parsed == 1U);
    assert(xnu_parse_boot_arg_u32_reference("cb-rebs=10", "cb-rebs", &parsed) && parsed == 10U);
    assert(!xnu_parse_boot_arg_u32_reference("xcb-rebs=1", "cb-rebs", &parsed));
    assert(xnu_parse_boot_arg_u32_reference("cb-rebs", "cb-rebs", &parsed) && parsed == 1U);
    assert(!RpmEbsBootArgIsOne("cb-rebs", "cb-rebs"));

    RPM_EBS_STATUS s = {};
    RpmEbsStatusInit(&s);
    s.ProtocolStage = RPM_EBS_STAGE_EBS_BEGIN;
    s.ProtocolFailure = RPM_EBS_FAIL_ENTRY_WORD_MISMATCH;
    s.BootNonce = 0x1122334455667788ull;
    s.DarwinResult = RPM_EBS_DARWIN_RESULT_COPIED;
    s.DarwinFailure = RPM_EBS_FAIL_NONE;
    RPM_EBS_U8 raw[RPM_EBS_STATUS_SIZE];
    std::memset(raw, 0xcc, sizeof(raw));
    RpmEbsStatusEncode(&s, raw);
    RPM_EBS_STATUS decoded = {};
    assert(RpmEbsStatusDecode(raw, sizeof(raw), &decoded) == 1);
    assert(decoded.Magic == RPM_EBS_STATUS_MAGIC);
    assert(decoded.ProtocolStage == s.ProtocolStage);
    assert(decoded.ProtocolFailure == s.ProtocolFailure);
    assert(decoded.BootNonce == s.BootNonce);
    std::memset(raw, 0, sizeof(raw));
    assert(RpmEbsStatusDecode(raw, sizeof(raw), &decoded) == 0); // not filled != filled failure
    assert(RpmEbsStatusDecode(raw, sizeof(raw) - 1, &decoded) == 0);

    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE] = {};
    const uint64_t nonce = 0xfeedfacecafebeefull;
    make_sealed_record(record, nonce);
    RPM_EBS_CAPTURE_PROTOCOL p = {};
    p.Signature = RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE;
    p.Version = RPM_EBS_CAPTURE_PROTOCOL_VERSION;
    p.Size = RPM_EBS_CAPTURE_SIZE;
    p.State = RPM_EBS_PROTOCOL_STATE_SEALED;
    p.RecordAddress = (uint64_t)(uintptr_t)record;
    p.BootNonce = nonce;
    RPM_EBS_U8 dest[RPM_EBS_CAPTURE_SIZE];
    std::memset(dest, 0xa5, sizeof(dest));
    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), nullptr, nullptr) == RPM_EBS_FAIL_PROTOCOL_NOT_FOUND);
    assert(dest[0] == 0u);
    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), &p, record) == RPM_EBS_FAIL_NONE);
    assert(std::memcmp(dest, record, sizeof(dest)) == 0);

    RPM_EBS_CAPTURE_PROTOCOL badp = p; badp.Signature ^= 1;
    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), &badp, record) == RPM_EBS_FAIL_PROTOCOL_BAD_SIGNATURE);
    badp = p; badp.State = RPM_EBS_PROTOCOL_STATE_CAPTURING;
    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), &badp, record) == RPM_EBS_FAIL_PROTOCOL_NOT_READY);
    badp = p; badp.BootNonce ^= 1;
    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), &badp, record) == RPM_EBS_FAIL_NONCE_MISMATCH);
    std::vector<RPM_EBS_U8> corrupt(record, record + sizeof(record));
    corrupt[300] ^= 0x5au;
    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), &p, corrupt.data()) == RPM_EBS_FAIL_IMAGE_INSTANCE_INVALID);
    RPM_EBS_CAPTURE_PROTOCOL corrupt_proto = p;
    corrupt_proto.RecordAddress = (uint64_t)(uintptr_t)corrupt.data();
    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), &corrupt_proto, corrupt.data()) == RPM_EBS_FAIL_CRC_BAD);
}

int main()
{
    test_real_entry_words();
    test_pe_identity_and_runtime_differences();
    test_status_and_handoff_failures();
    std::puts("PASS: R2.40 image identity, endian traps, staged status, bootarg and handoff failures");
    return 0;
}
