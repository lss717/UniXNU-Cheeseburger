// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "RpmEbsCapture.h"
#include "RpmEbsHandoff.h"
#include "RpmEbsImage.h"
#include "RpmEbsStatus.h"

static constexpr uint64_t kNpaBase = 0x0000000070000000ull;
static constexpr uint64_t kGlinkBase = 0x0000000070100000ull;
static constexpr uint64_t kNonce = 0x0123456789abcdefull;
static_assert(sizeof(RPM_EBS_STATUS) == RPM_EBS_STATUS_SIZE, "status sidecar layout");

static void hexbytes(const char *hex, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        auto nib = [](char c) -> unsigned {
            if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
            assert(false); return 0U;
        };
        out[i] = static_cast<uint8_t>((nib(hex[i * 2]) << 4) | nib(hex[i * 2 + 1]));
    }
}

static void actual_raw_hashes(RPM_EBS_U8 npa[32], RPM_EBS_U8 glink[32])
{
    std::memcpy(npa, RpmEbsImageExpectedFileSha256(RPM_EBS_IMAGE_KIND_NPA), 32);
    std::memcpy(glink, RpmEbsImageExpectedFileSha256(RPM_EBS_IMAGE_KIND_GLINK), 32);
}

static RPM_EBS_READ_SET empty_reads()
{
    RPM_EBS_READ_SET r = {};
    r.ContextValid = 1U;
    r.Context = 0x123456789abcdef0ull;
    r.ListValidMask = 0x0fU;
    r.CountFirst[3] = r.CountSecond[3] = 50U;
    r.MessageIdFirst = r.MessageIdSecond = 42U;
    r.ScalarValidMask = 0x03U;
    return r;
}

static void build_sealed(RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE],
                         const RPM_EBS_U8 npa[32], const RPM_EBS_U8 glink[32])
{
    const RPM_EBS_READ_SET reads = empty_reads();
    assert(RpmEbsCaptureInit(record, kNonce, kNpaBase, RPM_EBS_NPA_IMAGE_SIZE,
                             npa, kGlinkBase, RPM_EBS_GLINK_IMAGE_SIZE, glink) == 1U);
    assert(RpmEbsCaptureBeginAttempt(record, 1U, 100U) == 1U);
    assert(RpmEbsCaptureRecordBoundary(record, 1U, RPM_EBS_STAGE_NPA_BEFORE, 101U,
                                       kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA,
                                       1U, &reads) == 1U);
    assert(RpmEbsCaptureRecordBoundary(record, 1U, RPM_EBS_STAGE_NPA_AFTER, 102U,
                                       kNpaBase, kNpaBase + RPM_EBS_NPA_CALLBACK_RVA,
                                       1U, &reads) == 1U);
    assert(RpmEbsCaptureRecordBoundary(record, 1U, RPM_EBS_STAGE_GLINK_BEFORE, 103U,
                                       kGlinkBase, kGlinkBase + RPM_EBS_GLINK_CALLBACK_RVA,
                                       1U, nullptr) == 1U);
    assert(RpmEbsCaptureRecordBoundary(record, 1U, RPM_EBS_STAGE_GLINK_AFTER, 104U,
                                       kGlinkBase, kGlinkBase + RPM_EBS_GLINK_CALLBACK_RVA,
                                       1U, nullptr) == 1U);
    assert(RpmEbsCaptureFinishAttempt(record, 1U, 1U, 110U, 0U) == 1U);
    assert(RpmEbsCaptureSeal(record) == 1U);
}

static void test_fv_guid_discrimination()
{
    const uint8_t *dalsys = RpmEbsImageExpectedFvGuid(RPM_EBS_IMAGE_KIND_DALSYS);
    const uint8_t *npa = RpmEbsImageExpectedFvGuid(RPM_EBS_IMAGE_KIND_NPA);
    const uint8_t *glink = RpmEbsImageExpectedFvGuid(RPM_EBS_IMAGE_KIND_GLINK);
    assert(RpmEbsImageKindForFvGuid(dalsys) == RPM_EBS_IMAGE_KIND_DALSYS);
    assert(RpmEbsImageKindForFvGuid(npa) == RPM_EBS_IMAGE_KIND_NPA);
    assert(RpmEbsImageKindForFvGuid(glink) == RPM_EBS_IMAGE_KIND_GLINK);

    /* Real A FFS GUID bytes for the other 0xc000 modules. */
    uint8_t other[16];
    hexbytes("5772cf80ab87f947a3fed50b76d89541", other, 16); assert(RpmEbsImageKindForFvGuid(other) == 0U); // PcdDxe
    hexbytes("23bd327a35f7574faa1a447d2fe3be0d", other, 16); assert(RpmEbsImageKindForFvGuid(other) == 0U); // SPI
    hexbytes("cf622e2dcf9eb743821994e7fc713dfe", other, 16); assert(RpmEbsImageKindForFvGuid(other) == 0U); // UsbKbDxe
    hexbytes("a7b4b49fc042cd4b85409bcc6711f83e", other, 16); assert(RpmEbsImageKindForFvGuid(other) == 0U); // UsbMassStorageDxe
    hexbytes("9ef3a11ffffeae4abd7b38a070a3b609", other, 16); assert(RpmEbsImageKindForFvGuid(other) == 0U); // PartitionDxe
    hexbytes("eba74279d5b72e4eb908831e4de55b58", other, 16); other[0] ^= 1U;
    assert(RpmEbsImageKindForFvGuid(other) == 0U);
}

static void test_first_and_final_failure_are_distinct()
{
    RPM_EBS_STATUS s = {};
    RpmEbsStatusInit(&s);
    s.ProtocolFailure = RPM_EBS_FAIL_LOAD_RECORD_REJECTED;
    s.ProtocolFinalFailure = RPM_EBS_FAIL_IMAGE_RECORD_MISSING;
    RPM_EBS_U8 raw[RPM_EBS_STATUS_SIZE];
    RpmEbsStatusEncode(&s, raw);
    RPM_EBS_STATUS d = {};
    assert(RpmEbsStatusDecode(raw, sizeof(raw), &d) == 1);
    assert(d.ProtocolFailure == RPM_EBS_FAIL_LOAD_RECORD_REJECTED);
    assert(d.ProtocolFinalFailure == RPM_EBS_FAIL_IMAGE_RECORD_MISSING);
    RpmEbsStatusInit(&s);
    assert(s.ProtocolFailure == RPM_EBS_FAIL_NOT_RUN);
    assert(s.ProtocolFinalFailure == RPM_EBS_FAIL_NOT_RUN);
}

static void test_identity_semantics_end_to_end()
{
    RPM_EBS_U8 npa[32], glink[32];
    actual_raw_hashes(npa, glink);
    RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
    RPM_EBS_U8 dest[RPM_EBS_CAPTURE_SIZE];
    build_sealed(record, npa, glink);

    RPM_EBS_CAPTURE_PROTOCOL proto = {};
    proto.Signature = RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE;
    proto.Version = RPM_EBS_CAPTURE_PROTOCOL_VERSION;
    proto.Size = RPM_EBS_CAPTURE_SIZE;
    proto.State = RPM_EBS_PROTOCOL_STATE_SEALED;
    proto.RecordAddress = (RPM_EBS_P_U64)(uintptr_t)record;
    proto.BootNonce = kNonce;

    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), &proto, record) == RPM_EBS_FAIL_NONE);
    RPM_EBS_ASSESSMENT a = {};
    assert(RpmEbsCaptureAssess(dest, kNonce, npa, glink, &a) == 1U);
    assert(a.FormatValid == 1U && a.Sealed == 1U && a.CrcValid == 1U);
    assert(a.ImageIdentityValid == 1U && a.CaptureComplete == 1U);

    /* A sealed/CRC-valid record carrying a .text-style digest instead of the
       raw PE digest must fail identity, not be accepted on CRC alone. */
    RPM_EBS_U8 text_like_npa[32], text_like_glink[32];
    std::memcpy(text_like_npa, npa, 32); std::memcpy(text_like_glink, glink, 32);
    text_like_npa[0] ^= 0xa5U; text_like_glink[0] ^= 0x5aU;
    RPM_EBS_U8 wrong[RPM_EBS_CAPTURE_SIZE];
    build_sealed(wrong, text_like_npa, text_like_glink);
    proto.RecordAddress = (RPM_EBS_P_U64)(uintptr_t)wrong;
    assert(RpmEbsHandoffValidateAndCopyReason(dest, sizeof(dest), &proto, wrong) == RPM_EBS_FAIL_NONE);
    RPM_EBS_ASSESSMENT bad = {};
    assert(RpmEbsCaptureAssess(dest, kNonce, npa, glink, &bad) == 1U);
    assert(bad.FormatValid == 1U && bad.CrcValid == 1U);
    assert(bad.ImageIdentityValid == 0U);
    assert((bad.Blockers & RPM_EBS_BLOCK_CALLBACK_IDENTITY) != 0U);
}

int main()
{
    test_fv_guid_discrimination();
    test_first_and_final_failure_are_distinct();
    test_identity_semantics_end_to_end();
    std::puts("PASS: R2.41 FV GUID discrimination and raw-file identity handoff->XNU assessment");
    return 0;
}

