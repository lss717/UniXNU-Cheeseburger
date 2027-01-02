// R2.106 host-only integration test for REBS ETR1 -> XNU type-6 record.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include "RpmEbsCapture.h"
#include "RpmEbsTailDiag.h"
#include "RpmTraceBundleCore.h"
#include "CheeseburgerUsbRpmBundle.h"

static int failures = 0;
static void check(bool ok, const char *what) {
  if (!ok) { std::fprintf(stderr, "FAIL: %s\n", what); failures++; }
}

static void run_state(RPM_EBS_TAIL_DIAG_STATE *s, const char *mode) {
  RpmEbsTailDiagStateInit(s);
  RpmEbsTailDiagStateSetAttempt(s, 1u);
  if (std::strcmp(mode, "missing") == 0) return;
  if (std::strcmp(mode, "outer") == 0) {
    RpmEbsTailDiagNotifyEnter(s, RPM_EBS_TAIL_CB_OTHER, RPM_EBS_TAIL_TPL_CALLBACK);
    RpmEbsTailDiagNotifyEnter(s, RPM_EBS_TAIL_CB_GLINK, RPM_EBS_TAIL_TPL_CALLBACK);
    RpmEbsTailDiagNotifyExit(s, RPM_EBS_TAIL_CB_GLINK);
    RpmEbsTailDiagNotifyExit(s, RPM_EBS_TAIL_CB_OTHER);
  } else {
    RpmEbsTailDiagNotifyEnter(s, RPM_EBS_TAIL_CB_OTHER, RPM_EBS_TAIL_TPL_NOTIFY);
    RpmEbsTailDiagNotifyExit(s, RPM_EBS_TAIL_CB_OTHER);
    RpmEbsTailDiagNotifyEnter(s, RPM_EBS_TAIL_CB_GLINK, RPM_EBS_TAIL_TPL_CALLBACK);
    RpmEbsTailDiagNotifyExit(s, RPM_EBS_TAIL_CB_GLINK);
    if (std::strcmp(mode, "after") == 0) {
      RpmEbsTailDiagNotifyEnter(s, RPM_EBS_TAIL_CB_NPA, RPM_EBS_TAIL_TPL_CALLBACK);
      RpmEbsTailDiagNotifyExit(s, RPM_EBS_TAIL_CB_NPA);
    }
  }
  RpmEbsTailDiagEbsSuccess(s);
}

static bool build_rebs_tail(const char *mode,
                            RPM_EBS_TAIL_DIAG_RAW *readback) {
  RPM_EBS_U8 record[RPM_EBS_CAPTURE_SIZE];
  RPM_EBS_U8 sha[32];
  RPM_EBS_TAIL_DIAG_STATE state;
  RPM_EBS_TAIL_DIAG_RAW raw;
  std::memset(sha, 0x5a, sizeof(sha));
  check(RpmEbsCaptureInit(record, 0x123456789abcdef0ULL,
                          0x00100000ULL, RPM_EBS_NPA_IMAGE_SIZE, sha,
                          0x00200000ULL, RPM_EBS_GLINK_IMAGE_SIZE, sha) != 0u,
        "REBS init");
  check(RpmEbsCaptureBeginAttempt(record, 1u, 10u) != 0u,
        "REBS begin attempt1");
  run_state(&state, mode);
  RpmEbsTailDiagStateSerialize(&state, &raw);
  check(RpmEbsCaptureFinishAttempt(record, 1u, 1u, 20u, 0u) != 0u,
        "REBS finish attempt1");
  RpmEbsCaptureWriteTailDiag(record, &raw);
  check(RpmEbsCaptureSeal(record) != 0u, "REBS seal");
  check(RpmEbsCaptureReadTailDiag(record, readback) != 0u,
        "REBS tail readback present");
  check(std::memcmp(&raw, readback, sizeof(raw)) == 0,
        "REBS tail exact readback");
  check(record[RPM_EBS_TAIL_DIAG_OFFSET] == 'E' &&
        record[RPM_EBS_TAIL_DIAG_OFFSET + 1] == 'T' &&
        record[RPM_EBS_TAIL_DIAG_OFFSET + 2] == 'R' &&
        record[RPM_EBS_TAIL_DIAG_OFFSET + 3] == '1',
        "REBS tail at 4584 ETR1");
  return true;
}

static std::vector<uint8_t> read_file(const char *path) {
  std::vector<uint8_t> out;
  FILE *f = std::fopen(path, "rb");
  if (!f) return out;
  std::fseek(f, 0, SEEK_END);
  long n = std::ftell(f);
  std::rewind(f);
  if (n > 0) {
    out.resize(static_cast<size_t>(n));
    if (std::fread(out.data(), 1, out.size(), f) != out.size()) out.clear();
  }
  std::fclose(f);
  return out;
}

static bool write_file(const char *path, const void *data, size_t n) {
  FILE *f = std::fopen(path, "wb");
  if (!f) return false;
  bool ok = std::fwrite(data, 1, n, f) == n;
  std::fclose(f);
  return ok;
}

int main(int argc, char **argv) {
  static_assert(sizeof(RPM_EBS_TAIL_DIAG_RAW) == 20, "raw tail 20B");
  static_assert(sizeof(RPM_EBS_TAIL_DIAG_RECORD) == 96, "type6 record 96B");
  static_assert(RPM_EBS_TAIL_DIAG_OFFSET + RPM_EBS_TAIL_DIAG_SIZE ==
                RPM_EBS_CAPTURE_CRC_OFFSET, "tail ends at CRC");

  RPM_EBS_TAIL_DIAG_RAW zero{}, after{}, outer{}, missing{};
  build_rebs_tail("zero", &zero);
  build_rebs_tail("after", &after);
  build_rebs_tail("outer", &outer);
  build_rebs_tail("missing", &missing);
  check(RpmEbsTailDiagRawComplete(&zero) && RpmEbsTailDiagRawZeroValid(&zero),
        "zero state complete and zero-valid");
  check(RpmEbsTailDiagRawComplete(&after) && !RpmEbsTailDiagRawZeroValid(&after) &&
        after.AfterGlinkEntries == 1u &&
        after.FirstAfterKind == RPM_EBS_TAIL_CB_NPA,
        "after state records first callback");
  check(RpmEbsTailDiagRawComplete(&outer) && !RpmEbsTailDiagRawZeroValid(&outer) &&
        (outer.Flags & RPM_EBS_TAIL_FLAG_OUTER_AT_GLINK) != 0u &&
        outer.OuterResumesAfterGlink == 1u,
        "outer callback resume is not zero");
  check(!RpmEbsTailDiagRawComplete(&missing) &&
        !RpmEbsTailDiagRawZeroValid(&missing),
        "missing hook is not zero");

  RPM_TRACE_BUNDLE fake{};
  fake.Header.Magic = RPM_TRACE_BUNDLE_MAGIC;
  fake.Header.Version = RPM_TRACE_BUNDLE_VERSION;
  fake.Header.HeaderSize = RPM_TRACE_BUNDLE_HEADER_SIZE;
  fake.Header.TotalSize = RPM_TRACE_BUNDLE_SIZE;
  fake.Header.BootId = 0x0245a1f1u;
  fake.Header.BootNonce = 0xA491D394A83FE25DULL;
  fake.Ebs.BootNonce = fake.Header.BootNonce;
  fake.Ebs.SuccessAttempt = 1u;
  fake.Ebs.AttemptsUsed = 1u;
  fake.Ebs.State = 2u;
  fake.Ebs.EventCount = 1u;
  fake.Ebs.CallbackMask = 0x0fu;
  fake.Trailer.Crc32 = 0x12345678u;
  RPM_EBS_TAIL_DIAG_RECORD rec{};
  check(RpmTraceBundleBuildTailDiag(&fake, &zero, &rec) != 0u &&
        RpmEbsTailDiagRecordBasicValid(&rec),
        "R2T6 build from type5 identifiers");
  check(rec.BootId == fake.Header.BootId && rec.BootNonce == fake.Header.BootNonce &&
        rec.Attempt == 1u && rec.BundleCrc32 == fake.Trailer.Crc32 &&
        rec.BundleSize == RPM_TRACE_BUNDLE_SIZE,
        "R2T6 binding fields");

  CheeseburgerUsbRpmTailCore tc{};
  const uint8_t *tp = nullptr;
  size_t tl = 0u;
  uint32_t tr = 0u;
  CheeseburgerUsbRpmTailReset(&tc);
  check(CheeseburgerUsbRpmTailOffer(&tc, 0u, &rec, sizeof(rec)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_REJECTED, "tail offer rejects absent");
  check(CheeseburgerUsbRpmTailOffer(&tc, 1u, &rec, sizeof(rec)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_ACCEPTED, "tail offer accepted");
  check(CheeseburgerUsbRpmTailOffer(&tc, 1u, &rec, sizeof(rec)) ==
        CHEESEBURGER_RPM_BUNDLE_OFFER_EXISTING, "tail offer deduplicates");
  check(CheeseburgerUsbRpmTailSelect(&tc, 100u, &tp, &tl, &tr) == 1 &&
        tl == RPM_EBS_TAIL_DIAG_RECORD_SIZE && tr == 0u,
        "tail initial select");
  check(CheeseburgerUsbRpmTailCommit(&tc, 7u, 100u, 0u) == 1,
        "tail initial commit");
  check(CheeseburgerUsbRpmTailSelect(&tc, 900000000ULL, &tp, &tl, &tr) == 0,
        "tail retry waits for normal session");
  CheeseburgerUsbRpmTailOnNormalStatusComplete(&tc, 1000u, 7u);
  check(CheeseburgerUsbRpmTailSelect(&tc, 1000999u, &tp, &tl, &tr) == 0,
        "tail retry delay boundary before");
  check(CheeseburgerUsbRpmTailSelect(&tc, 1001000u, &tp, &tl, &tr) == 1 &&
        tr == 1u, "tail retry due boundary");
  check(CheeseburgerUsbRpmTailCommit(&tc, 8u, 1001000u, 1u) == 1,
        "tail retry commit");
  CheeseburgerUsbRpmTailOnSessionLost(&tc);
  check(CheeseburgerUsbRpmTailSelect(&tc, 900000000ULL, &tp, &tl, &tr) == 0,
        "tail session loss stops retry");
  if (argc == 4) {
    const char *mode = argv[1];
    std::vector<uint8_t> bytes = read_file(argv[2]);
    if (bytes.size() != RPM_TRACE_BUNDLE_SIZE) {
      std::fprintf(stderr, "bundle size %zu\n", bytes.size());
      return 2;
    }
    RPM_TRACE_BUNDLE bundle{};
    std::memcpy(&bundle, bytes.data(), bytes.size());
    const RPM_EBS_TAIL_DIAG_RAW *tail = nullptr;
    if (std::strcmp(mode, "zero") == 0) tail = &zero;
    else if (std::strcmp(mode, "after") == 0) tail = &after;
    else if (std::strcmp(mode, "outer") == 0) tail = &outer;
    else if (std::strcmp(mode, "missing") == 0) tail = &missing;
    else { std::fprintf(stderr, "unknown mode\n"); return 2; }
    RPM_EBS_TAIL_DIAG_RECORD record{};
    check(RpmTraceBundleBuildTailDiag(&bundle, tail, &record) != 0u,
          "build type6 from bundle");
    if (!write_file(argv[3], &record, sizeof(record))) return 2;
  }
  if (failures != 0) {
    std::fprintf(stderr, "R2.106 tail runtime failed: %d\n", failures);
    return 1;
  }
  std::printf("PASS: R2.106 REBS ETR1 -> type6 integration\n");
  return 0;
}