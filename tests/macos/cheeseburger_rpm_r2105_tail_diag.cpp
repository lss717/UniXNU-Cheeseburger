// R2.105 host-only tests for independent post-GLINK tail diagnostic format.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "RpmEbsTailDiag.h"

static int failures = 0;
static void check(bool ok, const char *what) {
  if (!ok) { std::fprintf(stderr, "FAIL: %s\n", what); failures++; }
}

static RPM_EBS_TAIL_DIAG_RAW serial(const RPM_EBS_TAIL_DIAG_STATE &s) {
  RPM_EBS_TAIL_DIAG_RAW raw{};
  RpmEbsTailDiagStateSerialize(&s, &raw);
  return raw;
}

static RPM_EBS_TAIL_DIAG_STATE make_zero_state() {
  RPM_EBS_TAIL_DIAG_STATE s{};
  RpmEbsTailDiagStateInit(&s);
  RpmEbsTailDiagNotifyEnter(&s, RPM_EBS_TAIL_CB_OTHER, RPM_EBS_TAIL_TPL_NOTIFY);
  RpmEbsTailDiagNotifyExit(&s, RPM_EBS_TAIL_CB_OTHER);
  RpmEbsTailDiagNotifyEnter(&s, RPM_EBS_TAIL_CB_GLINK, RPM_EBS_TAIL_TPL_CALLBACK);
  RpmEbsTailDiagNotifyExit(&s, RPM_EBS_TAIL_CB_GLINK);
  RpmEbsTailDiagEbsSuccess(&s);
  return s;
}

static RPM_EBS_TAIL_DIAG_STATE make_after_state() {
  RPM_EBS_TAIL_DIAG_STATE s{};
  RpmEbsTailDiagStateInit(&s);
  RpmEbsTailDiagNotifyEnter(&s, RPM_EBS_TAIL_CB_GLINK, RPM_EBS_TAIL_TPL_CALLBACK);
  RpmEbsTailDiagNotifyExit(&s, RPM_EBS_TAIL_CB_GLINK);
  RpmEbsTailDiagNotifyEnter(&s, RPM_EBS_TAIL_CB_NPA, RPM_EBS_TAIL_TPL_CALLBACK);
  RpmEbsTailDiagNotifyExit(&s, RPM_EBS_TAIL_CB_NPA);
  RpmEbsTailDiagEbsSuccess(&s);
  return s;
}

static RPM_EBS_TAIL_DIAG_STATE make_outer_state() {
  RPM_EBS_TAIL_DIAG_STATE s{};
  RpmEbsTailDiagStateInit(&s);
  RpmEbsTailDiagNotifyEnter(&s, RPM_EBS_TAIL_CB_OTHER, RPM_EBS_TAIL_TPL_CALLBACK);
  RpmEbsTailDiagNotifyEnter(&s, RPM_EBS_TAIL_CB_GLINK, RPM_EBS_TAIL_TPL_CALLBACK);
  RpmEbsTailDiagNotifyExit(&s, RPM_EBS_TAIL_CB_GLINK);
  RpmEbsTailDiagNotifyExit(&s, RPM_EBS_TAIL_CB_OTHER);
  RpmEbsTailDiagEbsSuccess(&s);
  return s;
}

static RPM_EBS_TAIL_DIAG_RECORD make_record(const RPM_EBS_TAIL_DIAG_RAW &raw) {
  RPM_EBS_TAIL_DIAG_RECORD r{};
  r.Magic = RPM_EBS_TAIL_DIAG_RECORD_MAGIC;
  r.Version = RPM_EBS_TAIL_DIAG_RECORD_VERSION;
  r.HeaderSize = RPM_EBS_TAIL_DIAG_HEADER_SIZE;
  r.TotalSize = RPM_EBS_TAIL_DIAG_RECORD_SIZE;
  r.Flags = RPM_EBS_TAIL_RECORD_FLAG_BUNDLE_REF |
            RPM_EBS_TAIL_RECORD_FLAG_NO_POINTERS |
            RPM_EBS_TAIL_RECORD_FLAG_SEALED |
            RPM_EBS_TAIL_RECORD_FLAG_SYNTHETIC;
  r.BootId = 0x0245a1f1u;
  r.Attempt = 1u;
  r.BundleCrc32 = 0x12345678u;
  r.BundleSize = 1560u;
  r.BootNonce = 0xA491D394A83FE25DULL;
  r.BundleHeaderFlags = 0x00000fffU;
  r.BundleFailureMask = 0u;
  r.Tail = raw;
  r.EbsState = 2u;
  r.EbsAttemptsUsed = 1u;
  r.EbsEventCount = 4u;
  r.EbsCallbackMask = 0x0fu;
  RpmEbsTailDiagRecordSeal(&r);
  return r;
}

static void write_record(const char *path, const RPM_EBS_TAIL_DIAG_RECORD &r) {
  FILE *f = std::fopen(path, "wb");
  if (f == nullptr) { std::perror(path); std::exit(2); }
  const size_t n = std::fwrite(&r, 1, sizeof(r), f);
  std::fclose(f);
  if (n != sizeof(r)) { std::fprintf(stderr, "short write\n"); std::exit(2); }
}

int main(int argc, char **argv) {
  static_assert(sizeof(RPM_EBS_TAIL_DIAG_RAW) == 20, "raw size");
  static_assert(sizeof(RPM_EBS_TAIL_DIAG_RECORD) == 96, "record size");

  RPM_EBS_TAIL_DIAG_STATE missing{};
  RpmEbsTailDiagStateInit(&missing);
  RPM_EBS_TAIL_DIAG_RAW missing_raw = serial(missing);
  check(!RpmEbsTailDiagRawComplete(&missing_raw), "hook absent must be incomplete");
  check(!RpmEbsTailDiagRawZeroValid(&missing_raw), "hook absent must not be zero");

  RPM_EBS_TAIL_DIAG_STATE zero = make_zero_state();
  RPM_EBS_TAIL_DIAG_RAW zero_raw = serial(zero);
  check(RpmEbsTailDiagRawComplete(&zero_raw), "zero complete");
  check(RpmEbsTailDiagRawZeroValid(&zero_raw), "zero valid");
  check(zero_raw.DepthAtGlinkEnter == 1u && zero_raw.DepthAtGlinkReturn == 1u,
        "zero glink depths");
  check(zero_raw.DepthAtEbsSuccess == 0u && zero_raw.MaxDepthAfterGlink == 0u,
        "zero ebs/max depth");
  check((zero_raw.Flags & RPM_EBS_TAIL_FLAG_NON_TARGET_SEEN) != 0u,
        "non-target callback was observed by wrapper");

  RPM_EBS_TAIL_DIAG_RAW after_raw = serial(make_after_state());
  check(RpmEbsTailDiagRawComplete(&after_raw), "after complete");
  check(!RpmEbsTailDiagRawZeroValid(&after_raw), "after not zero");
  check(after_raw.AfterGlinkEntries == 1u &&
        after_raw.FirstAfterKind == RPM_EBS_TAIL_CB_NPA &&
        after_raw.FirstAfterTpl == RPM_EBS_TAIL_TPL_CALLBACK,
        "after first callback class");

  RPM_EBS_TAIL_DIAG_RAW outer_raw = serial(make_outer_state());
  check(RpmEbsTailDiagRawComplete(&outer_raw), "outer complete");
  check(!RpmEbsTailDiagRawZeroValid(&outer_raw), "outer not zero");
  check(outer_raw.DepthAtGlinkEnter == 2u &&
        (outer_raw.Flags & RPM_EBS_TAIL_FLAG_OUTER_AT_GLINK) != 0u &&
        outer_raw.OuterResumesAfterGlink == 1u,
        "outer resumed after glink");

  RPM_EBS_TAIL_DIAG_STATE overflow{};
  RpmEbsTailDiagStateInit(&overflow);
  for (unsigned i = 0; i < 70; ++i)
    RpmEbsTailDiagNotifyEnter(&overflow, RPM_EBS_TAIL_CB_OTHER, RPM_EBS_TAIL_TPL_CALLBACK);
  for (unsigned i = 0; i < 70; ++i)
    RpmEbsTailDiagNotifyExit(&overflow, RPM_EBS_TAIL_CB_OTHER);
  RpmEbsTailDiagEbsSuccess(&overflow);
  RPM_EBS_TAIL_DIAG_RAW overflow_raw = serial(overflow);
  check(!RpmEbsTailDiagRawComplete(&overflow_raw) &&
        (overflow_raw.Flags & RPM_EBS_TAIL_FLAG_DEPTH_OVERFLOW) != 0u,
        "depth overflow invalidates");

  RPM_EBS_TAIL_DIAG_STATE reenter = make_zero_state();
  RpmEbsTailDiagNotifyEnter(&reenter, RPM_EBS_TAIL_CB_OTHER, RPM_EBS_TAIL_TPL_CALLBACK);
  RPM_EBS_TAIL_DIAG_RAW reenter_raw = serial(reenter);
  check(!RpmEbsTailDiagRawComplete(&reenter_raw) &&
        (reenter_raw.Flags & RPM_EBS_TAIL_FLAG_REENTER_AFTER_SEAL) != 0u,
        "entry after seal invalidates");

  RPM_EBS_TAIL_DIAG_RECORD good = make_record(zero_raw);
  check(RpmEbsTailDiagRecordBasicValid(&good), "record basic valid");
  good.Crc32 ^= 1u;
  check(!RpmEbsTailDiagRecordBasicValid(&good), "bad crc rejected");

  if (argc == 3) {
    const char *mode = argv[1];
    if (std::strcmp(mode, "zero") == 0) write_record(argv[2], make_record(zero_raw));
    else if (std::strcmp(mode, "after") == 0) write_record(argv[2], make_record(after_raw));
    else if (std::strcmp(mode, "outer") == 0) write_record(argv[2], make_record(outer_raw));
    else if (std::strcmp(mode, "missing") == 0) write_record(argv[2], make_record(missing_raw));
    else { std::fprintf(stderr, "unknown mode\n"); return 2; }
  }
  if (failures != 0) {
    std::fprintf(stderr, "R2.105 tail diag failed: %d\n", failures);
    return 1;
  }
  std::printf("PASS: R2.105 tail diag host state machine\n");
  return 0;
}