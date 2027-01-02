// R2.102 host test for source-isolated USB log drop accounting.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "CheeseburgerUsbLogDrop.h"
#include "UniXNULogFormat.h"
#include "UniXNULogRing.h"

static int failures = 0;
#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)

static uint64_t field_u64(const char *text, const char *key) {
    char needle[64];
    const size_t key_len = strlen(key);
    if (key_len + 2u > sizeof(needle)) return UINT64_MAX;
    needle[0] = ' ';
    memcpy(needle + 1, key, key_len + 1u);
    const char *p = strstr(text, needle);
    if (p == NULL) return UINT64_MAX;
    p += key_len + 1u;
    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10u + (uint64_t)(*p - '0');
        ++p;
    }
    return v;
}

int main(void) {
    uint8_t storage[16];
    struct UniXNULogRing ring;
    CHECK(UniXNULogRingInit(&ring, storage, sizeof(storage)) == 1);
    uint8_t first[12];
    uint8_t second[8];
    memset(first, 'A', sizeof(first));
    memset(second, 'B', sizeof(second));
    CHECK(UniXNULogRingWrite(&ring, first, sizeof(first)) == sizeof(first));
    CHECK(__atomic_load_n(&ring.dropped_bytes, __ATOMIC_RELAXED) == 0u);
    CHECK(UniXNULogRingWrite(&ring, second, sizeof(second)) == sizeof(second));
    CHECK(__atomic_load_n(&ring.dropped_bytes, __ATOMIC_RELAXED) == 4u);

    volatile uint64_t markerDrops = 0u;
    volatile uint64_t lockDrops = 0u;
    struct CheeseburgerUsbLogDropSnapshot snap;
    CheeseburgerUsbLogDropSample(&ring.dropped_bytes, &markerDrops,
                                   &lockDrops, &snap);
    CHECK(snap.ring_bytes == 4u && snap.marker_bytes == 0u &&
          snap.lock_bytes == 0u && snap.total_bytes == 4u);

    struct CheeseburgerUsbLogDropReportState state = {};
    CHECK(CheeseburgerUsbLogDropNeedsReport(&state, &snap, 7u) == 1);
    CHECK(CheeseburgerUsbLogDropHeaderDropped(&state) == 0u);
    struct CheeseburgerUsbLogDropSnapshot previous;
    CheeseburgerUsbLogDropPrevious(&state, &previous);
    CHECK(CheeseburgerUsbLogDropCause(&previous, &snap) ==
          CHEESEBURGER_USB_LOG_DROP_CAUSE_RING);

    char marker[CHEESEBURGER_USB_LOG_DROP_TEXT_MAX];
    size_t n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123456u, 7u, 0x020E87CAu,
        CheeseburgerUsbLogDropCause(&previous, &snap), &previous, &snap);
    CHECK(n > 0u && n < sizeof(marker));
    CHECK(strstr(marker, "R2102DROP v=1") != NULL);
    CHECK(field_u64(marker, "cause=") == 1u);
    CHECK(field_u64(marker, "hdr=") == 4u);
    CHECK(field_u64(marker, "ring=") == 4u);
    CHECK(field_u64(marker, "marker=") == 0u);
    CHECK(field_u64(marker, "lock=") == 0u);
    CHECK(field_u64(marker, "total=") == 4u);
    CHECK(field_u64(marker, "dr=") == 4u);
    CHECK(field_u64(marker, "dm=") == 0u);
    CHECK(field_u64(marker, "dl=") == 0u);
    CHECK(field_u64(marker, "dt=") == 4u);

    uint8_t frame[UNIXNU_LOG_USB_MAX_FRAME];
    size_t frame_len = unixnu_log_encode_usb(
        frame, sizeof(frame), UNIXNU_LOG_USB_TYPE_MARKER,
        UNIXNU_LOG_FLAG_INCREMENTAL, 0x020E87CAu, 1u, 4u, marker, n);
    CHECK(frame_len == UNIXNU_LOG_USB_HEADER_BYTES + n);
    struct UniXNULogUsbHeader header;
    const uint8_t *payload = NULL;
    CHECK(unixnu_log_decode_usb(frame, frame_len, &header, &payload) == (int)frame_len);
    CHECK(header.dropped_bytes == 4u);
    CHECK(memcmp(payload, marker, n) == 0);

    CheeseburgerUsbLogDropAcceptReport(&state, &snap, 7u);
    CHECK(CheeseburgerUsbLogDropHeaderDropped(&state) == 4u);
    CHECK(CheeseburgerUsbLogDropNeedsReport(&state, &snap, 7u) == 0);

    CheeseburgerUsbLogDropCounterAdd(&markerDrops, 7u);
    CheeseburgerUsbLogDropSample(&ring.dropped_bytes, &markerDrops,
                                   &lockDrops, &snap);
    CHECK(snap.total_bytes == 11u);
    CheeseburgerUsbLogDropPrevious(&state, &previous);
    CHECK(CheeseburgerUsbLogDropCause(&previous, &snap) ==
          CHEESEBURGER_USB_LOG_DROP_CAUSE_MARKER);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123457u, 7u, 0x020E87CAu,
        CheeseburgerUsbLogDropCause(&previous, &snap), &previous, &snap);
    CHECK(n > 0u && field_u64(marker, "cause=") == 2u);
    CHECK(field_u64(marker, "hdr=") == 11u && field_u64(marker, "dm=") == 7u);
    CheeseburgerUsbLogDropAcceptReport(&state, &snap, 7u);

    CheeseburgerUsbLogDropCounterAdd(&lockDrops, 5u);
    CheeseburgerUsbLogDropSample(&ring.dropped_bytes, &markerDrops,
                                   &lockDrops, &snap);
    CHECK(snap.total_bytes == 16u);
    CheeseburgerUsbLogDropPrevious(&state, &previous);
    CHECK(CheeseburgerUsbLogDropCause(&previous, &snap) ==
          CHEESEBURGER_USB_LOG_DROP_CAUSE_LOCK);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123458u, 7u, 0x020E87CAu,
        CheeseburgerUsbLogDropCause(&previous, &snap), &previous, &snap);
    CHECK(n > 0u && field_u64(marker, "cause=") == 4u);
    CHECK(field_u64(marker, "hdr=") == 16u && field_u64(marker, "dl=") == 5u);
    CheeseburgerUsbLogDropAcceptReport(&state, &snap, 7u);

    CheeseburgerUsbLogDropCounterAdd(&ring.dropped_bytes, 3u);
    CheeseburgerUsbLogDropCounterAdd(&markerDrops, 2u);
    CheeseburgerUsbLogDropCounterAdd(&lockDrops, 1u);
    CheeseburgerUsbLogDropSample(&ring.dropped_bytes, &markerDrops,
                                   &lockDrops, &snap);
    CHECK(snap.total_bytes == 22u);
    CheeseburgerUsbLogDropPrevious(&state, &previous);
    CHECK(CheeseburgerUsbLogDropCause(&previous, &snap) ==
          (CHEESEBURGER_USB_LOG_DROP_CAUSE_RING |
           CHEESEBURGER_USB_LOG_DROP_CAUSE_MARKER |
           CHEESEBURGER_USB_LOG_DROP_CAUSE_LOCK));
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123459u, 7u, 0x020E87CAu,
        CheeseburgerUsbLogDropCause(&previous, &snap), &previous, &snap);
    CHECK(n > 0u && field_u64(marker, "cause=") == 7u);
    CHECK(field_u64(marker, "dr=") == 3u && field_u64(marker, "dm=") == 2u &&
          field_u64(marker, "dl=") == 1u && field_u64(marker, "dt=") == 6u);
    CheeseburgerUsbLogDropAcceptReport(&state, &snap, 7u);

    volatile uint64_t sat_ring = UINT64_MAX - 4u;
    volatile uint64_t sat_marker = 2u;
    volatile uint64_t sat_lock = 7u;
    struct CheeseburgerUsbLogDropSnapshot sat;
    CheeseburgerUsbLogDropSample(&sat_ring, &sat_marker, &sat_lock, &sat);
    CHECK(sat.total_bytes == UINT64_MAX);
    CHECK(CheeseburgerUsbLogDropClamp32(sat.total_bytes) == UINT32_MAX);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), UINT64_MAX, UINT32_MAX, 0u, 7u, NULL, &sat);
    CHECK(n > 0u && n < sizeof(marker));
    CHECK(field_u64(marker, "hdr=") == UINT32_MAX);
    CHECK(field_u64(marker, "total=") == UINT64_MAX);
    CHECK(CheeseburgerUsbLogDropFormatMarker(
        marker, 64u, 1u, 1u, 1u, 7u, NULL, &sat) == 0u);

    CheeseburgerUsbLogDropAcceptReport(&state, &snap, 9u);
    struct CheeseburgerUsbLogDropSnapshot same = snap;
    CHECK(CheeseburgerUsbLogDropNeedsReport(&state, &same, 10u) == 1);
    CheeseburgerUsbLogDropPrevious(&state, &previous);
    CHECK(CheeseburgerUsbLogDropCause(&previous, &same) == 0u);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123460u, 10u, 0x020E87CAu,
        CheeseburgerUsbLogDropCause(&previous, &same), &previous, &same);
    CHECK(n > 0u && field_u64(marker, "cause=") == 0u &&
          field_u64(marker, "dt=") == 0u);
    CheeseburgerUsbLogDropAcceptReport(&state, &same, 10u);
    CHECK(CheeseburgerUsbLogDropNeedsReport(&state, &same, 10u) == 0);

    struct CheeseburgerUsbLogDropReportState empty = {};
    struct CheeseburgerUsbLogDropSnapshot zero = {};
    CHECK(CheeseburgerUsbLogDropNeedsReport(&empty, &zero, 1u) == 0);
    empty.initialized = 1u;
    empty.session = 1u;
    CHECK(CheeseburgerUsbLogDropNeedsReport(&empty, &zero, 2u) == 1);

    /* R2.104: split lock failures while keeping the legacy aggregate maths. */
    volatile uint64_t split_ring = 0u;
    volatile uint64_t split_marker = 0u;
    volatile uint64_t split_ring_lock = 2u;
    volatile uint64_t split_marker_lock = 5u;
    struct CheeseburgerUsbLogDropSnapshot split_snap;
    struct CheeseburgerUsbLogDropReportState split_state = {};
    CheeseburgerUsbLogDropSampleSplit(&split_ring, &split_marker,
                                      &split_ring_lock, &split_marker_lock,
                                      &split_snap);
    CHECK(split_snap.lock_ring_bytes == 2u && split_snap.lock_marker_bytes == 5u);
    CHECK(split_snap.lock_bytes == 7u && split_snap.total_bytes == 7u);
    CHECK(split_snap.lock_split_valid == 1u);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123461u, 7u, 0x020E87CAu,
        CheeseburgerUsbLogDropCause(NULL, &split_snap), NULL, &split_snap);
    CHECK(n > 0u && field_u64(marker, "dlr=") == 2u &&
          field_u64(marker, "dlm=") == 5u);
    CHECK(field_u64(marker, "lock=") == 7u && field_u64(marker, "dl=") == 7u);
    CheeseburgerUsbLogDropAcceptReport(&split_state, &split_snap, 7u);

    split_marker_lock += 4u;
    CheeseburgerUsbLogDropSampleSplit(&split_ring, &split_marker,
                                      &split_ring_lock, &split_marker_lock,
                                      &split_snap);
    struct CheeseburgerUsbLogDropSnapshot split_previous;
    CheeseburgerUsbLogDropPrevious(&split_state, &split_previous);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123462u, 7u, 0x020E87CAu,
        CheeseburgerUsbLogDropCause(&split_previous, &split_snap),
        &split_previous, &split_snap);
    CHECK(n > 0u && field_u64(marker, "dl=") == 4u &&
          field_u64(marker, "dlr=") == 0u && field_u64(marker, "dlm=") == 4u);
    CheeseburgerUsbLogDropAcceptReport(&split_state, &split_snap, 7u);
    CheeseburgerUsbLogDropPrevious(&split_state, &split_previous);

    split_ring = 3u;
    split_marker = 4u;
    split_ring_lock += 6u;
    split_marker_lock += 7u;
    CheeseburgerUsbLogDropSampleSplit(&split_ring, &split_marker,
                                      &split_ring_lock, &split_marker_lock,
                                      &split_snap);
    CHECK(split_snap.lock_bytes == 24u && split_snap.total_bytes == 31u);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123463u, 7u, 0x020E87CAu,
        CHEESEBURGER_USB_LOG_DROP_CAUSE_RING |
        CHEESEBURGER_USB_LOG_DROP_CAUSE_MARKER |
        CHEESEBURGER_USB_LOG_DROP_CAUSE_LOCK,
        &split_previous, &split_snap);
    CHECK(n > 0u && field_u64(marker, "dlr=") == 6u &&
          field_u64(marker, "dlm=") == 7u &&
          field_u64(marker, "dl=") == 13u);
    CHECK(strstr(marker, " dlr=") != NULL && strstr(marker, " dlm=") != NULL);
    volatile uint64_t split_max_ring_lock = UINT64_MAX;
    volatile uint64_t split_max_marker_lock = UINT64_MAX;
    struct CheeseburgerUsbLogDropSnapshot split_max;
    CheeseburgerUsbLogDropSampleSplit(&split_max_ring_lock, &split_max_marker_lock,
                                      &split_max_ring_lock, &split_max_marker_lock,
                                      &split_max);
    CHECK(split_max.lock_ring_bytes == UINT64_MAX &&
          split_max.lock_marker_bytes == UINT64_MAX &&
          split_max.lock_bytes == UINT64_MAX &&
          split_max.total_bytes == UINT64_MAX &&
          split_max.lock_split_valid == 1u);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), UINT64_MAX, UINT32_MAX, UINT32_MAX, 7u,
        NULL, &split_max);
    CHECK(n > 0u && n < sizeof(marker));

    /* R2.108: writer-held, drainer-held and unknown-held buckets remain
       bounded inside the legacy aggregate lock totals. */
    volatile uint64_t class_ring = 2u;
    volatile uint64_t class_marker = 3u;
    volatile uint64_t class_ring_lock = 20u;
    volatile uint64_t class_marker_lock = 30u;
    volatile uint64_t class_ring_writer = 4u;
    volatile uint64_t class_ring_drainer = 5u;
    volatile uint64_t class_ring_unknown = 11u;
    volatile uint64_t class_marker_writer = 6u;
    volatile uint64_t class_marker_drainer = 7u;
    volatile uint64_t class_marker_unknown = 17u;
    struct CheeseburgerUsbLogDropSnapshot classified;
    struct CheeseburgerUsbLogDropReportState classified_state = {};
    CheeseburgerUsbLogDropSampleClassified(
        &class_ring, &class_marker, &class_ring_lock, &class_marker_lock,
        &class_ring_writer, &class_ring_drainer, &class_ring_unknown,
        &class_marker_writer, &class_marker_drainer, &class_marker_unknown,
        &classified);
    CHECK(classified.lock_ring_bytes == 20u &&
          classified.lock_marker_bytes == 30u &&
          classified.lock_bytes == 50u && classified.total_bytes == 55u);
    CHECK(classified.lock_ring_writer_bytes == 4u &&
          classified.lock_ring_drainer_bytes == 5u &&
          classified.lock_ring_unknown_bytes == 11u);
    CHECK(classified.lock_marker_writer_bytes == 6u &&
          classified.lock_marker_drainer_bytes == 7u &&
          classified.lock_marker_unknown_bytes == 17u);
    CHECK(classified.lock_role_valid == 1u);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123464u, 9u, 0x020E87CAu,
        CHEESEBURGER_USB_LOG_DROP_CAUSE_RING |
        CHEESEBURGER_USB_LOG_DROP_CAUSE_MARKER |
        CHEESEBURGER_USB_LOG_DROP_CAUSE_LOCK,
        NULL, &classified);
    CHECK(n > 0u && strstr(marker, " lh=3f") != NULL);
    CheeseburgerUsbLogDropAcceptReport(&classified_state, &classified, 9u);

    class_marker_lock += 2u;
    class_marker_unknown += 2u;
    CheeseburgerUsbLogDropSampleClassified(
        &class_ring, &class_marker, &class_ring_lock, &class_marker_lock,
        &class_ring_writer, &class_ring_drainer, &class_ring_unknown,
        &class_marker_writer, &class_marker_drainer, &class_marker_unknown,
        &classified);
    struct CheeseburgerUsbLogDropSnapshot classified_previous;
    CheeseburgerUsbLogDropPrevious(&classified_state, &classified_previous);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123465u, 9u, 0x020E87CAu,
        CHEESEBURGER_USB_LOG_DROP_CAUSE_LOCK,
        &classified_previous, &classified);
    CHECK(n > 0u && field_u64(marker, "dl=") == 2u &&
          strstr(marker, " lh=20") != NULL);
    CheeseburgerUsbLogDropAcceptReport(&classified_state, &classified, 9u);

    /* A non-atomic sample crossing the aggregate/bucket update is marked
       invalid and cannot claim a role split. */
    class_marker_lock += 1u;
    CheeseburgerUsbLogDropSampleClassified(
        &class_ring, &class_marker, &class_ring_lock, &class_marker_lock,
        &class_ring_writer, &class_ring_drainer, &class_ring_unknown,
        &class_marker_writer, &class_marker_drainer, &class_marker_unknown,
        &classified);
    CHECK(classified.lock_role_valid == 0u);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), 123466u, 9u, 0x020E87CAu,
        CHEESEBURGER_USB_LOG_DROP_CAUSE_LOCK, NULL, &classified);
    CHECK(n > 0u && strstr(marker, " lh=") == NULL);

    volatile uint64_t class_max = UINT64_MAX;
    CheeseburgerUsbLogDropSampleClassified(
        &class_max, &class_max, &class_max, &class_max,
        &class_max, &class_max, &class_max, &class_max, &class_max, &class_max,
        &classified);
    CHECK(classified.lock_bytes == UINT64_MAX &&
          classified.total_bytes == UINT64_MAX &&
          classified.lock_role_valid == 1u);
    n = CheeseburgerUsbLogDropFormatMarker(
        marker, sizeof(marker), UINT64_MAX, UINT32_MAX, UINT32_MAX, 7u,
        NULL, &classified);
    CHECK(n > 0u && n < sizeof(marker) && strstr(marker, " lh=3f") != NULL);
    printf("classified max marker data bytes=%zu total with NUL=%zu\n",
           n, n + 1u);
    puts("first changed header is R2102DROP marker: ok");
    puts("ring/marker/lock isolated and mixed: ok");
    puts("saturation and header clamp: ok");
    puts("reconnect baseline and bounded formatting: ok");
    return failures == 0 ? 0 : 1;
}