#!/usr/bin/env python3
"""Offline interpreter for CB-REBS capture/status records emitted by XNU.

This tool only reads supplied text logs.  It does not touch the device, RPM,
SCM, firmware, kernel, or any hardware register.  It accepts the R2.40/R2.41
CB-REBS line set, including legacy status lines without ``efail=`` and logs in
which the USB capture layer inserted ``tx=<n>`` markers across line breaks.

The separate fields intentionally do not collapse into one "success" flag:
record integrity, image identity, callback order, NPA allocation verification,
NPA counts, blockers, sidecar handoff, and final acceptance are reported
independently.  In particular, an empty NPA queue observed at one boundary is
never promoted to proof of remote RPM reset or AP FIFO ownership.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable

SCHEMA = 1
CAPTURE_MAGIC = 0x53424552  # "REBS" little-endian
CAPTURE_SIZE = 4608
STATUS_SIZE = 96
COUNT_UNKNOWN = 0xFFFFFFFF

STATUS_STAGE_NAMES = {
    0: "NONE",
    1: "LOAD_RECORD",
    2: "EARLY_INIT",
    3: "TRACKER_READY",
    4: "PROTOCOL_INSTALLED",
    5: "PROTOCOL_INSTALL_FAILED",
    6: "EBS_BEGIN",
    7: "IMAGES_VALID",
    8: "ENTRIES_VALID",
    9: "CAPTURE_INIT",
    10: "CAPTURE_BEGIN",
    11: "EBS_NOTIFY_DONE",
    12: "CAPTURE_FINISHED",
    13: "SEALED",
    20: "DARWIN_ENTER",
    21: "DARWIN_PROTOCOL_OK",
    22: "DARWIN_PROTOCOL_MISSING",
    23: "DARWIN_VALID",
    24: "DARWIN_INVALID",
    25: "DARWIN_STATUS_WRITTEN",
}

EVENT_STAGE_NAMES = {
    1: "ATTEMPT_BEGIN",
    2: "NPA_BEFORE",
    3: "NPA_AFTER",
    4: "GLINK_BEFORE",
    5: "GLINK_AFTER",
    6: "EBS_SUCCESS",
    7: "EBS_FAILED",
}

# Explicit R2.68-R2.72 Glink handoff stages.  These are not admitted through a
# generic "unknown stage" allow-list: each stage has a fixed source and a
# separate validator below.  Unknown stages remain unsupported.
CUSTOM_EVENT_STAGE_NAMES = {
    0x100: "GLINK_PROBE_ENTER",
    0x101: "GLINK_OPEN_RESULT",
    0x102: "GLINK_TX_PUBLISH",
    0x103: "GLINK_WAIT_RESULT",
    0x104: "GLINK_POST_ACCESS",
    0x105: "GLINK_PROBE_EXIT",
    0x106: "GLINK_RETURN_W0",
}

CUSTOM_FLAG_COVERAGE_VALID = 0x00010000
CUSTOM_FLAG_APSS_CLEANUP = 0x00020000
CUSTOM_FLAG_OPEN_CALLED = 0x00040000
CUSTOM_FLAG_OPEN_SUCCEEDED = 0x00080000
CUSTOM_FLAG_TX_PUBLISHED = 0x00100000
CUSTOM_FLAG_WAIT_ENTERED = 0x00200000
CUSTOM_FLAG_WAIT_ALL_ZERO = 0x00400000
CUSTOM_FLAG_WAIT_TIMEOUT = 0x00800000
CUSTOM_FLAG_POST_ACCESS = 0x01000000
CUSTOM_FLAG_INDEX_SNAPSHOT_VALID = 0x02000000
CUSTOM_FLAG_PROBE_COMPLETE = 0x04000000
CUSTOM_FLAG_DXE_WRAPPER_ENTER = 0x08000000
CUSTOM_FLAG_RETURN_W0_VALID = 0x10000000
CUSTOM_FLAG_RETURN_W0_META = 0x57300101
CUSTOM_RETURN_W0_ENTRY_RVA = 0x1464
CUSTOM_EVENT_FLAG_NAMES = {
    0x00000001: "PRESENT",
    0x00010000: "COVERAGE_VALID",
    0x00020000: "APSS_CLEANUP",
    0x00040000: "OPEN_CALLED",
    0x00080000: "OPEN_SUCCEEDED",
    0x00100000: "TX_PUBLISHED",
    0x00200000: "WAIT_ENTERED",
    0x00400000: "WAIT_ALL_ZERO",
    0x00800000: "WAIT_TIMEOUT",
    0x01000000: "POST_ACCESS",
    0x02000000: "INDEX_SNAPSHOT_VALID",
    0x04000000: "PROBE_COMPLETE",
    0x08000000: "DXE_WRAPPER_ENTER",
    0x10000000: "RETURN_W0_VALID",
}
CUSTOM_FLAG_ALLOWED_MASK = (
    0x00000001  # PRESENT (same value as EVENT_FLAG_PRESENT_BIT)
    | CUSTOM_FLAG_COVERAGE_VALID
    | CUSTOM_FLAG_APSS_CLEANUP
    | CUSTOM_FLAG_OPEN_CALLED
    | CUSTOM_FLAG_OPEN_SUCCEEDED
    | CUSTOM_FLAG_TX_PUBLISHED
    | CUSTOM_FLAG_WAIT_ENTERED
    | CUSTOM_FLAG_WAIT_ALL_ZERO
    | CUSTOM_FLAG_WAIT_TIMEOUT
    | CUSTOM_FLAG_POST_ACCESS
    | CUSTOM_FLAG_INDEX_SNAPSHOT_VALID
    | CUSTOM_FLAG_PROBE_COMPLETE
    | CUSTOM_FLAG_DXE_WRAPPER_ENTER
)

GLINK_HANDOFF_HISTORY_NAMES = {
    0: "UNKNOWN",
    1: "NONE_OBSERVED",
    2: "ESTABLISHED",
}

GLINK_HANDOFF_OUTCOME_NAMES = {
    0: "INVALID",
    1: "NEVER_ESTABLISHED",
    2: "ESTABLISHED_LOCAL_COMPLETE",
    3: "CLEANUP_OPEN_FAILED",
    4: "PUBLISHED_INCOMPLETE",
    5: "POST_CLEANUP_ACCESS",
    6: "INSUFFICIENT_EVIDENCE",
    7: "CLEANUP_ONLY_LOCAL_COMPLETE",
}

# R2.69 RpmGlinkHandoffRecord.h blocker bits (only the values used here).
GLINK_HANDOFF_BLOCK_COVERAGE = 0x00000080
GLINK_HANDOFF_BLOCK_HISTORY_UNKNOWN = 0x00000100
GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY = 0x00004000
GLINK_HANDOFF_BLOCK_NAMES = {
    0x00000001: "FORMAT",
    0x00000002: "CRC",
    0x00000004: "CROSS_BOOT",
    0x00000008: "ATTEMPT",
    0x00000010: "IMAGE_IDENTITY",
    0x00000020: "SEQUENCE",
    0x00000040: "CONFLICT",
    0x00000080: "COVERAGE",
    0x00000100: "HISTORY_UNKNOWN",
    0x00000200: "MISSING_EVENT",
    0x00000400: "PROBE_FAILURE",
    0x00000800: "POST_ACCESS",
    0x00001000: "REMOTE_UNOBSERVED",
    0x00002000: "GLOBAL_UNOBSERVED",
    0x00004000: "WRAPPER_ENTER_ONLY",
}

STATUS_FAILURE_NAMES = {
    0: "NONE",
    1: "NOT_RUN",
    2: "ALLOC",
    3: "PROTOCOL_INSTALL",
    4: "PROTOCOL_NOT_FOUND",
    5: "PROTOCOL_BAD_SIGNATURE",
    6: "IMAGE_RECORD_MISSING",
    7: "IMAGE_INSTANCE_INVALID",
    8: "IMAGE_CODE_CHANGED",
    9: "ENTRY_WORD_MISMATCH",
    10: "CAPTURE_INIT",
    11: "CAPTURE_BEGIN",
    12: "CALLBACK_SAMPLE",
    13: "CAPTURE_FINISH",
    14: "CAPTURE_SEAL",
    15: "SLOT_NOT_WRITTEN",
    16: "SLOT_INVALID",
    17: "CRC_BAD",
    18: "NONCE_MISMATCH",
    19: "DARWIN_COPY",
    20: "LOAD_RECORD_REJECTED",
    21: "PROTOCOL_STATE",
    22: "PROTOCOL_NOT_READY",
    23: "STACK_RANGE",
}

EVENT_FAILURE_NAMES = {
    0: "NONE",
    1: "CONTEXT_INVALID",
    2: "LIST_INVALID",
    3: "COUNT_CHANGED",
    4: "SCALAR_INVALID",
    5: "SCALAR_CHANGED",
    6: "SNAPSHOT_NOT_ATTEMPTED",
    7: "CALLBACK_IDENTITY",
    8: "ALLOCATION_UNVERIFIED",
    9: "OWNER_UNVERIFIED",
    10: "TOKEN_STALE",
    11: "READ_FAILED",
    12: "STAGE_INVALID",
}

DARWIN_RESULT_NAMES = {
    0: "NONE",
    1: "COPIED",
    2: "INVALID_ZEROED",
}

EVENT_FLAG_NAMES = {
    0x00000001: "PRESENT",
    0x00000002: "CALLBACK_RETURNED",
    0x00000004: "IMAGE_IDENTITY_OK",
    0x00000008: "CONTEXT_VALID",
    0x00000010: "SNAPSHOT_PRESENT",
    0x00000020: "SNAPSHOT_VALID",
    0x00000040: "QUEUE_STABLE",
    0x00000080: "SCALAR_STABLE",
    0x00000100: "ALLOCATION_VERIFIED",
}

BLOCKER_NAMES = {
    0x00000001: "FORMAT",
    0x00000002: "NOT_SEALED",
    0x00000004: "CRC",
    0x00000008: "CROSS_BOOT",
    0x00000010: "RECORDING_FAILURE",
    0x00000020: "SEQUENCE",
    0x00000040: "MONOTONIC_TIME",
    0x00000080: "ATTEMPT_ORDER",
    0x00000100: "NO_SUCCESS",
    0x00000200: "INCONSISTENT",
    0x00000400: "DUPLICATE_STAGE",
    0x00000800: "MISSING_STAGE",
    0x00001000: "CALLBACK_ORDER",
    0x00002000: "CALLBACK_IDENTITY",
    0x00004000: "NPA_PRE_SNAPSHOT",
    0x00008000: "NPA_POST_SNAPSHOT",
    0x00010000: "CONTEXT_CHANGED",
    0x00020000: "NPA_UNFINISHED",
    0x00040000: "NPA_COMPLETED_UNRETIRED",
    0x00080000: "NPA_WAITER_ACTIVE",
    0x00100000: "RPM_REMOTE_UNOBSERVED",
    0x00200000: "LAST_ACCESS_UNOBSERVED",
    0x00400000: "GLOBAL_EXCLUSION_UNOBSERVED",
}

PERMANENT_UNOBSERVED_BITS = 0x00100000 | 0x00200000 | 0x00400000

EVENT_FLAG_PRESENT_BIT = 0x00000001
EVENT_FLAG_CALLBACK_RETURNED_BIT = 0x00000002
EVENT_FLAG_IMAGE_IDENTITY_BIT = 0x00000004
EVENT_FLAG_CONTEXT_VALID_BIT = 0x00000008
EVENT_FLAG_SNAPSHOT_PRESENT_BIT = 0x00000010
EVENT_FLAG_SNAPSHOT_VALID_BIT = 0x00000020
EVENT_FLAG_QUEUE_STABLE_BIT = 0x00000040
EVENT_FLAG_SCALAR_STABLE_BIT = 0x00000080
EVENT_FLAG_ALLOCATION_VERIFIED_BIT = 0x00000100
EVENT_FLAG_ALLOWED_MASK = 0x000001FF
EVENT_FLAG_SNAPSHOT_REQUIRED_BITS = (
    EVENT_FLAG_PRESENT_BIT
    | EVENT_FLAG_IMAGE_IDENTITY_BIT
    | EVENT_FLAG_CONTEXT_VALID_BIT
    | EVENT_FLAG_SNAPSHOT_PRESENT_BIT
    | EVENT_FLAG_SNAPSHOT_VALID_BIT
    | EVENT_FLAG_QUEUE_STABLE_BIT
    | EVENT_FLAG_SCALAR_STABLE_BIT
)

BLOCKER_CROSS_BOOT_BIT = 0x00000008
BLOCKER_INCONSISTENT_BIT = 0x00000200
BLOCKER_CALLBACK_ORDER_BIT = 0x00001000
BLOCKER_CALLBACK_IDENTITY_BIT = 0x00002000
BLOCKER_NPA_PRE_SNAPSHOT_BIT = 0x00004000
BLOCKER_NPA_POST_SNAPSHOT_BIT = 0x00008000
BLOCKER_CONTEXT_CHANGED_BIT = 0x00010000
BLOCKER_NPA_UNFINISHED_BIT = 0x00020000
BLOCKER_NPA_COMPLETED_UNRETIRED_BIT = 0x00040000
BLOCKER_NPA_WAITER_ACTIVE_BIT = 0x00080000

SYNTHETIC_MARKER_RE = re.compile(
    r"SYNTHETIC(?:\s+FIXTURE)?|NOT\s+(?:A\s+)?DEVICE\s+CAPTURE", re.I
)

_SLOT_RE = re.compile(
    r"^CB-REBS slot present=(?P<present>\d+) len=(?P<length>\d+) "
    r"magic=(?P<magic>[0-9a-fA-F]+) zero=(?P<zero>\d+) state=(?P<state>\d+) "
    r"events=(?P<events>\d+) hdr=(?P<hdr>\d+) assess=(?P<assess>\d+) "
    r"crc=(?P<crc_expected>[0-9a-fA-F]+)/(?P<crc_actual>[0-9a-fA-F]+)$"
)
_STATUS_DECODED_RE = re.compile(
    r"^CB-REBS status present=(?P<present>\d+) decoded=1 proto=(?P<proto>\d+) "
    r"sig=(?P<sig>[0-9a-fA-F]+) ver=(?P<ver>\d+) stage=(?P<stage>\d+) "
    r"fail=(?P<fail>\d+)(?: efail=(?P<efail>\d+))? cb=(?P<cb>[0-9a-fA-F]+) "
    r"rec=(?P<rec>\d+) ev=(?P<ev>\d+) darwin=(?P<darwin>\d+) dfail=(?P<dfail>\d+) "
    r"slot=(?P<slot_magic>[0-9a-fA-F]+)/(?P<slot_zero>\d+)/(?P<slot_len>\d+)/(?P<slot_state>\d+) "
    r"nonce=(?P<nonce>[0-9a-fA-F]{16})$"
)
_STATUS_UNDECODED_RE = re.compile(
    r"^CB-REBS status present=(?P<present>\d+) len=(?P<length>\d+) decoded=0$"
)
_RECORD_INVALID_RE = re.compile(
    r"^CB-REBS record-invalid header=(?P<header>\d+) assess=(?P<assess>\d+)$"
)
_ASSESS_RE = re.compile(
    r"^CB-REBS assess ok=(?P<ok>\d+) fmt=(?P<fmt>\d+) sealed=(?P<sealed>\d+) "
    r"crc=(?P<crc>\d+) ident=(?P<ident>\d+) complete=(?P<complete>\d+) "
    r"order=(?P<order>\d+) attempt=(?P<attempt>\d+) alloc=(?P<alloc>\d+)$"
)
_GLINK_W0_RE = re.compile(
    r"^CB-REBS glink-w0 present=(?P<present>\d+) valid=(?P<valid>\d+) "
    r"w0=(?P<w0>[0-9a-fA-F]+) attempt=(?P<attempt>\d+) "
    r"seq=(?P<sequence>\d+) blockers=(?P<blockers>[0-9a-fA-F]+) "
    r"nonce=(?P<nonce>[0-9a-fA-F]{16})$"
)
_NPA_RE = re.compile(
    r"^CB-REBS npa pre=(?P<pre>\d+,\d+,\d+,\d+) post=(?P<post>\d+,\d+,\d+,\d+) "
    r"waiter=(?P<waiter>\d+) msg=(?P<msg>\d+) preV=(?P<pre_valid>\d+) "
    r"postV=(?P<post_valid>\d+) ctx=(?P<context>\d+)$"
)
_VERDICT_RE = re.compile(
    r"^CB-REBS verdict empty=(?P<empty>\d+) unfinished=(?P<unfinished>\d+) "
    r"completed=(?P<completed>\d+) waiter=(?P<waiter>\d+) blockers=(?P<blockers>[0-9a-fA-F]+)$"
)
_DIAG_GATE_RE = re.compile(
    r"^CB-REBS diag-gate magic=(?P<magic>[0-9a-fA-F]+) ver=(?P<version>\d+) "
    r"flags=(?P<flags>[0-9a-fA-F]+) hits=(?P<hits>\d+) rejects=(?P<rejects>\d+) "
    r"last=(?P<last>\d+) calls=(?P<calls>\d+) cand=(?P<cand>\d+) "
    r"rej=(?P<alloc_rejects>\d+) first=(?P<first>\d+) mask=(?P<mask>[0-9a-fA-F]+) "
    r"blocked=(?P<blocked>\d+) filtered=(?P<filtered>\d+)$"
)
_DIAG_NPA_RE = re.compile(
    r"^CB-REBS diag-npa ready=(?P<ready>\d+) failclosed=(?P<failclosed>\d+) "
    r"alloc=(?P<alloc>\d+) allocfail=(?P<allocfail>\d+) "
    r"nextgen=(?P<nextgen>\d+) nextseq=(?P<nextseq>\d+) "
    r"ok=(?P<ok>\d+) failed=(?P<failed>\d+) preTok=(?P<pre_tok>\d+) "
    r"preSample=(?P<pre_sample>\d+) postTok=(?P<post_tok>\d+) "
    r"postSample=(?P<post_sample>\d+)$"
)
_DIAG_TRACKER_RE = re.compile(
    r"^CB-REBS diag-tracker magic=(?P<magic>[0-9a-fA-F]+) ver=(?P<version>\d+) "
    r"tv=(?P<tracker_version>\d+) cap=(?P<capacity>\d+) size=(?P<struct_size>\d+) "
    r"ready=(?P<ready>\d+) fc=(?P<fail_closed>\d+) close=(?P<close_reason>\d+) "
    r"live=(?P<live>\d+) peak=(?P<peak>\d+) gen=(?P<next_gen>\d+) "
    r"seq=(?P<next_seq>\d+)$"
)
_DIAG_LIFE_RE = re.compile(
    r"^CB-REBS diag-life alloc=(?P<alloc>\d+) allocfail=(?P<allocfail>\d+) "
    r"recRej=(?P<record_reject>\d+) free=(?P<free_success>\d+) "
    r"freeUnk=(?P<free_unknown>\d+) freeDbl=(?P<free_double>\d+) "
    r"reuse=(?P<reuse>\d+) evict=(?P<evict>\d+) dup=(?P<duplicate>\d+) "
    r"inv=(?P<invalid>\d+)$"
)
_EVENT_RE = re.compile(
    r"^CB-REBS ev seq=(?P<seq>\d+) att=(?P<att>\d+) stage=(?P<stage>\d+) "
    r"flags=(?P<flags>[0-9a-fA-F]+) fail=(?P<fail>\d+) "
    r"c=(?P<c>\d+,\d+,\d+,\d+) w=(?P<w>\d+) m=(?P<m>\d+) "
    r"gen=(?P<gen>\d+) seq2=(?P<seq2>\d+)$"
)
_EVX_RE = re.compile(
    r"^CB-REBS evx seq=(?P<seq>\d+) "
    r"c2=(?P<c2>\d+,\d+,\d+,\d+) "
    r"img=(?P<img>[0-9a-fA-F]+) cb=(?P<cb>[0-9a-fA-F]+) "
    r"tick=(?P<tick>\d+)$"
)
_GLINK_RE = re.compile(
    r"^CB-REBS glink outcome=(?P<outcome>\d+) history=(?P<history>\d+) "
    r"coverage=(?P<coverage>\d+) local=(?P<local>\d+) tx=(?P<tx>\d+) "
    r"zero=(?P<zero>\d+) post=(?P<post>\d+) blockers=(?P<blockers>[0-9a-fA-F]+) "
    r"attempt=(?P<attempt>\d+) wrapper=(?P<wrapper>[01])$"
)
_NO_CHOSEN_RE = re.compile(r"^CB-REBS no-chosen gated=(?P<gated>\d+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_capture_bytes(raw: bytes) -> bytes:
    """Remove transport markers and return logical lines as bytes.

    This uses the line-aware normalizer so a legitimate final ``ctx=1`` field
    is never mistaken for a transport ``tx=1`` suffix.
    """
    return "\n".join(item["text"] for item in normalize_capture_lines(raw)).encode("utf-8")


def normalize_capture_lines(raw: bytes) -> list[dict[str, Any]]:
    """Return logical lines with original physical-line spans.

    A marker can be either a whole physical line or a suffix at the end of a
    line.  In the suffix case, deleting ``tx=<n>\n`` joins that line with the
    next physical line; that is exactly how the real R2.40 log splits
    ``darwin=2`` as ``da`` + ``tx=<n>`` + ``rwin=2``.
    """
    text = raw.replace(b"\x00", b"").decode("utf-8", "replace")
    physical = text.splitlines()
    logical: list[dict[str, Any]] = []
    pending_prefix: str | None = None
    pending_start = 0

    for number, physical_line in enumerate(physical, 1):
        if pending_prefix is not None:
            line = pending_prefix + physical_line
            start = pending_start
            pending_prefix = None
        else:
            line = physical_line
            start = number

        marker = re.search(r"tx=\d+$", line)
        # npa lines legitimately end in ``ctx=<n>``; that contains the
        # substring ``tx=<n>`` and must not be mistaken for a stream marker.
        if marker is not None and re.search(r"(?:^|\s)ctx=[01]$", line):
            marker = None
        if marker is not None:
            prefix = line[:marker.start()]
            if prefix.strip():
                pending_prefix = prefix
                pending_start = start
            continue

        logical.append({"text": line, "line_start": start, "line_end": number})

    if pending_prefix is not None:
        logical.append({"text": pending_prefix, "line_start": pending_start,
                        "line_end": len(physical) or pending_start})
    return logical


def _hex_fixed(value: int, width: int = 8) -> str:
    return f"{value:0{width}x}"


def _lookup(mapping: dict[int, str], value: int | None) -> str | None:
    if value is None:
        return None
    return mapping.get(value, f"UNKNOWN_0x{value:x}")


def _flag_names(value: int, mapping: dict[int, str]) -> list[str]:
    return [name for bit, name in mapping.items() if value & bit]

def parse_capture_line(logical: dict[str, Any]) -> dict[str, Any] | None:
    """Parse one normalized physical line, or return None if not CB-REBS."""
    text = logical["text"].strip()
    prefix_match = re.match(r"^(?:t=(?P<timestamp>\d+)\s+)?(?P<payload>CB-REBS\b.*)$", text)
    if prefix_match is None:
        return None
    timestamp_text = prefix_match.group("timestamp")
    timestamp = int(timestamp_text) if timestamp_text is not None else None
    payload = prefix_match.group("payload").strip()

    base = {
        "timestamp": timestamp,
        "source_line_start": logical["line_start"],
        "source_line_end": logical["line_end"],
        "raw": payload,
    }

    m = _SLOT_RE.match(payload)
    if m:
        d = m.groupdict()
        magic = int(d["magic"], 16)
        crc_expected = int(d["crc_expected"], 16)
        crc_actual = int(d["crc_actual"], 16)
        return {
            **base,
            "kind": "slot",
            "present": int(d["present"]),
            "length": int(d["length"]),
            "magic": magic,
            "magic_hex": d["magic"].lower().zfill(8),
            "zero": int(d["zero"]),
            "state": int(d["state"]),
            "events": int(d["events"]),
            "hdr": int(d["hdr"]),
            "assess": int(d["assess"]),
            "crc_expected": crc_expected,
            "crc_actual": crc_actual,
            "crc_expected_hex": _hex_fixed(crc_expected),
            "crc_actual_hex": _hex_fixed(crc_actual),
        }

    m = _STATUS_DECODED_RE.match(payload)
    if m:
        d = m.groupdict()
        fail = int(d["fail"])
        efail = int(d["efail"]) if d["efail"] is not None else None
        cb = int(d["cb"], 16)
        slot_magic = int(d["slot_magic"], 16)
        return {
            **base,
            "kind": "status",
            "present": int(d["present"]),
            "decoded": 1,
            "proto": int(d["proto"]),
            "signature": int(d["sig"], 16),
            "signature_hex": d["sig"].lower().zfill(8),
            "version": int(d["ver"]),
            "stage": int(d["stage"]),
            "stage_name": _lookup(STATUS_STAGE_NAMES, int(d["stage"])),
            "first_failure": fail,
            "first_failure_name": _lookup(STATUS_FAILURE_NAMES, fail),
            "final_failure": efail,
            "final_failure_known": efail is not None,
            "final_failure_name": _lookup(STATUS_FAILURE_NAMES, efail),
            "callback_mask": cb,
            "callback_mask_hex": f"{cb:x}",
            "record_state": int(d["rec"]),
            "events": int(d["ev"]),
            "darwin_result": int(d["darwin"]),
            "darwin_result_name": _lookup(DARWIN_RESULT_NAMES, int(d["darwin"])),
            "darwin_failure": int(d["dfail"]),
            "darwin_failure_name": _lookup(STATUS_FAILURE_NAMES, int(d["dfail"])),
            "slot_magic": slot_magic,
            "slot_magic_hex": d["slot_magic"].lower().zfill(8),
            "slot_zero": int(d["slot_zero"]),
            "slot_length": int(d["slot_len"]),
            "slot_state": int(d["slot_state"]),
            "nonce_hex": d["nonce"].lower(),
        }

    m = _STATUS_UNDECODED_RE.match(payload)
    if m:
        d = m.groupdict()
        return {
            **base,
            "kind": "status",
            "present": int(d["present"]),
            "length": int(d["length"]),
            "decoded": 0,
        }

    m = _RECORD_INVALID_RE.match(payload)
    if m:
        d = m.groupdict()
        return {
            **base,
            "kind": "record_invalid",
            "header": int(d["header"]),
            "assess": int(d["assess"]),
        }

    m = _ASSESS_RE.match(payload)
    if m:
        d = m.groupdict()
        order = int(d["order"])
        return {
            **base,
            "kind": "assess",
            "ok": int(d["ok"]),
            "format": int(d["fmt"]),
            "sealed": int(d["sealed"]),
            "crc": int(d["crc"]),
            "identity": int(d["ident"]),
            "complete": int(d["complete"]),
            "order_code": order,
            "order": (
                "npa_before_glink" if order == 1 else
                "glink_before_npa" if order == 0 else
                "unknown" if order == COUNT_UNKNOWN else
                "invalid"
            ),
            "attempt": int(d["attempt"]),
            "allocation": int(d["alloc"]),
        }

    m = _GLINK_W0_RE.match(payload)
    if m:
        d = m.groupdict()
        return {
            **base,
            "kind": "glink_w0",
            "present": int(d["present"]),
            "valid": int(d["valid"]),
            "w0": int(d["w0"], 16),
            "attempt": int(d["attempt"]),
            "sequence": int(d["sequence"]),
            "blockers": int(d["blockers"], 16),
            "blockers_hex": _hex_fixed(int(d["blockers"], 16)),
            "nonce_hex": d["nonce"].lower(),
        }

    m = _NPA_RE.match(payload)
    if m:
        d = m.groupdict()
        pre = [int(x) for x in d["pre"].split(",")]
        post = [int(x) for x in d["post"].split(",")]
        waiter_raw = int(d["waiter"])
        msg_raw = int(d["msg"])
        post_valid = int(d["post_valid"])
        context_stable = int(d["context"])
        waiter_unknown = waiter_raw == COUNT_UNKNOWN
        msg_unknown = msg_raw == COUNT_UNKNOWN
        return {
            **base,
            "kind": "npa",
            "pre_raw": pre,
            "post_raw": post,
            "pre": [None if x == COUNT_UNKNOWN else x for x in pre],
            "post": [None if x == COUNT_UNKNOWN else x for x in post],
            "pre_unknown_mask": [x == COUNT_UNKNOWN for x in pre],
            "post_unknown_mask": [x == COUNT_UNKNOWN for x in post],
            "waiter_raw": waiter_raw,
            "waiter": (None if waiter_unknown else waiter_raw) if post_valid == 1 else None,
            "waiter_unknown": waiter_unknown if post_valid == 1 else None,
            "message_id_raw": msg_raw,
            "message_id": (None if msg_unknown else msg_raw) if post_valid == 1 else None,
            "message_id_unknown": msg_unknown if post_valid == 1 else None,
            "pre_snapshot_valid": int(d["pre_valid"]),
            "post_snapshot_valid": post_valid,
            "context_stable": context_stable,
            "snapshots_valid": int(d["pre_valid"]) == 1 and post_valid == 1,
            "counts_comparable": (
                int(d["pre_valid"]) == 1 and post_valid == 1 and context_stable == 1
            ),
        }

    m = _VERDICT_RE.match(payload)
    if m:
        d = m.groupdict()
        blockers = int(d["blockers"], 16)
        known_names = _flag_names(blockers, BLOCKER_NAMES)
        unknown_bits = blockers & ~sum(BLOCKER_NAMES)
        if unknown_bits:
            known_names.append(f"UNKNOWN_BITS_0x{unknown_bits:08x}")
        return {
            **base,
            "kind": "verdict",
            "empty": int(d["empty"]),
            "unfinished": int(d["unfinished"]),
            "completed": int(d["completed"]),
            "waiter": int(d["waiter"]),
            "blockers": blockers,
            "blockers_hex": _hex_fixed(blockers),
            "blocker_names": known_names,
        }

    m = _DIAG_GATE_RE.match(payload)
    if m:
        d = m.groupdict()
        return {
            **base,
            "kind": "diag_gate",
            "magic": int(d["magic"], 16),
            "magic_hex": _hex_fixed(int(d["magic"], 16)),
            "version": int(d["version"]),
            "flags": int(d["flags"], 16),
            "flags_hex": _hex_fixed(int(d["flags"], 16), 1),
            "gate_hits": int(d["hits"]),
            "gate_rejects": int(d["rejects"]),
            "gate_last_reject": int(d["last"]),
            "alloc_hook_calls": int(d["calls"]),
            "alloc_hook_candidates": int(d["cand"]),
            "alloc_hook_rejects": int(d["alloc_rejects"]),
            "alloc_first_reject": int(d["first"]),
            "alloc_reject_mask": int(d["mask"], 16),
            "alloc_reject_mask_hex": _hex_fixed(int(d["mask"], 16)),
            "alloc_blocked_state": int(d["blocked"]),
            "alloc_filtered": int(d["filtered"]),
        }

    m = _DIAG_NPA_RE.match(payload)
    if m:
        d = m.groupdict()
        return {
            **base,
            "kind": "diag_npa",
            "tracker_ready": int(d["ready"]),
            "tracker_fail_closed": int(d["failclosed"]),
            "tracker_alloc_success": int(d["alloc"]),
            "tracker_alloc_failure": int(d["allocfail"]),
            "tracker_next_generation": int(d["nextgen"]),
            "tracker_next_sequence": int(d["nextseq"]),
            "npa_samples_ok": int(d["ok"]),
            "npa_samples_failed": int(d["failed"]),
            "npa_before_token_reason": int(d["pre_tok"]),
            "npa_before_sample_reason": int(d["pre_sample"]),
            "npa_after_token_reason": int(d["post_tok"]),
            "npa_after_sample_reason": int(d["post_sample"]),
        }

    m = _DIAG_TRACKER_RE.match(payload)
    if m:
        d = m.groupdict()
        return {
            **base,
            "kind": "diag_tracker",
            "magic": int(d["magic"], 16),
            "magic_hex": _hex_fixed(int(d["magic"], 16)),
            "version": int(d["version"]),
            "tracker_version": int(d["tracker_version"]),
            "tracker_capacity": int(d["capacity"]),
            "tracker_struct_size": int(d["struct_size"]),
            "tracker_ready": int(d["ready"]),
            "tracker_fail_closed": int(d["fail_closed"]),
            "tracker_close_reason": int(d["close_reason"]),
            "tracker_live_count": int(d["live"]),
            "tracker_peak_live": int(d["peak"]),
            "tracker_next_generation": int(d["next_gen"]),
            "tracker_next_sequence": int(d["next_seq"]),
        }

    m = _DIAG_LIFE_RE.match(payload)
    if m:
        d = m.groupdict()
        return {
            **base,
            "kind": "diag_life",
            "tracker_alloc_success": int(d["alloc"]),
            "tracker_alloc_failure": int(d["allocfail"]),
            "tracker_record_reject": int(d["record_reject"]),
            "tracker_free_success": int(d["free_success"]),
            "tracker_free_unknown": int(d["free_unknown"]),
            "tracker_free_double": int(d["free_double"]),
            "tracker_reuse_detected": int(d["reuse"]),
            "tracker_evicted_tombstones": int(d["evict"]),
            "tracker_duplicate_live": int(d["duplicate"]),
            "tracker_invalid_arguments": int(d["invalid"]),
        }

    m = _EVENT_RE.match(payload)
    if m:
        d = m.groupdict()
        flags = int(d["flags"], 16)
        counts = [int(x) for x in d["c"].split(",")]
        stage = int(d["stage"])
        stage_name = _lookup(EVENT_STAGE_NAMES, stage)
        if stage in CUSTOM_EVENT_STAGE_NAMES:
            stage_name = _lookup(CUSTOM_EVENT_STAGE_NAMES, stage)
        return {
            **base,
            "kind": "event",
            "sequence": int(d["seq"]),
            "attempt": int(d["att"]),
            "stage": stage,
            "stage_name": stage_name,
            "flags": flags,
            "flag_names": _flag_names(
                flags,
                CUSTOM_EVENT_FLAG_NAMES if stage in CUSTOM_EVENT_STAGE_NAMES
                else EVENT_FLAG_NAMES),
            "failure": int(d["fail"]),
            "failure_name": _lookup(EVENT_FAILURE_NAMES, int(d["fail"])),
            "counts": counts,
            "counts_second": None,
            "image_base": None,
            "callback_address": None,
            "tick": None,
            "extended_fields": None,
            "waiter": int(d["w"]),
            "message_id": int(d["m"]),
            "allocation_generation": int(d["gen"]),
            "allocation_sequence": int(d["seq2"]),
        }

    m = _EVX_RE.match(payload)
    if m:
        d = m.groupdict()
        return {
            **base,
            "kind": "event_ext",
            "sequence": int(d["seq"]),
            "counts_second": [int(x) for x in d["c2"].split(",")],
            "image_base": int(d["img"], 16),
            "callback_address": int(d["cb"], 16),
            "tick": int(d["tick"]),
        }

    m = _GLINK_RE.match(payload)
    if m:
        d = m.groupdict()
        blockers = int(d["blockers"], 16)
        return {
            **base,
            "kind": "glink_handoff",
            "outcome": int(d["outcome"]),
            "outcome_name": _lookup(GLINK_HANDOFF_OUTCOME_NAMES, int(d["outcome"])),
            "history": int(d["history"]),
            "history_name": _lookup(GLINK_HANDOFF_HISTORY_NAMES, int(d["history"])),
            "coverage": int(d["coverage"]),
            "local_path_complete": int(d["local"]),
            "tx_published": int(d["tx"]),
            "zero_seen": int(d["zero"]),
            "post_access": int(d["post"]),
            "blockers": blockers,
            "blockers_hex": _hex_fixed(blockers),
            "blocker_names": _flag_names(blockers, GLINK_HANDOFF_BLOCK_NAMES),
            "attempt": int(d["attempt"]),
            "wrapper_only": bool(int(d["wrapper"])),
        }

    m = _NO_CHOSEN_RE.match(payload)
    if m:
        return {
            **base,
            "kind": "no_chosen",
            "gated": int(m.group("gated")),
        }

    return {**base, "kind": "malformed", "parse_error": "unrecognized_cb_rebs_line"}


def _add_unique(target: list[str], value: str) -> None:
    if value not in target:
        target.append(value)

def _interpretation_limits() -> list[str]:
    return [
        "empty=1 is only a zero-count observation at the NPA boundary sample; it does not prove drain, remote RPM reset, or AP FIFO exclusive ownership",
        "assess ok=1 means only FormatValid and CrcValid; identity, completeness, callback order, and allocation are separate checks",
        "status fail is the latched first failure and efail is the latest EBS/capture failure; a missing efail is unknown, not zero",
        "alloc=1 verifies the traced NPA MQ allocation identity, not RPM ownership or a successful remote transaction",
        "diag-gate/diag-npa/diag-tracker/diag-life are producer counters for diagnosis; they do not change acceptance, prove NPA drain, or authorize RPM access",
        "XNU passes header.BootNonce back into RpmEbsCaptureAssess; that cross-boot comparison is self-comparison, not independent boot attestation",
        "A Glink DXE-wrapper PROBE_ENTER is wrapper-only evidence; it never proves cleanup-body coverage or authorizes a positive handoff result",
    ]



def _event_counts_are_unknown(event: dict[str, Any]) -> bool:
    return (
        all(value == COUNT_UNKNOWN for value in event["counts"])
        and event["waiter"] == COUNT_UNKNOWN
        and event["message_id"] == COUNT_UNKNOWN
    )


def _event_snapshot_support_ok(event: dict[str, Any]) -> bool:
    """Necessary visible conditions for RpmEbsEventSnapshotValid (not full proof)."""
    if (event["flags"] & EVENT_FLAG_SNAPSHOT_REQUIRED_BITS) != EVENT_FLAG_SNAPSHOT_REQUIRED_BITS:
        return False
    if event["failure"] != 0:
        return False
    if any(value == COUNT_UNKNOWN for value in event["counts"]):
        return False
    if event["waiter"] == COUNT_UNKNOWN or event["message_id"] == COUNT_UNKNOWN:
        return False
    return True


def _attach_event_extensions(entries: list[dict[str, Any]],
                             events: list[dict[str, Any]],
                             reasons: list[str]) -> bool:
    """Attach optional R2.73 evx lines to their preceding ev line by sequence."""
    by_sequence = {event["sequence"]: event for event in events}
    seen: set[int] = set()
    ok = True
    for index, entry in enumerate(entries):
        if entry["kind"] != "event_ext":
            continue
        seq = entry["sequence"]
        if seq in seen:
            _add_unique(reasons, "event_ext_duplicate_sequence")
            ok = False
            continue
        seen.add(seq)
        event = by_sequence.get(seq)
        if event is None:
            _add_unique(reasons, "event_ext_unmatched_sequence")
            ok = False
            continue
        if (index == 0 or entries[index - 1]["kind"] != "event"
                or entries[index - 1]["sequence"] != seq):
            _add_unique(reasons, "event_ext_not_adjacent")
            ok = False
        event["counts_second"] = list(entry["counts_second"])
        event["image_base"] = entry["image_base"]
        event["callback_address"] = entry["callback_address"]
        event["tick"] = entry["tick"]
        event["extended_fields"] = {
            "c2": list(entry["counts_second"]),
            "img": entry["image_base"],
            "cb": entry["callback_address"],
            "tick": entry["tick"],
        }
    return ok


def _validate_custom_event(event: dict[str, Any],
                           problems: list[str]) -> None:
    """Fail-closed validation for the explicitly known Glink custom stages."""
    def bad(code: str) -> None:
        _add_unique(problems, code)

    stage = event["stage"]
    flags = event["flags"]
    counts = event["counts"]
    extra = event["counts_second"]
    failure = event["failure"]
    allowed_flags = (EVENT_FLAG_PRESENT_BIT | CUSTOM_FLAG_RETURN_W0_VALID
                     if stage == 0x106 else CUSTOM_FLAG_ALLOWED_MASK)
    if flags & ~allowed_flags:
        bad("custom_unknown_flag_bits")
    if (flags & EVENT_FLAG_PRESENT_BIT) == 0:
        bad("custom_present_missing")
    if failure != 0:
        bad("custom_failure_nonzero")
    if extra is None or event["extended_fields"] is None:
        bad("custom_extended_fields_missing")
        return
    image_base = event["image_base"]
    callback = event["callback_address"]
    if image_base is None or image_base == 0 or callback is None:
        bad("custom_identity_fields_missing")
        return
    if stage == 0x100:  # PROBE_ENTER
        if not (flags & CUSTOM_FLAG_APSS_CLEANUP):
            bad("probe_apss_cleanup_missing")
        wrapper = bool(flags & CUSTOM_FLAG_DXE_WRAPPER_ENTER)
        coverage = bool(flags & CUSTOM_FLAG_COVERAGE_VALID)
        if wrapper:
            if coverage:
                bad("wrapper_probe_claims_coverage")
            if callback != image_base + 0x1464:
                bad("wrapper_probe_entry_callback_mismatch")
            if extra[0] != 1:
                bad("wrapper_probe_origin_mismatch")
        else:
            if callback != image_base + 0x4c18:
                bad("body_probe_callback_mismatch")
            if extra[0] != 0:
                bad("body_probe_origin_mismatch")
    elif stage == 0x101:  # OPEN_RESULT
        if callback != image_base + 0x4c18:
            bad("open_result_callback_mismatch")
        if not (flags & CUSTOM_FLAG_OPEN_CALLED):
            bad("open_result_called_flag_missing")
        success = counts[2] == 0
        if bool(flags & CUSTOM_FLAG_OPEN_SUCCEEDED) != success:
            bad("open_result_success_flag_mismatch")
    elif stage == 0x102:  # TX_PUBLISH
        if callback != image_base + 0x4c18:
            bad("tx_publish_callback_mismatch")
        if not (flags & CUSTOM_FLAG_INDEX_SNAPSHOT_VALID):
            bad("tx_publish_index_snapshot_missing")
        if bool(flags & CUSTOM_FLAG_TX_PUBLISHED) != (counts[1] != 0):
            bad("tx_publish_flag_mismatch")
    elif stage == 0x103:  # WAIT_RESULT
        if callback != image_base + 0x4c18:
            bad("wait_callback_mismatch")
        if not (flags & CUSTOM_FLAG_WAIT_ENTERED):
            bad("wait_entered_missing")
        if not (flags & CUSTOM_FLAG_INDEX_SNAPSHOT_VALID):
            bad("wait_index_snapshot_missing")
        if bool(flags & CUSTOM_FLAG_WAIT_ALL_ZERO) != (counts[1] != 0):
            bad("wait_zero_flag_mismatch")
        if bool(flags & CUSTOM_FLAG_WAIT_TIMEOUT) != (counts[2] != 0):
            bad("wait_timeout_flag_mismatch")
        if counts[3] & ~0xF:
            bad("wait_nonzero_mask_invalid")
    elif stage == 0x104:  # POST_ACCESS
        if callback != image_base + 0x4c18:
            bad("post_access_callback_mismatch")
        if not (flags & CUSTOM_FLAG_POST_ACCESS):
            bad("post_access_flag_missing")
        if not (flags & CUSTOM_FLAG_INDEX_SNAPSHOT_VALID):
            bad("post_access_snapshot_missing")
    elif stage == 0x105:  # PROBE_EXIT
        if callback != image_base + 0x4c18:
            bad("probe_exit_callback_mismatch")
        if not (flags & CUSTOM_FLAG_PROBE_COMPLETE):
            bad("probe_exit_complete_flag_missing")
        if bool(flags & CUSTOM_FLAG_COVERAGE_VALID) != (counts[0] != 0):
            bad("probe_exit_coverage_flag_mismatch")
    elif stage == 0x106:  # GLINK_RETURN_W0
        if callback != image_base + CUSTOM_RETURN_W0_ENTRY_RVA:
            bad("return_w0_callback_mismatch")
        if (flags & CUSTOM_FLAG_RETURN_W0_VALID) == 0:
            bad("return_w0_valid_flag_missing")
        if event.get("message_id") != CUSTOM_FLAG_RETURN_W0_META:
            bad("return_w0_meta_or_version")
        if any(value != COUNT_UNKNOWN for value in counts):
            bad("return_w0_counts_not_unknown")
        if any(value != COUNT_UNKNOWN for value in extra):
            bad("return_w0_second_counts_not_unknown")
        if event.get("allocation_generation") != 0 or event.get("allocation_sequence") != 0:
            bad("return_w0_allocation_fields_nonzero")


def _empty_glink_handoff() -> dict[str, Any]:
    return {
        "present": False,
        "legacy_compatible": True,
        "summary_present": False,
        "summary": None,
        "raw_custom_event_count": 0,
        "supported_stages_only": True,
        "raw_event_fields_complete": False,
        "wrapper_only": False,
        "cleanup_coverage": False,
        "body_coverage": False,
        "body_path_complete": False,
        "problems": [],
        "evidence_scope": "legacy_no_custom_events",
    }


def _empty_glink_return_w0() -> dict[str, Any]:
    return {
        "present": False,
        "valid": False,
        "status": "missing",
        "value": None,
        "zero": None,
        "abi_version": 1,
        "attempt": None,
        "sequence": None,
        "nonce_hex": None,
        "blockers": ["w0_event_missing"],
        "scope": (
            "Exact-build GlinkDxe callback-return W0 residue only; zero means "
            "the wait predicate returned zero, not TX publication, peer "
            "cleanup, remote reset or AP FIFO exclusion."
        ),
    }


def _interpret_glink_return_w0(
        events: list[dict[str, Any]],
        w0_summary: dict[str, Any] | None,
        slot: dict[str, Any] | None,
        status: dict[str, Any] | None,
        assess: dict[str, Any] | None) -> dict[str, Any]:
    """Validate the optional same-boot return-W0 event without upgrading it."""
    result = _empty_glink_return_w0()
    matches = [event for event in events if event["stage"] == 0x106]
    if not matches:
        return result
    result["present"] = True
    result["status"] = "invalid"
    blockers: list[str] = []
    if len(matches) != 1:
        blockers.append("w0_duplicate_event")
    event = matches[0]
    result["attempt"] = event.get("attempt")
    result["sequence"] = event.get("sequence")

    if slot is None or not (
            slot.get("present") == 1 and slot.get("length") == CAPTURE_SIZE and
            slot.get("magic") == CAPTURE_MAGIC and slot.get("zero") == 0 and
            slot.get("state") == 2 and slot.get("hdr") == 1 and
            slot.get("assess") == 1 and
            slot.get("crc_expected") == slot.get("crc_actual")):
        blockers.append("sealed_slot_not_valid")
    if assess is None or not all(assess.get(key) == 1 for key in (
            "format", "sealed", "crc", "identity", "complete")):
        blockers.append("assessment_not_complete")
    if status is None or status.get("decoded") != 1:
        blockers.append("status_nonce_missing")
        nonce_hex = None
    else:
        nonce_hex = str(status.get("nonce_hex", "")).lower()
        if len(nonce_hex) != 16 or int(nonce_hex, 16) == 0:
            blockers.append("status_nonce_missing")

    expected_attempt = assess.get("attempt") if assess is not None else None
    if not isinstance(expected_attempt, int) or not (1 <= expected_attempt <= 4):
        blockers.append("success_attempt_unknown")
    elif event.get("attempt") != expected_attempt:
        blockers.append("w0_attempt_mismatch")

    flags = int(event.get("flags", 0))
    if flags != (EVENT_FLAG_PRESENT_BIT | CUSTOM_FLAG_RETURN_W0_VALID):
        blockers.append("w0_valid_or_unknown_flags")
    if event.get("failure") != 0:
        blockers.append("w0_failure_nonzero")
    if event.get("message_id") != CUSTOM_FLAG_RETURN_W0_META:
        blockers.append("w0_meta_or_version")
    if any(value != COUNT_UNKNOWN for value in event.get("counts", [])):
        blockers.append("w0_counts_not_unknown")
    if event.get("counts_second") is None or any(
            value != COUNT_UNKNOWN for value in event.get("counts_second", [])):
        blockers.append("w0_second_counts_not_unknown")
    image_base = event.get("image_base")
    callback = event.get("callback_address")
    w0_tick = event.get("tick")
    if (image_base is None or callback is None or w0_tick is None or
            callback != image_base + CUSTOM_RETURN_W0_ENTRY_RVA):
        blockers.append("w0_callback_or_image_mismatch")

    after = [e for e in events
             if e.get("attempt") == expected_attempt and e["stage"] == 5]
    before = [e for e in events
              if e.get("attempt") == expected_attempt and e["stage"] == 4]
    success = [e for e in events
               if e.get("attempt") == expected_attempt and e["stage"] == 6]
    if len(before) != 1 or len(after) != 1 or len(success) != 1:
        blockers.append("glink_return_window_incomplete")
    else:
        a = after[0]
        s = success[0]
        if (a.get("tick") is None or s.get("tick") is None or
                not (a["sequence"] < event["sequence"] < s["sequence"] and
                     a["tick"] <= w0_tick <= s["tick"])):
            blockers.append("w0_order_not_after_glink_return")
        if (a.get("image_base") != image_base or
                a.get("callback_address") != image_base + CUSTOM_RETURN_W0_ENTRY_RVA or
                (int(a.get("flags", 0)) &
                 (EVENT_FLAG_CALLBACK_RETURNED_BIT | EVENT_FLAG_IMAGE_IDENTITY_BIT)) !=
                (EVENT_FLAG_CALLBACK_RETURNED_BIT | EVENT_FLAG_IMAGE_IDENTITY_BIT)):
            blockers.append("glink_return_identity_mismatch")
        if (int(s.get("flags", 0)) & EVENT_FLAG_CALLBACK_RETURNED_BIT) == 0:
            blockers.append("preebs_success_marker_mismatch")

    if w0_summary is None:
        blockers.append("w0_summary_line_missing")
    else:
        if w0_summary.get("present") != 1 or w0_summary.get("valid") != 1:
            blockers.append("xnu_w0_summary_not_valid")
        if w0_summary.get("blockers") != 0:
            blockers.append("xnu_w0_blockers_nonzero")
        if w0_summary.get("w0") != event.get("waiter"):
            blockers.append("w0_summary_value_mismatch")
        if (w0_summary.get("attempt") != event.get("attempt") or
                w0_summary.get("sequence") != event.get("sequence")):
            blockers.append("w0_summary_identity_mismatch")
        if nonce_hex is None or w0_summary.get("nonce_hex") != nonce_hex:
            blockers.append("w0_nonce_binding")

    result["nonce_hex"] = nonce_hex
    result["blockers"] = blockers
    if not blockers:
        value = int(event.get("waiter")) & 0xFFFFFFFF
        result.update({
            "valid": True,
            "status": "valid_zero" if value == 0 else "valid_nonzero",
            "value": value,
            "zero": value == 0,
        })
    return result


def _interpret_glink_handoff(events: list[dict[str, Any]],
                             summary: dict[str, Any] | None,
                             slot: dict[str, Any] | None,
                             assess: dict[str, Any] | None,
                             reasons: list[str],
                             warnings: list[str]) -> dict[str, Any]:
    """Separate base REBS validity from wrapper/body/history conclusions."""
    custom_events = [
        event for event in events
        if event["stage"] in CUSTOM_EVENT_STAGE_NAMES
        or event["stage"] not in EVENT_STAGE_NAMES
    ]
    result = _empty_glink_handoff()
    if not custom_events and summary is None:
        return result

    result["present"] = True
    result["legacy_compatible"] = False
    result["raw_custom_event_count"] = len(custom_events)
    problems: list[str] = []
    supported_stages_only = True
    raw_fields_complete = True
    for event in custom_events:
        if event["stage"] not in CUSTOM_EVENT_STAGE_NAMES:
            supported_stages_only = False
            _add_unique(problems, f"unsupported_stage_0x{event['stage']:x}")
            continue
        _validate_custom_event(event, problems)

    # XNU emits evx for every event once a custom stage is present.  Tick
    # ordering is checked across the complete visible event stream, matching
    # RpmGlinkHandoffAssess's Event.Tick monotonicity rule.
    raw_order_valid = True
    last_tick: int | None = None
    for event in events:
        if event.get("extended_fields") is None:
            raw_fields_complete = False
            continue
        tick = event.get("tick")
        if tick is None:
            raw_fields_complete = False
            continue
        if last_tick is not None and tick < last_tick:
            raw_order_valid = False
            _add_unique(problems, "event_tick_order_invalid")
        last_tick = tick
    if not raw_fields_complete:
        _add_unique(reasons, "glink_event_extended_fields_missing")
    if not raw_order_valid:
        _add_unique(reasons, "glink_event_order_invalid")
    if not supported_stages_only:
        _add_unique(reasons, "glink_custom_stage_unsupported")
    if problems:
        _add_unique(reasons, "glink_custom_event_invalid")

    expected_attempt = None
    if assess is not None:
        expected_attempt = assess.get("attempt")
    if expected_attempt is None and summary is not None:
        expected_attempt = summary.get("attempt")

    selected_custom = [
        event for event in custom_events
        if expected_attempt is None or event.get("attempt") == expected_attempt
    ]
    wrapper_enters = [
        event for event in selected_custom
        if event["stage"] == 0x100
        and (event["flags"] & CUSTOM_FLAG_DXE_WRAPPER_ENTER) != 0
    ]
    body_enters = [
        event for event in selected_custom
        if event["stage"] == 0x100
        and (event["flags"] & CUSTOM_FLAG_DXE_WRAPPER_ENTER) == 0
    ]
    probe_exits = [event for event in selected_custom if event["stage"] == 0x105]
    raw_wrapper_only = bool(wrapper_enters)

    def one(stage: int) -> dict[str, Any] | None:
        matches = [event for event in selected_custom if event["stage"] == stage]
        if len(matches) > 1:
            _add_unique(problems, f"duplicate_custom_stage_0x{stage:x}")
        return matches[0] if matches else None

    enter = one(0x100)
    open_event = one(0x101)
    tx_event = one(0x102)
    wait_event = one(0x103)
    post_event = one(0x104)
    exit_event = one(0x105)

    def word(event: dict[str, Any] | None, index: int) -> int:
        if event is None or index < 0 or index >= len(event.get("counts") or []):
            return 0
        return int(event["counts"][index])

    def second(event: dict[str, Any] | None, index: int) -> int:
        values = event.get("counts_second") if event is not None else None
        if not values or index < 0 or index >= len(values):
            return 0
        return int(values[index])

    derived_history = word(enter, 0)
    open_calls = word(open_event, 0)
    open_returns = word(open_event, 1)
    open_last_result = word(open_event, 2)
    open_failures = word(open_event, 3)
    tx_attempts = word(tx_event, 0)
    tx_published = word(tx_event, 1)
    tx_failures = word(tx_event, 3)
    wait_scans = word(wait_event, 0)
    zero_seen = word(wait_event, 1)
    timeout_seen = word(wait_event, 2)
    post_access = word(post_event, 0)

    derived_cleanup_coverage = False
    if not raw_wrapper_only and len(body_enters) == 1 and len(probe_exits) == 1:
        derived_cleanup_coverage = bool(
            (body_enters[0]["flags"] & CUSTOM_FLAG_COVERAGE_VALID) != 0
            and (probe_exits[0]["flags"] & CUSTOM_FLAG_COVERAGE_VALID) != 0
            and word(probe_exits[0], 0) != 0
        )

    exit_consistent = True
    if exit_event is not None:
        expected_exit = [
            1 if derived_cleanup_coverage else 0,
            open_calls, open_failures, tx_published,
            wait_scans, zero_seen, post_access, 0,
        ]
        actual_exit = [word(exit_event, 0), word(exit_event, 1),
                       word(exit_event, 2), word(exit_event, 3),
                       second(exit_event, 0), second(exit_event, 1),
                       second(exit_event, 2), second(exit_event, 3)]
        if actual_exit != expected_exit:
            exit_consistent = False
            _add_unique(problems, "probe_exit_counts_disagree_with_raw_events")

    expected_local_path = bool(
        assess is not None and assess.get("complete") == 1
        and derived_cleanup_coverage and exit_consistent
        and open_calls != 0 and open_returns == open_calls
        and open_failures == 0 and open_last_result == 0
        and tx_published != 0 and tx_attempts == tx_published
        and tx_failures == 0 and zero_seen != 0 and timeout_seen == 0
        and post_access == 0
    )

    expected_outcome = 6
    if post_access != 0:
        expected_outcome = 5
    elif not derived_cleanup_coverage:
        expected_outcome = 6
    elif open_calls == 0:
        expected_outcome = 1 if derived_history == 1 else 6
    elif open_failures != 0 or open_last_result != 0:
        expected_outcome = 3
    elif tx_published != 0 and (zero_seen == 0 or tx_failures != 0):
        expected_outcome = 4
    elif expected_local_path and derived_history == 2:
        expected_outcome = 2
    elif expected_local_path and derived_history == 1:
        expected_outcome = 7
    else:
        expected_outcome = 6

    summary_present = summary is not None
    summary_wrapper = bool(summary and summary.get("wrapper_only"))
    wrapper_only = raw_wrapper_only or summary_wrapper
    result["summary_present"] = summary_present
    result["summary"] = summary
    result["supported_stages_only"] = supported_stages_only
    result["raw_event_fields_complete"] = raw_fields_complete
    result["raw_event_order_valid"] = raw_order_valid
    result["wrapper_only"] = wrapper_only

    summary_mismatches: list[str] = []
    if summary_present:
        checks = {
            "history": summary["history"] != derived_history,
            "tx_published": summary["tx_published"] != tx_published,
            "zero_seen": summary["zero_seen"] != zero_seen,
            "post_access": summary["post_access"] != post_access,
            "attempt": expected_attempt is not None and summary["attempt"] != expected_attempt,
            "coverage": summary["coverage"] != (1 if derived_cleanup_coverage else 0),
            "local_path_complete": summary["local_path_complete"] != (1 if expected_local_path else 0),
            "outcome": summary["outcome"] != expected_outcome,
            "wrapper_only": summary_wrapper != raw_wrapper_only,
        }
        for field, mismatch in checks.items():
            if mismatch:
                code = f"summary_{field}_mismatch"
                summary_mismatches.append(code)
                _add_unique(problems, code)
        # Positive outcome cannot be paired with a wrapper-only event.
        if wrapper_only and summary["outcome"] in (2, 7):
            _add_unique(problems, "wrapper_claimed_body_outcome")
        if wrapper_only and summary["coverage"] == 1:
            _add_unique(problems, "wrapper_claimed_cleanup_coverage")
        if wrapper_only and summary["local_path_complete"] == 1:
            _add_unique(problems, "wrapper_claimed_local_path")
    else:
        _add_unique(reasons, "glink_assess_summary_missing")

    if problems:
        _add_unique(reasons, "glink_custom_event_invalid")

    cleanup_coverage = bool(
        summary_present and summary["coverage"] == 1
        and derived_cleanup_coverage and raw_fields_complete and raw_order_valid
        and supported_stages_only and not wrapper_only
    )
    body_path_complete = bool(
        summary_present and expected_local_path and summary["local_path_complete"] == 1
        and summary["outcome"] == expected_outcome and summary["outcome"] in (2, 7)
        and not summary_mismatches and raw_fields_complete and raw_order_valid
        and supported_stages_only and not wrapper_only
    )
    valid_body_enter = (
        len(body_enters) == 1
        and body_enters[0]["callback_address"] == body_enters[0]["image_base"] + 0x4c18
        and (body_enters[0]["flags"] & CUSTOM_FLAG_COVERAGE_VALID) != 0
        and (body_enters[0]["flags"] & CUSTOM_FLAG_APSS_CLEANUP) != 0
    )
    valid_probe_exit = (
        len(probe_exits) == 1
        and word(probe_exits[0], 0) == 1
        and (probe_exits[0]["flags"] & CUSTOM_FLAG_PROBE_COMPLETE) != 0
        and (probe_exits[0]["flags"] & CUSTOM_FLAG_COVERAGE_VALID) != 0
    )
    body_coverage = bool(
        body_path_complete and cleanup_coverage and valid_body_enter
        and valid_probe_exit and not wrapper_only and not problems
    )
    if wrapper_only:
        _add_unique(reasons, "glink_wrapper_only_not_body")
    elif result["present"] and not body_coverage:
        _add_unique(reasons, "glink_body_coverage_not_proven")

    result["cleanup_coverage"] = cleanup_coverage
    result["body_coverage"] = body_coverage
    result["body_path_complete"] = body_path_complete
    result["summary_mismatches"] = summary_mismatches
    result["derived"] = {
        "history": derived_history,
        "open_calls": open_calls,
        "open_returns": open_returns,
        "open_last_result": open_last_result,
        "open_failures": open_failures,
        "tx_attempts": tx_attempts,
        "tx_published": tx_published,
        "tx_failures": tx_failures,
        "wait_scans": wait_scans,
        "zero_seen": zero_seen,
        "timeout_seen": timeout_seen,
        "post_access": post_access,
        "cleanup_coverage": bool(derived_cleanup_coverage),
        "local_path_complete": bool(expected_local_path),
        "outcome": expected_outcome,
        "attempt": expected_attempt,
    }
    if wrapper_only:
        result["evidence_scope"] = "wrapper_only_not_body"
    elif body_coverage:
        result["evidence_scope"] = "body_coverage_complete"
    elif summary_present:
        result["evidence_scope"] = "custom_events_without_body_coverage"
    else:
        result["evidence_scope"] = "custom_events_without_resolved_assessment"
    result["problems"] = problems
    return result

def _validate_one_event(event: dict[str, Any], contradictions: list[str],
                        reasons: list[str], problems: list[str]) -> None:
    """Check producer/assessor invariants visible in one CB-REBS event line."""
    def bad(code: str) -> None:
        _add_unique(contradictions, code)
        _add_unique(problems, code)

    stage = event["stage"]
    if event["attempt"] < 1 or event["attempt"] > 4:
        bad("event_attempt_invalid")
    # Base REBS rules apply only to stages 1..7.  Known Glink custom stages
    # have their own validator; unknown stages are rejected by the separate
    # Glink handoff audit and can never authorize a positive result.
    if stage in CUSTOM_EVENT_STAGE_NAMES or stage not in EVENT_STAGE_NAMES:
        return

    flags = event["flags"]
    failure = event["failure"]
    counts_unknown = all(v == COUNT_UNKNOWN for v in event["counts"])
    waiter_unknown = event["waiter"] == COUNT_UNKNOWN
    message_unknown = event["message_id"] == COUNT_UNKNOWN
    all_unknown = counts_unknown and waiter_unknown and message_unknown
    gen = event["allocation_generation"]
    alloc_seq = event["allocation_sequence"]

    if flags & ~EVENT_FLAG_ALLOWED_MASK:
        bad("event_unknown_flag_bits")
    if (flags & EVENT_FLAG_PRESENT_BIT) == 0:
        bad("event_present_flag_missing")
    should_return = stage in (3, 5, 6)  # NPA_AFTER, GLINK_AFTER, EBS_SUCCESS
    if should_return and (flags & EVENT_FLAG_CALLBACK_RETURNED_BIT) == 0:
        bad("event_callback_returned_missing")
    if not should_return and (flags & EVENT_FLAG_CALLBACK_RETURNED_BIT):
        bad("event_callback_returned_unexpected")

    if stage == 1:  # ATTEMPT_BEGIN: AppendEvent flags=0, no snapshot
        if flags != EVENT_FLAG_PRESENT_BIT:
            bad("begin_event_flags_invalid")
        if failure != 0:
            bad("begin_event_failure_nonzero")
        if not all_unknown or gen != 0 or alloc_seq != 0:
            bad("begin_event_fields_not_empty")
        return

    if stage == 6:  # EBS_SUCCESS from FinishAttempt(success=1)
        if flags != (EVENT_FLAG_PRESENT_BIT | EVENT_FLAG_CALLBACK_RETURNED_BIT):
            bad("success_event_flags_invalid")
        if failure != 0:
            bad("success_event_failure_nonzero")
        if not all_unknown or gen != 0 or alloc_seq != 0:
            bad("success_event_fields_not_empty")
        return

    if stage == 7:  # EBS_FAILED: FinishAttempt may carry status, but no snapshot
        if flags != EVENT_FLAG_PRESENT_BIT:
            bad("failed_event_flags_invalid")
        if not all_unknown or gen != 0 or alloc_seq != 0:
            bad("failed_event_fields_not_empty")
        return

    # Boundary stages 2..5.  A producer always ORs PRESENT.
    snapshot_present = bool(flags & EVENT_FLAG_SNAPSHOT_PRESENT_BIT)
    snapshot_valid = bool(flags & EVENT_FLAG_SNAPSHOT_VALID_BIT)
    if not snapshot_present and (flags & (
            EVENT_FLAG_CONTEXT_VALID_BIT | EVENT_FLAG_SNAPSHOT_VALID_BIT |
            EVENT_FLAG_QUEUE_STABLE_BIT | EVENT_FLAG_SCALAR_STABLE_BIT |
            EVENT_FLAG_ALLOCATION_VERIFIED_BIT)):
        bad("event_snapshot_bits_without_present")

    if snapshot_valid:
        if (flags & EVENT_FLAG_SNAPSHOT_REQUIRED_BITS) != EVENT_FLAG_SNAPSHOT_REQUIRED_BITS:
            bad("event_snapshot_valid_flags_incomplete")
        if failure != 0:
            bad("event_snapshot_valid_with_failure")
        if (counts_unknown or waiter_unknown or message_unknown):
            bad("event_snapshot_valid_with_unknown_fields")
        alloc_flag = bool(flags & EVENT_FLAG_ALLOCATION_VERIFIED_BIT)
        ids_ok = gen != 0 and alloc_seq != 0
        if alloc_flag and not ids_ok:
            bad("event_allocation_flag_missing_ids")
        if ids_ok and not alloc_flag:
            bad("event_allocation_ids_without_flag")
        if not alloc_flag and (gen != 0 or alloc_seq != 0):
            bad("event_allocation_ids_without_flag")
        return

    if snapshot_present:
        # A present but invalid snapshot must report a concrete failure, and
        # producer-only valid bits must stay clear.
        if failure == 0:
            bad("event_snapshot_invalid_without_failure")
        if flags & (EVENT_FLAG_QUEUE_STABLE_BIT | EVENT_FLAG_SCALAR_STABLE_BIT |
                    EVENT_FLAG_ALLOCATION_VERIFIED_BIT):
            bad("event_invalid_snapshot_has_valid_only_flags")
        if gen != 0 or alloc_seq != 0:
            bad("event_invalid_snapshot_allocation_nonzero")
        return

    # No snapshot was submitted.  RecordBoundaryInternal then requires a
    # validated identity and writes all snapshot fields as UNKNOWN.
    expected = EVENT_FLAG_PRESENT_BIT | EVENT_FLAG_IMAGE_IDENTITY_BIT
    if stage in (3, 5):
        expected |= EVENT_FLAG_CALLBACK_RETURNED_BIT
    if flags != expected:
        bad("event_no_snapshot_flags_invalid")
    if not all_unknown or gen != 0 or alloc_seq != 0:
        bad("event_no_snapshot_fields_not_unknown")
    expected_failure = 6 if stage in (2, 3) else 0  # 6 = SNAPSHOT_NOT_ATTEMPTED
    if failure != expected_failure:
        bad("event_no_snapshot_failure_mismatch")


def _validate_event_assess_consistency(
    events: list[dict[str, Any]],
    slot: dict[str, Any] | None,
    status: dict[str, Any] | None,
    assess: dict[str, Any] | None,
    npa: dict[str, Any] | None,
    verdict: dict[str, Any] | None,
    capture_complete: bool | None,
    contradictions: list[str],
    reasons: list[str],
    warnings: list[str],
) -> dict[str, Any]:
    """Cross-check visible event fields against assessment/sidecar reports."""
    all_events_visible = bool(
        slot is not None
        and slot["events"] <= 32
        and len(events) == slot["events"]
    )
    event_problems: list[dict[str, Any]] = []
    for event in events:
        problems: list[str] = []
        _validate_one_event(event, contradictions, reasons, problems)
        if problems:
            event_problems.append({"sequence": event["sequence"], "problems": problems})

    audit: dict[str, Any] = {
        "all_events_visible": all_events_visible,
        "visible_event_count": len(events),
        "event_problems": event_problems,
        "computed_callback_order": None,
        "computed_allocation_verified": None,
        "selected_attempt_stage_counts": {},
    }

    # Sidecar nonce is required nonzero by RpmEbsHandoffValidateAndCopyReason.
    # XNU also passes header.BootNonce as ExpectedBootNonce, so a zero value
    # necessarily sets CROSS_BOOT; a nonzero sidecar and CROSS_BOOT cannot both
    # come from a copied handoff record.
    if status is not None and status.get("decoded") == 1:
        nonce_zero = status["nonce_hex"] == "0000000000000000"
        # A zero sidecar nonce is legitimate when no protocol was found or
        # handoff was rejected.  It is impossible only once a copied record is
        # actually assessed by XNU.
        if assess is not None:
            if nonce_zero:
                _add_unique(contradictions, "sidecar_nonce_zero_with_assess")
                if verdict is not None and not (verdict["blockers"] & BLOCKER_CROSS_BOOT_BIT):
                    _add_unique(contradictions, "nonce_zero_without_cross_boot_blocker")
            elif verdict is not None and (verdict["blockers"] & BLOCKER_CROSS_BOOT_BIT):
                _add_unique(contradictions, "cross_boot_blocker_with_nonzero_sidecar_nonce")

    if assess is None:
        return audit

    # Verdict/blockers versus NPA outputs are derived by RpmEbsCaptureAssess
    # whenever an assessment line exists, independent of event-line visibility.
    if verdict is not None and npa is not None:
        blockers = verdict["blockers"]
        pre_v = npa["pre_snapshot_valid"] == 1
        post_v = npa["post_snapshot_valid"] == 1
        context_stable = npa["context_stable"] == 1

        if post_v:
            expected_empty = int(npa["post_raw"][0] == 0 and npa["post_raw"][1] == 0 and npa["post_raw"][2] == 0)
            expected_unfinished = int(npa["post_raw"][0] != 0 or npa["post_raw"][1] != 0)
            expected_completed = int(npa["post_raw"][2] != 0)
            expected_waiter = int(npa["waiter_raw"] != 0)
            if verdict["empty"] != expected_empty:
                _add_unique(contradictions, "verdict_empty_disagrees_with_post_counts")
            if verdict["unfinished"] != expected_unfinished:
                _add_unique(contradictions, "verdict_unfinished_disagrees_with_post_counts")
            if verdict["completed"] != expected_completed:
                _add_unique(contradictions, "verdict_completed_disagrees_with_post_counts")
            if verdict["waiter"] != expected_waiter:
                _add_unique(contradictions, "verdict_waiter_disagrees_with_npa_waiter")
            if bool(blockers & BLOCKER_NPA_UNFINISHED_BIT) != bool(expected_unfinished):
                _add_unique(contradictions, "npa_unfinished_blocker_disagrees_with_counts")
            if bool(blockers & BLOCKER_NPA_COMPLETED_UNRETIRED_BIT) != bool(expected_completed):
                _add_unique(contradictions, "npa_completed_blocker_disagrees_with_counts")
            if bool(blockers & BLOCKER_NPA_WAITER_ACTIVE_BIT) != bool(expected_waiter):
                _add_unique(contradictions, "npa_waiter_blocker_disagrees_with_counts")
        else:
            if any((verdict["empty"], verdict["unfinished"], verdict["completed"], verdict["waiter"])):
                _add_unique(contradictions, "verdict_nonzero_without_valid_post_snapshot")
            if blockers & (BLOCKER_NPA_UNFINISHED_BIT | BLOCKER_NPA_COMPLETED_UNRETIRED_BIT |
                           BLOCKER_NPA_WAITER_ACTIVE_BIT):
                _add_unique(contradictions, "npa_queue_blocker_without_valid_post_snapshot")

        if context_stable and not (pre_v and post_v):
            _add_unique(contradictions, "context_stable_without_both_snapshots")
        if capture_complete is True:
            if bool(blockers & BLOCKER_NPA_PRE_SNAPSHOT_BIT) != (not pre_v):
                _add_unique(contradictions, "npa_pre_snapshot_blocker_mismatch")
            if bool(blockers & BLOCKER_NPA_POST_SNAPSHOT_BIT) != (not post_v):
                _add_unique(contradictions, "npa_post_snapshot_blocker_mismatch")
            expected_context_block = bool(post_v and not context_stable)
            if bool(blockers & BLOCKER_CONTEXT_CHANGED_BIT) != expected_context_block:
                _add_unique(contradictions, "npa_context_blocker_mismatch")

    if assess["identity"] == 0 and verdict is not None:
        if not (verdict["blockers"] & BLOCKER_CALLBACK_IDENTITY_BIT):
            _add_unique(contradictions, "identity_failure_without_callback_identity_blocker")

    # Order/allocation/snapshot checks below use selected events from the
    # successful attempt.  They are only complete when all emitted events were
    # visible (the logger prints at most the first eight).
    if not all_events_visible:
        return audit

    attempt = assess["attempt"]
    selected_by_stage: dict[int, list[dict[str, Any]]] = {}
    for event in events:
        if event["attempt"] == attempt:
            selected_by_stage.setdefault(event["stage"], []).append(event)
    audit["selected_attempt_stage_counts"] = {
        str(stage): len(items) for stage, items in sorted(selected_by_stage.items())
    }
    unique_stages = {
        stage: selected_by_stage.get(stage, [])[0]
        for stage in (1, 2, 3, 4, 5)
        if len(selected_by_stage.get(stage, [])) == 1
    }
    stages_unique = len(unique_stages) == 5

    if capture_complete is True:
        if not stages_unique:
            _add_unique(contradictions, "assess_complete_without_unique_selected_stages")
        else:
            for stage in (2, 3, 4, 5):
                event = unique_stages[stage]
                if not (event["flags"] & EVENT_FLAG_IMAGE_IDENTITY_BIT):
                    _add_unique(contradictions, "assess_complete_without_event_identity_flag")
                if stage in (3, 5) and not (event["flags"] & EVENT_FLAG_CALLBACK_RETURNED_BIT):
                    _add_unique(contradictions, "assess_complete_without_event_returned_flag")
            success_events = [e for e in events if e["stage"] == 6]
            if not success_events:
                _add_unique(contradictions, "assess_complete_without_success_event")
            elif not (verdict is not None and (verdict["blockers"] & BLOCKER_INCONSISTENT_BIT)):
                if len(success_events) != 1 or success_events[0]["attempt"] != attempt:
                    _add_unique(contradictions, "assess_attempt_disagrees_with_success_event")

    if all(stage in unique_stages for stage in (2, 3, 4, 5)):
        npa_before = unique_stages[2]
        npa_after = unique_stages[3]
        glink_before = unique_stages[4]
        glink_after = unique_stages[5]
        if npa_after["sequence"] < glink_before["sequence"]:
            computed_order = 1
        elif glink_after["sequence"] < npa_before["sequence"]:
            computed_order = 0
        else:
            computed_order = COUNT_UNKNOWN
        audit["computed_callback_order"] = computed_order
        if assess["order_code"] != computed_order:
            _add_unique(contradictions, "assess_order_disagrees_with_event_sequence")

        expected_alloc = bool(
            (npa_before["flags"] & EVENT_FLAG_ALLOCATION_VERIFIED_BIT)
            and (npa_after["flags"] & EVENT_FLAG_ALLOCATION_VERIFIED_BIT)
            and npa_before["allocation_generation"] != 0
            and npa_before["allocation_generation"] == npa_after["allocation_generation"]
            and npa_before["allocation_sequence"] == npa_after["allocation_sequence"]
        )
        audit["computed_allocation_verified"] = expected_alloc
        if (assess["allocation"] == 1) != expected_alloc:
            _add_unique(contradictions, "assess_allocation_disagrees_with_event_fields")

        if npa is not None:
            if npa["pre_snapshot_valid"] == 1 and not _event_snapshot_support_ok(npa_before):
                _add_unique(contradictions, "assessment_pre_snapshot_without_event_support")
            if npa["post_snapshot_valid"] == 1 and not _event_snapshot_support_ok(npa_after):
                _add_unique(contradictions, "assessment_post_snapshot_without_event_support")

    return audit


def _interpret_block(entries: list[dict[str, Any]], block_index: int) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for entry in entries:
        counts[entry["kind"]] = counts.get(entry["kind"], 0) + 1

    contradictions: list[str] = []
    reasons: list[str] = []
    warnings: list[str] = []

    if counts.get("malformed", 0):
        _add_unique(contradictions, "malformed_cb_rebs_line")

    for kind in ("slot", "status", "record_invalid", "assess", "npa", "verdict",
                 "diag_gate", "diag_npa", "diag_tracker", "diag_life", "no_chosen",
                 "glink_handoff", "glink_w0"):
        if counts.get(kind, 0) > 1:
            _add_unique(contradictions, f"duplicate_{kind}_marker")

    slot = next((e for e in entries if e["kind"] == "slot"), None)
    status = next((e for e in entries if e["kind"] == "status"), None)
    record_invalid = next((e for e in entries if e["kind"] == "record_invalid"), None)
    assess = next((e for e in entries if e["kind"] == "assess"), None)
    npa = next((e for e in entries if e["kind"] == "npa"), None)
    verdict = next((e for e in entries if e["kind"] == "verdict"), None)
    diag_gate = next((e for e in entries if e["kind"] == "diag_gate"), None)
    diag_npa = next((e for e in entries if e["kind"] == "diag_npa"), None)
    diag_tracker = next((e for e in entries if e["kind"] == "diag_tracker"), None)
    diag_life = next((e for e in entries if e["kind"] == "diag_life"), None)
    no_chosen = next((e for e in entries if e["kind"] == "no_chosen"), None)
    glink_summary = next((e for e in entries if e["kind"] == "glink_handoff"), None)
    glink_w0_summary = next((e for e in entries if e["kind"] == "glink_w0"), None)
    events = [e for e in entries if e["kind"] == "event"]
    events_ext = [e for e in entries if e["kind"] == "event_ext"]

    timestamps = [e["timestamp"] for e in entries if e.get("timestamp") is not None]
    source_lines = [n for e in entries for n in (e["source_line_start"], e["source_line_end"])]

    block: dict[str, Any] = {
        "block_index": block_index,
        "source_line_start": min(source_lines) if source_lines else None,
        "source_line_end": max(source_lines) if source_lines else None,
        "timestamp_start": min(timestamps) if timestamps else None,
        "timestamp_end": max(timestamps) if timestamps else None,
        "markers": dict(sorted(counts.items())),
        "slot": slot,
        "status": status,
        "record_invalid": record_invalid,
        "assess": assess,
        "npa": npa,
        "verdict": verdict,
        "diagnostics": {
            "present": any(x is not None for x in (
                diag_gate, diag_npa, diag_tracker, diag_life)),
            "gate": diag_gate,
            "npa": diag_npa,
            "tracker_present": diag_tracker is not None and diag_life is not None,
            "tracker": diag_tracker,
            "life": diag_life,
        },
        "events": events,
        "event_extensions": events_ext,
        "glink_handoff": _empty_glink_handoff(),
        "glink_return_w0": _empty_glink_return_w0(),
        "contradictions": contradictions,
        "reasons": reasons,
        "warnings": warnings,
    }

    if no_chosen is not None:
        if len(entries) != 1:
            _add_unique(contradictions, "no_chosen_mixed_with_capture_lines")
        _add_unique(reasons, "no_chosen_gated")
        block.update({
            "record_integrity_valid": False,
            "identity_valid": None,
            "capture_complete": None,
            "callback_order": "unknown",
            "allocation_verified": None,
            "npa_counts": {"observed": False, "counts_comparable": False},
            "blockers": {"value": None, "hex": None, "names": [], "permanent_unobserved_present": False},
            "report_complete": counts.get("no_chosen", 0) == 1 and len(entries) == 1,
            "capture_valid": False,
            "handoff_status_valid": False,
            "status_clean": False,
            "acceptance_ready": False,
            "event_audit": {
                "all_events_visible": False,
                "visible_event_count": 0,
                "extended_event_field_count": 0,
                "event_problems": [],
                "computed_callback_order": None,
                "computed_allocation_verified": None,
                "selected_attempt_stage_counts": {},
            },
            "glink_handoff": _empty_glink_handoff(),
            "glink_return_w0": _empty_glink_return_w0(),
            "limits": _interpretation_limits(),
        })
        return block

    if slot is None:
        _add_unique(reasons, "slot_line_missing")
    if status is None:
        _add_unique(reasons, "status_line_missing")
    if slot is not None and slot["hdr"] == 1 and slot["assess"] == 1:
        if assess is None:
            _add_unique(reasons, "assess_line_missing")
        if npa is None:
            _add_unique(reasons, "npa_line_missing")
        if verdict is None:
            _add_unique(reasons, "verdict_line_missing")

    slot_shape_valid = False
    if slot is not None:
        if slot["present"] != 1:
            _add_unique(reasons, "slot_not_present")
        if slot["length"] != CAPTURE_SIZE:
            _add_unique(reasons, "record_size_invalid")
        if slot["magic"] != CAPTURE_MAGIC:
            _add_unique(reasons, "record_magic_invalid")
        if slot["zero"] != 0:
            _add_unique(reasons, "record_all_zero")
        if slot["zero"] == 1 and any((slot["magic"], slot["state"], slot["events"], slot["hdr"], slot["assess"])):
            _add_unique(contradictions, "slot_zero_flag_conflicts_with_nonzero_fields")
        if slot["hdr"] != 1:
            _add_unique(reasons, "record_header_invalid")
        if slot["assess"] != 1:
            _add_unique(reasons, "record_assessment_invalid")
        if slot["state"] != 2:
            _add_unique(reasons, "record_not_sealed")
        if slot["crc_expected"] != slot["crc_actual"]:
            _add_unique(reasons, "slot_crc_mismatch")
        if (slot["present"] == 1 and slot["length"] == CAPTURE_SIZE and
                slot["magic"] == CAPTURE_MAGIC and slot["zero"] == 0 and
                slot["hdr"] == 1 and slot["assess"] == 1):
            slot_shape_valid = True

    if slot is not None:
        if slot["hdr"] == 1 and slot["assess"] == 1:
            if record_invalid is not None:
                _add_unique(contradictions, "record_invalid_with_slot_claiming_valid")
            if assess is None:
                _add_unique(reasons, "record_claims_valid_but_assess_line_missing")
        else:
            if record_invalid is None:
                _add_unique(reasons, "record_invalid_line_missing")
            if assess is not None:
                _add_unique(contradictions, "assess_line_with_slot_claiming_invalid")

    if record_invalid is not None and slot is not None:
        if record_invalid["header"] != slot["hdr"] or record_invalid["assess"] != slot["assess"]:
            _add_unique(contradictions, "record_invalid_flags_disagree_with_slot")

    record_integrity_valid = False
    if slot_shape_valid and assess is not None and record_invalid is None:
        if assess["ok"] != 1:
            _add_unique(reasons, "assess_not_ok")
        if assess["format"] != 1:
            _add_unique(reasons, "assess_format_invalid")
        if assess["sealed"] != 1:
            _add_unique(reasons, "assess_not_sealed")
        if assess["crc"] != 1:
            _add_unique(reasons, "assess_crc_invalid")
        if assess["ok"] == 1 and not all((assess["format"], assess["sealed"], assess["crc"])):
            _add_unique(contradictions, "assess_ok_without_format_sealed_crc")
        if assess["sealed"] == 1 and slot["state"] != 2:
            _add_unique(contradictions, "assess_sealed_disagrees_with_slot_state")
        if assess["crc"] == 1 and slot["crc_expected"] != slot["crc_actual"]:
            _add_unique(contradictions, "assess_crc_disagrees_with_slot_crc")
        if assess["format"] == 1 and slot["hdr"] != 1:
            _add_unique(contradictions, "assess_format_disagrees_with_slot_header")
        record_integrity_valid = (
            slot_shape_valid
            and assess["ok"] == 1
            and assess["format"] == 1
            and assess["sealed"] == 1
            and assess["crc"] == 1
            and not contradictions
        )

    identity_valid: bool | None = None
    capture_complete: bool | None = None
    callback_order = "unknown"
    allocation_verified: bool | None = None
    if assess is not None:
        identity_valid = assess["identity"] == 1
        capture_complete = assess["complete"] == 1
        callback_order = assess["order"]
        allocation_verified = assess["allocation"] == 1
        if not identity_valid:
            _add_unique(reasons, "identity_failed")
        if not capture_complete:
            _add_unique(reasons, "capture_incomplete")
        if assess["order"] in ("unknown", "invalid"):
            _add_unique(reasons, "callback_order_unknown" if assess["order"] == "unknown" else "callback_order_invalid")
        if assess["attempt"] < 1 or assess["attempt"] > 4:
            _add_unique(reasons, "attempt_out_of_range")
    elif slot is not None and slot["hdr"] == 1 and slot["assess"] == 1:
        _add_unique(reasons, "identity_not_observed")
        _add_unique(reasons, "capture_completeness_not_observed")

    expected_event_lines: int | None = None
    if slot is not None:
        expected_event_lines = slot["events"]
        if slot["events"] > 8 and len(events) == 8:
            _add_unique(warnings, "legacy_observer_truncated_to_8")
        if len(events) != expected_event_lines:
            _add_unique(reasons, "event_lines_count_mismatch")
            if len(events) > expected_event_lines:
                _add_unique(contradictions, "extra_event_lines")
        sequences = [e["sequence"] for e in events]
        if len(sequences) != len(set(sequences)):
            _add_unique(contradictions, "duplicate_event_sequence")
        if sequences and sequences != list(range(1, len(sequences) + 1)):
            _add_unique(reasons, "event_sequence_not_contiguous")

    handoff_status_valid = False
    status_clean = False
    if status is not None and status.get("decoded") == 1:
        if status["proto"] != 1 or status["signature"] != CAPTURE_MAGIC or status["version"] != 2:
            _add_unique(reasons, "status_protocol_identity_invalid")
        if status["first_failure"] != 0:
            _add_unique(reasons, "status_first_failure_nonzero")
        if not status["final_failure_known"]:
            _add_unique(warnings, "efail_missing_legacy_or_truncated")
        elif status["final_failure"] != 0:
            _add_unique(reasons, "status_final_failure_nonzero")
        if status["nonce_hex"] == "0000000000000000":
            _add_unique(reasons, "sidecar_nonce_zero")
            if status["darwin_result"] == 1 and status["darwin_failure"] == 0:
                _add_unique(contradictions, "darwin_copied_with_zero_nonce")
        if (status["darwin_result"] == 1 and status["darwin_failure"] == 0 and
                status["nonce_hex"] != "0000000000000000"):
            handoff_status_valid = True
        else:
            _add_unique(reasons, "darwin_handoff_not_copied")
            if status["darwin_result"] == 1 and status["darwin_failure"] != 0:
                _add_unique(contradictions, "darwin_copied_with_nonzero_failure")
            if status["darwin_result"] == 2 and status["darwin_failure"] == 0:
                _add_unique(contradictions, "darwin_zeroed_without_failure")

        if slot is not None:
            if (status["slot_magic"] != slot["magic"] or
                    status["slot_zero"] != slot["zero"] or
                    status["slot_length"] != slot["length"] or
                    status["slot_state"] != slot["state"]):
                _add_unique(contradictions, "status_slot_tuple_mismatch")
            if status["record_state"] != slot["state"]:
                _add_unique(contradictions, "status_record_state_mismatch")
            if status["events"] != slot["events"]:
                _add_unique(contradictions, "status_event_count_mismatch")
            if status["darwin_result"] == 1 and slot["magic"] != CAPTURE_MAGIC:
                _add_unique(contradictions, "status_copied_but_slot_magic_invalid")
            if status["darwin_result"] == 2 and slot_shape_valid:
                _add_unique(contradictions, "status_not_copied_but_slot_valid")

        status_clean = (
            status["proto"] == 1
            and status["signature"] == CAPTURE_MAGIC
            and status["version"] == 2
            and status["stage"] == 13
            and status["first_failure"] == 0
            and status["final_failure_known"]
            and status["final_failure"] == 0
            and (status["callback_mask"] & 0xF) == 0xF
            and status["record_state"] == 2
            and status["darwin_result"] == 1
            and status["darwin_failure"] == 0
            and status["nonce_hex"] != "0000000000000000"
            and slot is not None
            and status["events"] == slot["events"]
        )
        if status["stage"] != 13:
            _add_unique(reasons, "status_stage_not_sealed")
        if (status["callback_mask"] & 0xF) != 0xF:
            _add_unique(reasons, "status_callback_mask_incomplete")
    elif status is not None:
        _add_unique(reasons, "status_not_decoded")

    npa_counts: dict[str, Any]
    if npa is None:
        npa_counts = {"observed": False, "counts_comparable": False}
    else:
        npa_counts = {
            "observed": True,
            "pre_raw": npa["pre_raw"],
            "post_raw": npa["post_raw"],
            "pre": npa["pre"],
            "post": npa["post"],
            "pre_unknown_mask": npa["pre_unknown_mask"],
            "post_unknown_mask": npa["post_unknown_mask"],
            "pre_snapshot_valid": npa["pre_snapshot_valid"] == 1,
            "post_snapshot_valid": npa["post_snapshot_valid"] == 1,
            "snapshots_valid": npa["snapshots_valid"],
            "context_stable": npa["context_stable"] == 1,
            "counts_comparable": npa["counts_comparable"],
            "waiter_raw": npa["waiter_raw"],
            "waiter": npa["waiter"],
            "waiter_unknown": npa["waiter_unknown"],
            "message_id_raw": npa["message_id_raw"],
            "message_id": npa["message_id"],
            "message_id_unknown": npa["message_id_unknown"],
        }
        if not npa["snapshots_valid"]:
            _add_unique(reasons, "npa_snapshot_invalid")
        elif not npa["context_stable"]:
            _add_unique(reasons, "npa_context_not_stable")

    blockers_obj: dict[str, Any] = {
        "value": None,
        "hex": None,
        "names": [],
        "permanent_unobserved_present": False,
    }
    if verdict is not None:
        blockers_obj = {
            "value": verdict["blockers"],
            "hex": verdict["blockers_hex"],
            "names": verdict["blocker_names"],
            "permanent_unobserved_present": (
                verdict["blockers"] & PERMANENT_UNOBSERVED_BITS
            ) == PERMANENT_UNOBSERVED_BITS,
        }
        if not blockers_obj["permanent_unobserved_present"]:
            _add_unique(contradictions, "permanent_unobserved_blocker_bits_missing")
        if npa is not None and npa["post_snapshot_valid"] == 1:
            expected_empty = int(
                npa["post_raw"][0] == 0
                and npa["post_raw"][1] == 0
                and npa["post_raw"][2] == 0
            )
            expected_unfinished = int(npa["post_raw"][0] != 0 or npa["post_raw"][1] != 0)
            expected_completed = int(npa["post_raw"][2] != 0)
            expected_waiter = int(npa["waiter_raw"] != 0)
            if verdict["empty"] != expected_empty:
                _add_unique(contradictions, "verdict_empty_disagrees_with_post_counts")
            if verdict["unfinished"] != expected_unfinished:
                _add_unique(contradictions, "verdict_unfinished_disagrees_with_post_counts")
            if verdict["completed"] != expected_completed:
                _add_unique(contradictions, "verdict_completed_disagrees_with_post_counts")
            if verdict["waiter"] != expected_waiter:
                _add_unique(contradictions, "verdict_waiter_disagrees_with_npa_waiter")
            if verdict["unfinished"] == 1 and not (verdict["blockers"] & 0x00020000):
                _add_unique(contradictions, "unfinished_without_blocker_bit")
            if verdict["completed"] == 1 and not (verdict["blockers"] & 0x00040000):
                _add_unique(contradictions, "completed_without_blocker_bit")
            if verdict["waiter"] == 1 and not (verdict["blockers"] & 0x00080000):
                _add_unique(contradictions, "waiter_without_blocker_bit")

    extensions_consistent = _attach_event_extensions(entries, events, reasons)
    event_audit = _validate_event_assess_consistency(
        events, slot, status, assess, npa, verdict, capture_complete,
        contradictions, reasons, warnings,
    )
    event_audit["event_extensions_consistent"] = extensions_consistent
    event_audit["extended_event_field_count"] = sum(
        1 for event in events if event.get("extended_fields") is not None
    )
    glink_handoff = _interpret_glink_handoff(
        events, glink_summary, slot, assess, reasons, warnings,
    )
    glink_return_w0 = _interpret_glink_return_w0(
        events, glink_w0_summary, slot, status, assess,
    )
    if assess is not None and assess["allocation"] == 0:
        _add_unique(reasons, "allocation_unverified")

    report_complete = False
    if slot is not None and status is not None and not counts.get("malformed", 0):
        if slot["hdr"] == 1 and slot["assess"] == 1:
            report_complete = (
                record_invalid is None
                and assess is not None
                and npa is not None
                and verdict is not None
                and expected_event_lines is not None
                and len(events) == expected_event_lines
            )
        else:
            report_complete = record_invalid is not None and not events

    capture_valid = bool(
        record_integrity_valid
        and identity_valid is True
        and capture_complete is True
        and report_complete
        and not contradictions
    )
    local_blockers = (
        verdict["blockers"] & ~PERMANENT_UNOBSERVED_BITS
        if verdict is not None else 0
    )
    acceptance_ready = bool(
        capture_valid
        and handoff_status_valid
        and status_clean
        and verdict is not None
        and allocation_verified is True
        and event_audit["all_events_visible"]
        and event_audit["event_extensions_consistent"]
        and (not glink_handoff["present"] or glink_handoff["body_coverage"])
        and local_blockers == 0
        and not contradictions
        and not reasons
        and not warnings
    )

    if not capture_valid:
        if slot is not None and slot["magic"] != CAPTURE_MAGIC:
            _add_unique(reasons, "capture_has_no_valid_record")
        elif not report_complete:
            _add_unique(reasons, "report_incomplete")

    block.update({
        "record_integrity_valid": record_integrity_valid,
        "identity_valid": identity_valid,
        "capture_complete": capture_complete,
        "callback_order": callback_order,
        "allocation_verified": allocation_verified,
        "npa_counts": npa_counts,
        "blockers": blockers_obj,
        "report_complete": report_complete,
        "capture_valid": capture_valid,
        "handoff_status_valid": handoff_status_valid,
        "status_clean": status_clean,
        "acceptance_ready": acceptance_ready,
        "event_audit": event_audit,
        "glink_handoff": glink_handoff,
        "glink_return_w0": glink_return_w0,
        "limits": _interpretation_limits(),
    })
    return block


def parse_logical_lines(logical_lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Parse normalized logical lines while preserving optional provenance."""
    parsed: list[dict[str, Any]] = []
    for logical in logical_lines:
        entry = parse_capture_line(logical)
        if entry is None:
            if parsed and parsed[-1].get("kind") != "_break":
                parsed.append({"kind": "_break"})
            continue
        if logical.get("frame_lines"):
            entry["frame_lines"] = list(logical["frame_lines"])
        parsed.append(entry)
    return parsed


def group_parsed_lines(parsed: list[dict[str, Any]], *,
                       max_block_gap: int = 1_000_000) -> list[list[dict[str, Any]]]:
    groups: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    last_timestamp: int | None = None
    for entry in parsed:
        if entry["kind"] == "_break":
            if current:
                groups.append(current)
                current = []
                last_timestamp = None
            continue
        timestamp = entry.get("timestamp")
        if current and timestamp is not None and last_timestamp is not None:
            if timestamp < last_timestamp or timestamp - last_timestamp > max_block_gap:
                groups.append(current)
                current = []
                last_timestamp = None
        current.append(entry)
        if timestamp is not None:
            last_timestamp = timestamp
    if current:
        groups.append(current)
    return groups


def interpret_bytes(raw: bytes, *, source_name: str = "<bytes>",
                    max_block_gap: int = 1_000_000) -> dict[str, Any]:
    logical_lines = normalize_capture_lines(raw)
    parsed = parse_logical_lines(logical_lines)
    groups = group_parsed_lines(parsed, max_block_gap=max_block_gap)
    blocks = [_interpret_block(group, index + 1) for index, group in enumerate(groups)]
    for block in blocks:
        block["semantic_acceptance_ready"] = block["acceptance_ready"]
        block["source_consistency"] = {
            "checked": False,
            "source_consistent": None,
            "single_capture_ready": False,
            "reason": "plain_text_mode_has_no_uxnl1_frame_metadata",
        }
        block["single_capture_ready"] = False
    marker_match = SYNTHETIC_MARKER_RE.search(raw[:4096].decode("utf-8", "replace"))
    return {
        "schema": SCHEMA,
        "tool": "cheeseburger_cb_rebs_interpret.py",
        "input_mode": "text_semantic_only",
        "source_consistency_checked": False,
        "source": source_name,
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "synthetic_marker": bool(marker_match),
        "logical_line_count": len(logical_lines),
        "block_count": len(blocks),
        "capture_valid_block_count": sum(1 for b in blocks if b["capture_valid"]),
        "acceptance_ready_block_count": sum(1 for b in blocks if b["acceptance_ready"]),
        "semantic_acceptance_ready_block_count": sum(1 for b in blocks if b["acceptance_ready"]),
        "source_consistent_block_count": 0,
        "single_capture_ready_block_count": 0,
        "blocks": blocks,
    }


def interpret_file(path: Path, *, max_block_gap: int = 1_000_000) -> dict[str, Any]:
    raw = path.read_bytes()
    return interpret_bytes(raw, source_name=str(path), max_block_gap=max_block_gap)

def nonce_boundary_review(repo_root: Path | None = None) -> dict[str, Any]:
    """Static, read-only source review of nonce checks in the diagnostic path."""
    if repo_root is None:
        repo_root = Path(__file__).resolve().parents[1]
    capture_h = repo_root / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h"
    rpm_ebs = repo_root / "drivers/CheeseburgerInput/CheeseburgerRpmEbs.h"
    handoff = repo_root / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsHandoff.h"
    darwinboot = repo_root / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"

    def text(path: Path) -> str:
        return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""

    rpm_text = text(rpm_ebs)
    capture_text = text(capture_h)
    handoff_text = text(handoff)
    darwin_text = text(darwinboot)

    checks = {
        "xnu_assess_uses_header_nonce": bool(re.search(
            r"RpmEbsCaptureAssess\s*\(\s*gSlotCopy\s*,\s*gSummary\.header\.BootNonce",
            rpm_text,
            re.S,
        )),
        # R2.60 uses the printed sidecar nonce only as a diagnostic
        # correlation id. This check rejects an actual sidecar/header
        # comparison, not the read itself.
        "xnu_does_not_compare_sidecar_nonce_to_header": not bool(re.search(
            r"gSummary\.status\.BootNonce\s*[!=]=\s*gSummary\.header\.BootNonce"
            r"|gSummary\.header\.BootNonce\s*[!=]=\s*gSummary\.status\.BootNonce",
            rpm_text,
        )),
        "xnu_assess_output_is_format_crc_only": bool(re.search(
            r"return\s*\(Assessment->FormatValid\s*&&\s*Assessment->CrcValid\)\s*\?\s*1u\s*:\s*0u",
            capture_text,
            re.S,
        )),
        "darwin_handoff_checks_header_vs_protocol_nonce":
            "Header.BootNonce != Protocol->BootNonce" in handoff_text,
        "darwin_sidecar_copies_protocol_nonce": bool(re.search(
            r"Status\.BootNonce\s*=\s*Proto->BootNonce", darwin_text
        )),
        "darwin_handoff_checks_record_address":
            "Protocol->RecordAddress != (RPM_EBS_P_U64)(unsigned long long)(Record)" in handoff_text,
    }

    return {
        "source_checks": checks,
        "guaranteed_within_this_path": [
            "DarwinBoot compares the sealed record's BootNonce with the DxeCore protocol BootNonce before copying",
            "DarwinBoot copies the protocol nonce into the 96-byte status sidecar",
            "XNU checks format, CRC, sealed state, raw-PE identity, callback completeness, and event consistency through RpmEbsCaptureAssess",
            "The diagnostic record can distinguish missing, zeroed, copied, and specific failure stages through the sidecar",
        ],
        "not_independent_or_not_observable": [
            "XNU calls RpmEbsCaptureAssess with gSummary.header.BootNonce as ExpectedBootNonce, so the cross-boot comparison is self-comparison",
            "The XNU CB-REBS log does not print the record header nonce, so the sidecar nonce cannot be compared with it from this log alone",
            "The DxeCore nonce is a diagnostic correlation token derived locally, not a cryptographic boot identity or external attestation",
            "No CB-REBS field proves the prior-stage writer exited, AP FIFO global exclusivity, physical RPM queue state, or a remote RPM reset",
            "Android logs or a later boot cannot substitute for same-boot XNU evidence",
        ],
        "direct_implications": [
            "Do not treat assess ok=1 or a matching internal nonce as independent proof of a fresh platform boot",
            "Use the sidecar stage/failure, raw-PE identity, callback sequence, NPA snapshots, and explicit blockers as separate evidence",
        ],
    }


def build_report(paths: Iterable[Path], *, max_block_gap: int = 1_000_000,
                 repo_root: Path | None = None) -> dict[str, Any]:
    files = [interpret_file(Path(p), max_block_gap=max_block_gap) for p in paths]
    return {
        "schema": SCHEMA,
        "tool": "cheeseburger_cb_rebs_interpret.py",
        "files": files,
        "total_blocks": sum(f["block_count"] for f in files),
        "total_capture_valid_blocks": sum(f["capture_valid_block_count"] for f in files),
        "total_acceptance_ready_blocks": sum(f["acceptance_ready_block_count"] for f in files),
        "input_mode": "text_semantic_only",
        "source_consistency_checked": False,
        "total_single_capture_ready_blocks": 0,
        "nonce_boundary_review": nonce_boundary_review(repo_root),
    }


def _fmt_bool(value: Any) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


def format_human(report: dict[str, Any]) -> str:
    out: list[str] = []
    out.append(
        f"CB-REBS offline report: {len(report['files'])} file(s), "
        f"{report['total_blocks']} block(s), "
        f"{report['total_capture_valid_blocks']} capture-valid, "
        f"{report['total_acceptance_ready_blocks']} acceptance-ready"
    )
    mode = report.get("input_mode", "text_semantic_only")
    if mode == "text_semantic_only":
        out.append(
            "Input mode: text_semantic_only (plain text has no UXNL1 frame metadata; "
            "acceptance_ready is semantic only, not source consistency)"
        )
    else:
        out.append(
            f"Input mode: {mode} (semantic fields and frame-source provenance are separate)"
        )
    for f in report["files"]:
        out.append("")
        out.append(
            f"FILE {f['source']} bytes={f['bytes']} sha256={f['sha256']} "
            f"synthetic={'yes' if f['synthetic_marker'] else 'no'}"
        )
        if not f["blocks"]:
            out.append("  no CB-REBS capture block found")
            continue
        for b in f["blocks"]:
            span = f"{b['source_line_start']}-{b['source_line_end']}"
            out.append(
                f"  BLOCK {b['block_index']} lines={span} "
                f"timestamps={b['timestamp_start']}..{b['timestamp_end']}"
            )
            out.append(
                f"    capture_valid={_fmt_bool(b['capture_valid'])} "
                f"record_integrity={_fmt_bool(b['record_integrity_valid'])} "
                f"identity={_fmt_bool(b['identity_valid'])} "
                f"complete={_fmt_bool(b['capture_complete'])} "
                f"report_complete={_fmt_bool(b['report_complete'])}"
            )
            out.append(
                f"    callback_order={b['callback_order']} "
                f"allocation_verified={_fmt_bool(b['allocation_verified'])} "
                f"handoff_status_valid={_fmt_bool(b['handoff_status_valid'])} "
                f"status_clean={_fmt_bool(b['status_clean'])} "
                f"acceptance_ready={_fmt_bool(b['acceptance_ready'])} "
                f"single_capture_ready={_fmt_bool(b.get('single_capture_ready'))}"
            )
            provenance = b.get("source_consistency") or {}
            if provenance.get("checked"):
                out.append(
                    "    source_consistency: "
                    f"checked=yes source_consistent={_fmt_bool(provenance.get('source_consistent'))} "
                    f"single_capture_ready={_fmt_bool(b.get('single_capture_ready'))} "
                    f"strict_acceptance_ready={_fmt_bool(provenance.get('strict_acceptance_ready'))} "
                    f"frame_jsonl_lines={provenance.get('frame_jsonl_line_start')}-"
                    f"{provenance.get('frame_jsonl_line_end')} "
                    f"sequences={provenance.get('sequence_start')}.."
                    f"{provenance.get('sequence_end')}"
                )
            else:
                out.append(
                    "    source_consistency=not checked (plain text lacks UXNL1 "
                    "boot_id/sequence/dropped_bytes/payload frame mapping)"
                )

            slot = b.get("slot")
            if slot:
                out.append(
                    "    slot: "
                    f"present={slot['present']} len={slot['length']} magic={slot['magic_hex']} "
                    f"zero={slot['zero']} state={slot['state']} events={slot['events']} "
                    f"hdr={slot['hdr']} assess={slot['assess']} "
                    f"crc={slot['crc_expected_hex']}/{slot['crc_actual_hex']}"
                )
            else:
                out.append("    slot: not observed")

            status = b.get("status")
            if status and status.get("decoded") == 1:
                final_text = (
                    f"{status['final_failure']} ({status['final_failure_name']})"
                    if status["final_failure_known"] else "unknown (efail missing)"
                )
                out.append(
                    "    status: "
                    f"proto={status['proto']} sig={status['signature_hex']} ver={status['version']} "
                    f"stage={status['stage']}({status['stage_name']}) "
                    f"fail={status['first_failure']}({status['first_failure_name']}) "
                    f"efail={final_text} cb={status['callback_mask_hex']} "
                    f"rec={status['record_state']} ev={status['events']} "
                    f"darwin={status['darwin_result']}({status['darwin_result_name']}) "
                    f"dfail={status['darwin_failure']}({status['darwin_failure_name']}) "
                    f"nonce={status['nonce_hex']}"
                )
            elif status:
                out.append(f"    status: present={status['present']} len={status.get('length')} decoded=no")
            else:
                out.append("    status: not observed")

            if b.get("assess"):
                a = b["assess"]
                out.append(
                    "    assess: "
                    f"ok={a['ok']} fmt={a['format']} sealed={a['sealed']} crc={a['crc']} "
                    f"ident={a['identity']} complete={a['complete']} order={a['order']} "
                    f"attempt={a['attempt']} alloc={a['allocation']}"
                )
            else:
                out.append("    assess: not observed")

            npa = b["npa_counts"]
            if npa.get("observed"):
                out.append(
                    "    npa: "
                    f"pre={npa['pre']} post={npa['post']} waiter={npa['waiter']} "
                    f"msg={npa['message_id']} preV={npa['pre_snapshot_valid']} "
                    f"postV={npa['post_snapshot_valid']} ctx={npa['context_stable']} "
                    f"counts_comparable={npa['counts_comparable']}"
                )
            else:
                out.append("    npa: not observed")

            blockers = b["blockers"]
            if blockers["value"] is not None:
                out.append(f"    blockers: {blockers['hex']} {','.join(blockers['names'])}")
            else:
                out.append("    blockers: not observed")

            glink = b.get("glink_handoff") or {}
            if glink.get("present"):
                summary = glink.get("summary") or {}
                out.append(
                    "    glink_handoff: "
                    f"scope={glink.get('evidence_scope')} "
                    f"wrapper_only={_fmt_bool(glink.get('wrapper_only'))} "
                    f"body_coverage={_fmt_bool(glink.get('body_coverage'))} "
                    f"cleanup_coverage={_fmt_bool(glink.get('cleanup_coverage'))} "
                    f"body_path_complete={_fmt_bool(glink.get('body_path_complete'))} "
                    f"outcome={summary.get('outcome')}({summary.get('outcome_name')}) "
                    f"history={summary.get('history')}({summary.get('history_name')}) "
                    f"problems={','.join(glink.get('problems') or []) or 'none'}"
                )
            w0 = b.get("glink_return_w0") or {}
            if w0.get("present"):
                out.append(
                    "    glink_return_w0: "
                    f"status={w0.get('status')} "
                    f"valid={_fmt_bool(w0.get('valid'))} "
                    f"value={w0.get('value') if w0.get('valid') else 'unknown'} "
                    f"attempt={w0.get('attempt')} sequence={w0.get('sequence')} "
                    f"blockers={','.join(w0.get('blockers') or []) or 'none'}"
                )
            if b.get("events"):
                ev_bits = " ".join(
                    f"#{e['sequence']}:s{e['stage']}:f{e['flags']:04x}:e{e['failure']}:a{e['attempt']}"
                    for e in b["events"]
                )
                out.append("    events: " + ev_bits)
            if b["reasons"]:
                out.append("    reasons: " + ", ".join(b["reasons"]))
            if b["contradictions"]:
                out.append("    contradictions: " + ", ".join(b["contradictions"]))
            if b["warnings"]:
                out.append("    warnings: " + ", ".join(b["warnings"]))
            out.append(
                "    limits: empty sample != drain/reset/exclusive; "
                "assess ok=1 != identity/acceptance; fail is first failure"
            )
    out.append("")
    out.append("Nonce boundary review:")
    for item in report["nonce_boundary_review"]["not_independent_or_not_observable"]:
        out.append("  - " + item)
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", type=Path, help="CB-REBS-containing text log(s)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--max-block-gap", type=int, default=1_000_000,
                        help="split capture blocks when timestamp delta exceeds this (default: 1000000)")
    parser.add_argument("--require-valid", action="store_true",
                        help="exit 2 unless at least one full capture-valid block exists")
    parser.add_argument("--repo-root", type=Path, default=None,
                        help="repository root for nonce source review (default: script parent)")
    args = parser.parse_args(argv)

    try:
        report = build_report(
            args.logs,
            max_block_gap=args.max_block_gap,
            repo_root=args.repo_root or Path(__file__).resolve().parents[1],
        )
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_human(report))

    if args.require_valid and report["total_capture_valid_blocks"] == 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
