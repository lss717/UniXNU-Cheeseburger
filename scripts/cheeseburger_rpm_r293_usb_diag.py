#!/usr/bin/env python3
'''R2.95 offline USB firmware-state diagnostic record and host replay.

The wire record is 640 bytes and is strictly diagnostic: HandoffRecordValid is
always zero, and it is never a substitute for the 40/64-byte USB FirmwareStop
handoff ABI.  This host side never touches a device or firmware.
'''
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_rpm_r291_handoff_producer as r291  # noqa: E402

SCHEMA = 2
PROPERTY = 'unixnu,rpm-usb-diag-v1'
MAGIC = 0x44425355
VERSION = 2
SIZE = 640
HEADER_SIZE = 64
PHASE_SIZE = 192
CALLBACK_SIZE = 128
PHASE_OFFSETS = (0x040, 0x100)
CALLBACK_OFFSET = 0x1C0
TRAILER_OFFSET = 0x240
CRC_OFFSET = 0x27C
EXPECTED_USB_CONFIG_SHA256 = 'c81450d139adbb7bc1744a2dc21388e35dac7876913224d04b1c298c4f386d6f'
EXPECTED_USB_CONFIG_BYTES = 0x13000
PHASE_COUNT = 2

STATE_NOT_RUN = 0
STATE_OBSERVED = 1
STATE_IMAGE_ABSENT = 2
STATE_IDENTITY_MISMATCH = 3
STATE_STALE_OR_UNLOADED = 4
STATE_READ_FAILED = 5
STATE_PARTIAL = 6
STATE_UNOBSERVABLE = 7
VALID_STATES = set(range(8))

CALLBACK_NOT_RUN = 0
CALLBACK_ENTERED = 1
CALLBACK_RETURNED = 2
CALLBACK_INVALID = 3
VALID_CALLBACK_STATES = {CALLBACK_NOT_RUN, CALLBACK_ENTERED, CALLBACK_RETURNED, CALLBACK_INVALID}

FAIL_NONE = 0
FAIL_GATE_DISABLED = 1
FAIL_PROTOCOL_NOT_FOUND = 2
FAIL_PROTOCOL_INVALID = 3
FAIL_SLOT_MISSING = 4
FAIL_IMAGE_NOT_SEEN = 5
FAIL_IMAGE_IDENTITY = 6
FAIL_IMAGE_UNLOADED = 7
FAIL_IMAGE_CHANGED = 8
FAIL_MAP_NO_LONGER_COVERS = 9
FAIL_POST_EBS_UNSAFE = 10
FAIL_CALLBACK_MISSING = 11
FAIL_CALLBACK_DUPLICATE = 12
FAIL_READ_FAILED = 13

FLAG_READ_ONLY = 1 << 0
FLAG_NO_HANDOFF_RECORD = 1 << 1
FLAG_NO_POST_EBS_FW_SERVICES = 1 << 2
FLAG_SYNTHETIC = 1 << 3

PHASE_FLAG_IDENTITY_VERIFIED = 1 << 0
PHASE_FLAG_RANGE_VALID = 1 << 1
PHASE_FLAG_MAP_VALID = 1 << 2
PHASE_FLAG_RAW_WORDS_READ = 1 << 3
PHASE_FLAG_CALLBACK_OBSERVED = 1 << 4

CALLBACK_FLAG_IDENTITY_VERIFIED = 1 << 0
CALLBACK_FLAG_BEFORE_CAPTURED = 1 << 1
CALLBACK_FLAG_AFTER_CAPTURED = 1 << 2

SOURCE_UEFI_PRE_MAP = 1 << 0
SOURCE_UEFI_POST_EBS = 1 << 1
SOURCE_REBS_NONCE_LINK = 1 << 2
SOURCE_STATIC_AUDIT = 1 << 3
SOURCE_HOST_MODEL = 1 << 4
SOURCE_SYNTHETIC = 1 << 5
SOURCE_DXE_CALLBACK_BOUNDARY = 1 << 6

WRITER_NPA_GLINK_BOUNDARY_STATIC = 1 << 0
WRITER_USBCONFIG_NPA_STATIC = 1 << 1
WRITER_CLOCK_NPA_STATIC = 1 << 2
WRITER_PMIC_NPA_STATIC = 1 << 3
WRITER_USB_RPM_REQUEST_OBSERVED = 1 << 4
ALLOWED_STATIC_WRITER_MASK = (
    WRITER_NPA_GLINK_BOUNDARY_STATIC | WRITER_USBCONFIG_NPA_STATIC |
    WRITER_CLOCK_NPA_STATIC | WRITER_PMIC_NPA_STATIC)

HANDOFF_NONE = 0
HANDOFF_DIAGNOSTIC_ONLY = 1


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def crc32(data: bytes) -> int:
    value = 0xFFFFFFFF
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0xEDB88320 & (0 - (value & 1)))
    return value ^ 0xFFFFFFFF


def _observed_phase_defaults(*, post: bool = False, map_valid: bool = False) -> dict[str, Any]:
    base = 0x70000000
    return {
        'state': STATE_OBSERVED,
        'flags': PHASE_FLAG_IDENTITY_VERIFIED | PHASE_FLAG_RANGE_VALID |
                 PHASE_FLAG_RAW_WORDS_READ |
                 (PHASE_FLAG_MAP_VALID if (post and map_valid) else 0) |
                 (PHASE_FLAG_CALLBACK_OBSERVED if post else 0),
        'failure': FAIL_NONE,
        'read_count': 11,
        'image_base': base,
        'image_size': EXPECTED_USB_CONFIG_BYTES,
        'root_interface': base + 0x112D8,
        'client_interface': base + 0x11208,
        'root_revision': 0x10003,
        'client_revision': 0x10003,
        'event_ebs': 0x10000001 if not post else 0,
        'event_toggle': 0x10000002 if not post else 0,
        'event_start': 0x10000003,
        'event_timer': 0x10000004 if not post else 0,
        'override': 0x0000000100000001,
        'host_owner': 0x20000001,
        'device_owner': 0x20000002 if not post else 0,
        'root_core': 1,
        'root_mode': 0x10000,
        'client_core': 0,
        'client_mode': 0x10000,
    }


def _callback_defaults(*, returned: bool = False) -> dict[str, Any]:
    before = [0x10000001, 0x10000002, 0x10000003, 0x10000004]
    after = [0, 0, 0x10000003, 0]
    return {
        'state': CALLBACK_RETURNED if returned else CALLBACK_NOT_RUN,
        'flags': (CALLBACK_FLAG_IDENTITY_VERIFIED |
                  CALLBACK_FLAG_BEFORE_CAPTURED |
                  (CALLBACK_FLAG_AFTER_CAPTURED if returned else 0)),
        'failure': FAIL_NONE,
        'enter_count': 1 if returned else 0,
        'return_count': 1 if returned else 0,
        'event_before': before,
        'event_after': after if returned else [0, 0, 0, 0],
    }


def _phase_from_dict(obs: dict[str, Any]) -> dict[str, Any]:
    state = obs.get('state', STATE_NOT_RUN)
    if isinstance(state, str):
        state = {
            'not_run': STATE_NOT_RUN, 'observed': STATE_OBSERVED,
            'image_absent': STATE_IMAGE_ABSENT,
            'identity_mismatch': STATE_IDENTITY_MISMATCH,
            'stale_or_unloaded': STATE_STALE_OR_UNLOADED,
            'read_failed': STATE_READ_FAILED, 'partial': STATE_PARTIAL,
            'unobservable': STATE_UNOBSERVABLE,
        }.get(state, -1)
    if not isinstance(state, int) or state not in VALID_STATES:
        raise ValueError('invalid phase state')
    out: dict[str, Any] = {'state': state}
    for key in (
        'flags', 'failure', 'read_count', 'image_base', 'image_size',
        'root_interface', 'client_interface', 'root_revision',
        'client_revision', 'event_ebs', 'event_toggle', 'event_start',
        'event_timer', 'override', 'host_owner', 'device_owner',
        'root_core', 'root_mode', 'client_core', 'client_mode',
    ):
        value = obs.get(key, 0)
        if not isinstance(value, int) or value < 0:
            raise ValueError('invalid phase field: ' + key)
        out[key] = value
    return out


def pack_phase(obs: dict[str, Any]) -> bytes:
    p = _phase_from_dict(obs)
    if p['state'] == STATE_OBSERVED:
        if p['image_base'] == 0 or p['image_size'] == 0 or p['read_count'] == 0:
            raise ValueError('observed phase requires image base/size/read count')
    root_core_mode = (p['root_core'] << 32) | (p['root_mode'] & 0xFFFFFFFF)
    client_core_mode = (p['client_core'] << 32) | (p['client_mode'] & 0xFFFFFFFF)
    out = bytearray(PHASE_SIZE)
    struct.pack_into('<IIII', out, 0, p['state'], p['flags'], p['failure'], p['read_count'])
    struct.pack_into('<15Q', out, 16,
                     p['image_base'], p['image_size'],
                     p['root_interface'], p['client_interface'],
                     p['root_revision'], p['client_revision'],
                     p['event_ebs'], p['event_toggle'], p['event_start'],
                     p['event_timer'], p['override'], p['host_owner'],
                     p['device_owner'], root_core_mode, client_core_mode)
    # Last 56 bytes remain zero; the explicit caller-visible fields above end
    # at 136 and the reserved area is the final 56 bytes.
    return bytes(out)


def unpack_phase(raw: bytes) -> dict[str, Any]:
    if len(raw) != PHASE_SIZE:
        raise ValueError('invalid phase length')
    state, flags, failure, read_count = struct.unpack_from('<IIII', raw, 0)
    q = struct.unpack_from('<15Q', raw, 16)
    return {
        'state': state, 'flags': flags, 'failure': failure, 'read_count': read_count,
        'image_base': q[0], 'image_size': q[1],
        'root_interface': q[2], 'client_interface': q[3],
        'root_revision': q[4], 'client_revision': q[5],
        'event_ebs': q[6], 'event_toggle': q[7], 'event_start': q[8],
        'event_timer': q[9], 'override': q[10], 'host_owner': q[11],
        'device_owner': q[12],
        'root_core': q[13] >> 32, 'root_mode': q[13] & 0xFFFFFFFF,
        'client_core': q[14] >> 32, 'client_mode': q[14] & 0xFFFFFFFF,
        'reserved': list(struct.unpack_from('<7Q', raw, 136)),
    }


def pack_callback(obs: dict[str, Any]) -> bytes:
    state = obs.get('state', CALLBACK_NOT_RUN)
    if state not in VALID_CALLBACK_STATES:
        raise ValueError('invalid callback state')
    before = list(obs.get('event_before', [0, 0, 0, 0]))
    after = list(obs.get('event_after', [0, 0, 0, 0]))
    if len(before) != 4 or len(after) != 4:
        raise ValueError('callback event arrays must contain four words')
    out = bytearray(CALLBACK_SIZE)
    struct.pack_into('<IIIIII', out, 0, state,
                     int(obs.get('flags', 0)), int(obs.get('failure', 0)),
                     int(obs.get('enter_count', 0)), int(obs.get('return_count', 0)), 0)
    struct.pack_into('<4Q', out, 24, *[int(v) for v in before])
    struct.pack_into('<4Q', out, 56, *[int(v) for v in after])
    return bytes(out)


def unpack_callback(raw: bytes) -> dict[str, Any]:
    if len(raw) != CALLBACK_SIZE:
        raise ValueError('invalid callback length')
    state, flags, failure, enter_count, return_count, reserved0 = struct.unpack_from('<IIIIII', raw, 0)
    before = list(struct.unpack_from('<4Q', raw, 24))
    after = list(struct.unpack_from('<4Q', raw, 56))
    reserved = list(struct.unpack_from('<5Q', raw, 88))
    return {
        'state': state, 'flags': flags, 'failure': failure,
        'enter_count': enter_count, 'return_count': return_count,
        'reserved0': reserved0, 'event_before': before, 'event_after': after,
        'reserved': reserved,
    }


def build_record(*, pre_map: dict[str, Any] | None = None,
                 post_ebs: dict[str, Any] | None = None,
                 callback: dict[str, Any] | None = None,
                 boot_nonce: int = 0,
                 usb_sha256: str = EXPECTED_USB_CONFIG_SHA256,
                 source_mask: int = (SOURCE_STATIC_AUDIT | SOURCE_HOST_MODEL | SOURCE_SYNTHETIC),
                 writer_mask: int = 0,
                 enabled: bool = False,
                 runtime_writer_evidence: list[dict[str, Any]] | None = None,
                 handoff_record_valid: bool = False) -> dict[str, Any]:
    if not enabled:
        return {'schema': SCHEMA, 'status': 'disabled', 'record': None,
                'simulation_only': True, 'hardware_evidence_ready': False}
    blockers: list[str] = []
    if handoff_record_valid:
        blockers.append('handoff_record_forbidden_for_usb_diag')
    if writer_mask & ~ALLOWED_STATIC_WRITER_MASK:
        if not runtime_writer_evidence:
            blockers.append('writer_mask_observed_request_without_evidence')
    try:
        sha = bytes.fromhex(usb_sha256)
        if len(sha) != 32:
            raise ValueError
    except ValueError:
        blockers.append('usb_image_sha256_invalid')
        sha = b''
    if not isinstance(boot_nonce, int) or boot_nonce <= 0 or boot_nonce > 0xFFFFFFFFFFFFFFFF:
        blockers.append('boot_nonce_invalid')
    try:
        phase0 = pack_phase(pre_map or {'state': STATE_NOT_RUN})
        phase1 = pack_phase(post_ebs or {'state': STATE_NOT_RUN})
        cb = pack_callback(callback or {'state': CALLBACK_NOT_RUN})
    except (ValueError, TypeError) as exc:
        blockers.append('record_invalid:' + str(exc))
        phase0 = bytes(PHASE_SIZE)
        phase1 = bytes(PHASE_SIZE)
        cb = bytes(CALLBACK_SIZE)
    if blockers:
        return {'schema': SCHEMA, 'status': 'blocked', 'record': None,
                'blockers': sorted(set(blockers)), 'simulation_only': True,
                'hardware_evidence_ready': False}

    flags = FLAG_READ_ONLY | FLAG_NO_HANDOFF_RECORD | FLAG_NO_POST_EBS_FW_SERVICES
    if source_mask & (SOURCE_HOST_MODEL | SOURCE_SYNTHETIC):
        flags |= FLAG_SYNTHETIC
    record = bytearray(SIZE)
    struct.pack_into('<IHHIIQ', record, 0, MAGIC, VERSION, HEADER_SIZE,
                     SIZE, flags, boot_nonce)
    record[24:56] = sha
    struct.pack_into('<II', record, 56, source_mask & 0xFFFFFFFF, 0)
    record[PHASE_OFFSETS[0]:PHASE_OFFSETS[0] + PHASE_SIZE] = phase0
    record[PHASE_OFFSETS[1]:PHASE_OFFSETS[1] + PHASE_SIZE] = phase1
    record[CALLBACK_OFFSET:CALLBACK_OFFSET + CALLBACK_SIZE] = cb
    phase_mask = 0
    if unpack_phase(phase0)['state'] == STATE_OBSERVED:
        phase_mask |= 1
    if unpack_phase(phase1)['state'] == STATE_OBSERVED:
        phase_mask |= 2
    struct.pack_into('<IIII', record, TRAILER_OFFSET, 0,
                     HANDOFF_DIAGNOSTIC_ONLY, writer_mask & 0xFFFFFFFF,
                     phase_mask)
    crc = crc32(bytes(record[:CRC_OFFSET]))
    struct.pack_into('<I', record, CRC_OFFSET, crc)
    raw = bytes(record)
    return {'schema': SCHEMA, 'status': 'host_record_ready',
            'record': {'bytes': len(raw), 'hex': raw.hex(), 'sha256': sha256(raw)},
            'simulation_only': bool(source_mask & (SOURCE_HOST_MODEL | SOURCE_SYNTHETIC)),
            'hardware_evidence_ready': False,
            'assessment': assess_record(parse_record(raw)),
            'blockers': []}


def parse_record(raw: bytes) -> dict[str, Any]:
    issues: list[str] = []
    if len(raw) != SIZE:
        return {'issues': ['size'], 'size': len(raw)}
    magic, version, header_size, total_size, flags, nonce = struct.unpack_from('<IHHIIQ', raw, 0)
    sha = raw[24:56]
    source_mask, failure = struct.unpack_from('<II', raw, 56)
    phases = [unpack_phase(raw[o:o + PHASE_SIZE]) for o in PHASE_OFFSETS]
    cb = unpack_callback(raw[CALLBACK_OFFSET:CALLBACK_OFFSET + CALLBACK_SIZE])
    handoff_valid, handoff_kind, writer_mask, phase_mask = struct.unpack_from('<IIII', raw, TRAILER_OFFSET)
    stored_crc = struct.unpack_from('<I', raw, CRC_OFFSET)[0]
    actual_crc = crc32(raw[:CRC_OFFSET])
    if any(v for p in phases for v in p['reserved']) or any(cb['reserved']) or cb['reserved0']:
        issues.append('reserved_nonzero')
    if any(raw[TRAILER_OFFSET + 16:CRC_OFFSET]):
        issues.append('trailer_reserved_nonzero')
    if magic != MAGIC:
        issues.append('magic')
    if version != VERSION:
        issues.append('version')
    if header_size != HEADER_SIZE:
        issues.append('header_size')
    if total_size != SIZE:
        issues.append('total_size')
    if failure != 0:
        issues.append('header_failure_nonzero')
    if stored_crc != actual_crc:
        issues.append('crc')
    if handoff_valid != 0:
        issues.append('handoff_record_valid_must_be_zero')
    if handoff_kind != HANDOFF_DIAGNOSTIC_ONLY:
        issues.append('handoff_kind_not_diagnostic_only')
    if cb['state'] not in VALID_CALLBACK_STATES:
        issues.append('callback_state')
    for i, phase in enumerate(phases):
        if phase['state'] not in VALID_STATES:
            issues.append(f'phase{i}_state')
        if phase['state'] == STATE_OBSERVED and not (phase['image_base'] and phase['image_size'] and phase['read_count']):
            issues.append(f'phase{i}_observed_incomplete')
    return {
        'issues': issues, 'magic': magic, 'version': version,
        'header_size': header_size, 'total_size': total_size, 'flags': flags,
        'boot_nonce': nonce, 'usb_image_sha256': sha.hex(),
        'source_mask': source_mask, 'failure': failure, 'phases': phases,
        'callback': cb, 'handoff_record_valid': handoff_valid,
        'handoff_kind': handoff_kind, 'writer_mask': writer_mask,
        'phase_mask': phase_mask, 'stored_crc32': stored_crc,
        'actual_crc32': actual_crc,
    }


def assess_record(parsed: dict[str, Any], *, expected_sha256: str = EXPECTED_USB_CONFIG_SHA256) -> dict[str, Any]:
    issues = list(parsed.get('issues', []))
    flags = parsed.get('flags', 0)
    source_mask = parsed.get('source_mask', 0)
    phases = parsed.get('phases')
    cb = parsed.get('callback')
    simulation = bool((flags & FLAG_SYNTHETIC) or
                      (source_mask & (SOURCE_HOST_MODEL | SOURCE_SYNTHETIC)))
    blockers: list[str] = []
    if not parsed or len(parsed.get('usb_image_sha256', '')) != 64:
        blockers.append('record_missing')
    if parsed and parsed.get('usb_image_sha256') != expected_sha256:
        blockers.append('usb_image_identity_mismatch')
    if (flags & FLAG_READ_ONLY) == 0:
        blockers.append('read_only_flag_missing')
    if (flags & FLAG_NO_HANDOFF_RECORD) == 0:
        blockers.append('no_handoff_record_flag_missing')
    if (flags & FLAG_NO_POST_EBS_FW_SERVICES) == 0:
        blockers.append('post_ebs_no_services_flag_missing')
    pre = phases[0] if phases else None
    post = phases[1] if phases else None
    pre_observed = bool(pre and pre['state'] == STATE_OBSERVED)
    post_observed = bool(post and post['state'] == STATE_OBSERVED)
    if not pre_observed:
        blockers.append('pre_map_not_observed')
    if not post_observed:
        blockers.append('post_ebs_not_observed')
    same_instance = bool(pre and post and pre_observed and post_observed and
                         pre['image_base'] == post['image_base'] and
                         pre['image_size'] == post['image_size'])
    if pre_observed and post_observed and not same_instance:
        blockers.append('image_instance_changed_between_phases')
    callback_complete = bool(
        cb and cb['state'] == CALLBACK_RETURNED and
        cb['enter_count'] == 1 and cb['return_count'] == 1 and
        (cb['flags'] & (CALLBACK_FLAG_IDENTITY_VERIFIED |
                        CALLBACK_FLAG_BEFORE_CAPTURED |
                        CALLBACK_FLAG_AFTER_CAPTURED)) ==
        (CALLBACK_FLAG_IDENTITY_VERIFIED |
         CALLBACK_FLAG_BEFORE_CAPTURED |
         CALLBACK_FLAG_AFTER_CAPTURED))
    if not callback_complete:
        blockers.append('dxe_callback_not_observed_complete')
    declared_runtime = bool(
        source_mask & SOURCE_UEFI_PRE_MAP and
        source_mask & SOURCE_UEFI_POST_EBS and
        source_mask & SOURCE_REBS_NONCE_LINK and
        source_mask & SOURCE_STATIC_AUDIT and
        source_mask & SOURCE_DXE_CALLBACK_BOUNDARY)
    if not declared_runtime and not simulation:
        blockers.append('runtime_source_bits_incomplete')
    if simulation:
        blockers.append('simulation_only')
    if parsed and issues:
        blockers.extend('invalid:' + issue for issue in issues)

    if cb is not None:
        event_before = cb['event_before']
        event_after = cb['event_after']
        changed_mask = 0
        zero_after_mask = 0
        for i in range(4):
            if event_before[i] != event_after[i]:
                changed_mask |= (1 << i)
            if event_after[i] == 0:
                zero_after_mask |= (1 << i)
    else:
        event_before = [0, 0, 0, 0]
        event_after = [0, 0, 0, 0]
        changed_mask = 0
        zero_after_mask = 0
    handoff_valid = bool(parsed and parsed.get('handoff_record_valid') == 1)
    structurally_complete = bool(
        parsed and not issues and pre_observed and post_observed and
        same_instance and callback_complete and
        parsed.get('usb_image_sha256') == expected_sha256 and
        (flags & FLAG_READ_ONLY) and (flags & FLAG_NO_HANDOFF_RECORD) and
        (flags & FLAG_NO_POST_EBS_FW_SERVICES) and
        (post['flags'] & PHASE_FLAG_MAP_VALID))
    declared_hardware_observation = bool(
        structurally_complete and declared_runtime and not simulation)
    return {
        'format_valid': bool(not issues),
        'structurally_complete': structurally_complete,
        'declared_runtime_source': declared_runtime,
        'simulation_only': simulation,
        'caller_supplied_source_not_attested': True,
        'hardware_observation_record_valid': declared_hardware_observation,
        'handoff_record_valid': handoff_valid,
        'handoff_record_must_remain_absent': True,
        'handshake_admission_allowed': False,
        'remote_cleanup_proven': False,
        'global_exclusion_proven': False,
        'r3_authorized': False,
        'blockers': sorted(set(blockers)),
        'observations': {
            'callback_entered': bool(cb and cb['enter_count'] == 1),
            'callback_returned': bool(cb and cb['return_count'] == 1 and cb['state'] == CALLBACK_RETURNED),
            'event_before': event_before,
            'event_after': event_after,
            'event_changed_mask': changed_mask,
            'event_slot_zero_after_mask': zero_after_mask,
            'note': 'raw slot values and callback return are observations, not proof of active/closed events or RPM ownership',
        },
        'boundaries': [
            'A diagnostic USB record is not qcom,usb-firmware-stop and cannot be promoted to the 40/64-byte handoff ABI.',
            'Callback entry/return and event slot zero/nonzero are raw observations; they do not alone prove event active/closed, driver detach or RPM cleanup.',
            'Source-mask bits and phase values are caller-supplied observations, not independently attested hardware evidence.',
            'Post-EBS sampling must not call firmware services or dereference unverified/unloaded image pointers.',
            'EBS callback return does not prove PHY off, DMA isolation, RPM cleanup or exclusive ownership.',
        ],
    }


def host_replay() -> dict[str, Any]:
    pre = _observed_phase_defaults(post=False)
    post = _observed_phase_defaults(post=True, map_valid=True)
    cb = _callback_defaults(returned=True)
    built = build_record(
        pre_map=pre, post_ebs=post, callback=cb,
        boot_nonce=0x0123456789ABCDEF,
        source_mask=(SOURCE_STATIC_AUDIT | SOURCE_HOST_MODEL | SOURCE_SYNTHETIC),
        writer_mask=ALLOWED_STATIC_WRITER_MASK, enabled=True)
    return {
        'schema': SCHEMA, 'round': 'R2.95',
        'simulation_only': True, 'hardware_evidence_ready': False,
        'record': built['record'], 'assessment': built['assessment'],
        'producer_state': 'host_model_only_not_integrated',
    }


def _fvmain_headroom(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {'known': False, 'bytes': None}
    text = path.read_text(encoding='utf-8', errors='replace')
    total = re.search(r'EFI_FV_TOTAL_SIZE\s*=\s*(0x[0-9a-fA-F]+|\d+)', text)
    taken = re.search(r'EFI_FV_TAKEN_SIZE\s*=\s*(0x[0-9a-fA-F]+|\d+)', text)
    if not total or not taken:
        return {'known': False, 'bytes': None, 'path': str(path)}
    t = int(total.group(1), 0)
    k = int(taken.group(1), 0)
    return {'known': True, 'total': t, 'taken': k, 'bytes': t - k, 'path': str(path)}


def _build_log_sizes(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {'known': False}
    text = path.read_text(encoding='utf-8', errors='replace')
    out: dict[str, Any] = {'known': False, 'path': str(path)}
    for label in ('FVMAIN', 'FVMAIN_COMPACT'):
        m = re.search(label + r'.*?(\d+)\s+\(0x[0-9a-fA-F]+\) total,\s*(\d+).*?(\d+)\s+\(0x[0-9a-fA-F]+\) free', text)
        if m:
            out[label.lower()] = {'total': int(m.group(1)), 'used': int(m.group(2)), 'free': int(m.group(3))}
    out['known'] = ('fvmain' in out and 'fvmain_compact' in out)
    return out


def _load_json(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    return json.loads(path.read_text(encoding='utf-8'))


def audit_current(root: Path, *, adt_path: Path | None = None,
                  fvmain_txt: Path | None = None,
                  build_log: Path | None = None,
                  build_audit_json: Path | None = None) -> dict[str, Any]:
    r292 = r291.audit_oneplus(root, adt_path)
    caller_files: list[str] = []
    source_markers = {
        'darwin_usb_diag_include': False,
        'darwin_premap_producer': False,
        'darwin_post_ebs_copy': False,
        'darwin_post_ebs_mapped_objects': False,
        'darwin_post_ebs_map_valid_flag': False,
        'dxe_callback_patch': False,
        'xnu_com_reader': False,
        'xnu_console_chunk_fits_line': False,
    }
    darwin = root / 'drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c'
    native = root / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp'
    patch = root / 'tools/rpm-trace-probe/uefi-r294/patch_usb_diag.py'
    if darwin.is_file():
        dt = darwin.read_text(encoding='utf-8', errors='replace')
        source_markers['darwin_usb_diag_include'] = all(x in dt for x in ('RpmUsbDiag.h', 'RpmUsbDiagDxe.h'))
        source_markers['darwin_premap_producer'] = all(x in dt for x in ('WriteRpmUsbDiagPreMap (', 'RpmUsbDiagCapturePhase ('))
        source_markers['darwin_post_ebs_copy'] = all(x in dt for x in ('WriteRpmUsbDiagHandoff (', 'RpmUsbDiagMapCoversRange ('))
        source_markers['darwin_post_ebs_mapped_objects'] = all(x in dt for x in (
            'RpmUsbDiagMapCoversRange (Map, MapSize, Stride,',
            '(UINT64)(UINTN)Protocol', 'Protocol->UsbDiagAddress',
            'sizeof (RPM_USB_DIAG_DXE_STATE)'))
        source_markers['darwin_post_ebs_map_valid_flag'] = 'ExtraFlags = RPM_USB_DIAG_PHASE_FLAG_MAP_VALID;' in dt
    if patch.is_file():
        pt = patch.read_text(encoding='utf-8', errors='replace')
        source_markers['dxe_callback_patch'] = all(x in pt for x in ('RpmUsbDiagDxeCallbackEnter', 'RpmUsbDiagDxeCallbackReturn'))
    if native.is_file():
        nt = native.read_text(encoding='utf-8', errors='replace')
        source_markers['xnu_com_reader'] = 'CheeseburgerRpmUsbDiagXnu.h' in nt and 'cheeseburger_rpm_usb_diag_io::runOnce()' in nt
        usbdiag = root / 'drivers/CheeseburgerInput/CheeseburgerRpmUsbDiagXnu.h'
        usbdiag_text = usbdiag.read_text(encoding='utf-8', errors='replace') if usbdiag.is_file() else ''
        source_markers['xnu_console_chunk_fits_line'] = all(x in usbdiag_text for x in (
            'RPM_USB_DIAG_CONSOLE_CHUNK_BYTES * 2U + 1U',
            'RPM_USB_DIAG_CONSOLE_CHUNK_BYTES', 'offset += RPM_USB_DIAG_CONSOLE_CHUNK_BYTES'))
    for base in (root / 'drivers', root / 'package', root / 'tools'):
        if not base.is_dir():
            continue
        for path in base.rglob('*'):
            if not path.is_file() or path.suffix not in ('.c', '.h', '.cpp', '.py'):
                continue
            txt = path.read_text(encoding='utf-8', errors='replace')
            if PROPERTY in txt or 'RpmUsbDiag.h' in txt:
                caller_files.append(path.relative_to(root).as_posix())

    board_text = (root / 'devices/cheeseburger/board.toml').read_text(
        encoding='utf-8', errors='replace') if (root / 'devices/cheeseburger/board.toml').is_file() else ''
    board_slot = PROPERTY in board_text
    fvmain = _fvmain_headroom(fvmain_txt)
    build_sizes = _build_log_sizes(build_log)
    build_audit = _load_json(build_audit_json)
    source_wired = all(source_markers.values())
    build_verified = bool(
        build_audit and build_audit.get('module_count') == 81 and
        build_audit.get('module_order_equal') is True and
        build_audit.get('only_expected_pe_changed') is True and
        build_audit.get('inner_fv_growth_bytes', 0) >= 0 and
        (build_audit.get('outer_fd_bytes_same') is True))
    blockers: list[str] = []
    if not source_wired:
        blockers.append('usb_diag_source_wiring_incomplete')
    if not board_slot:
        blockers.append('usb_diag_adt_slot_not_in_board')
    if not build_verified:
        blockers.append('isolated_build_verification_missing')
    if build_sizes.get('known'):
        if build_sizes.get('fvmain_compact', {}).get('free', 0) <= 0:
            blockers.append('fvmain_compact_has_no_free_space')
    else:
        blockers.append('build_log_fvmain_sizes_missing')
    # The inner FV is auto-sized (NumBlocks=0).  A residual 8 bytes is NOT a
    # hard capacity failure; the actual build evidence above decides whether
    # the final FD and outer compact FV still fit.
    headroom_note = (
        'FV.FvMain has NumBlocks=0 and GenFv auto-sizes it; inner residual '
        'bytes alone are not a fixed-capacity admission test.'
    )
    return {
        'schema': SCHEMA, 'round': 'R2.95', 'property': PROPERTY,
        'record_bytes': SIZE, 'usb_config_expected_sha256': EXPECTED_USB_CONFIG_SHA256,
        'caller_source_files': sorted(caller_files),
        'source_markers': source_markers, 'source_wired': source_wired,
        'board_has_slot': board_slot,
        'fvmain': fvmain, 'build_log': build_sizes,
        'build_audit': build_audit,
        'build_verified': build_verified,
        'headroom_note': headroom_note,
        'r292_verdict': r292['verdict'],
        'usb_stop_source_classification': r292['usb_stop_source_classification'],
        'package_blockers': sorted(set(blockers)),
        'package_ready_for_build': not blockers,
        'hardware_handoff_admission': False,
        'r3_authorized': False,
        'recommended_status': 'isolated_build_verified' if not blockers else 'offline_model_or_blocked',
    }


def parse_cb_lines(text: str) -> dict[str, Any]:
    # The real XNU console multiplexes other log records between writes.  A
    # single-line ``tx=<decimal>`` record can land in the middle of a CB-USBD
    # summary or hex chunk.  It contains a non-hex 'x' and cannot be part of a
    # valid record; strip only that exact external log record before parsing.
    text = re.sub(r'tx=\d+\r?\n', '', text)
    chunks: dict[int, bytes] = {}
    for line in text.splitlines():
        m = re.search(r'CB-USBD chunk off=(\d+) len=(\d+) hex=([0-9a-fA-F]+)', line)
        if not m:
            continue
        off, length = int(m.group(1)), int(m.group(2))
        try:
            raw = bytes.fromhex(m.group(3))
        except ValueError:
            continue
        if len(raw) != length or off % 16:
            continue
        chunks[off] = raw
    assembled = bytearray()
    cursor = 0
    for off in sorted(chunks):
        if off != cursor:
            break
        assembled.extend(chunks[off])
        cursor += len(chunks[off])
    complete = (cursor == SIZE)
    if not complete:
        return {'complete': False, 'bytes': cursor, 'chunks': sorted(chunks),
                'record': None, 'assessment': None}
    raw = bytes(assembled)
    parsed = parse_record(raw)
    return {'complete': True, 'bytes': SIZE, 'chunks': sorted(chunks),
            'record': raw, 'parsed': parsed, 'assessment': assess_record(parsed),
            'sha256': sha256(raw)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--adt', type=Path)
    parser.add_argument('--fvmain-txt', type=Path)
    parser.add_argument('--build-log', type=Path)
    parser.add_argument('--build-audit', type=Path)
    parser.add_argument('--host-replay', action='store_true')
    parser.add_argument('--parse-console', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    if args.host_replay:
        report = host_replay()
    elif args.parse_console:
        report = parse_cb_lines(args.parse_console.read_text(encoding='utf-8', errors='replace'))
    else:
        report = audit_current(args.root, adt_path=args.adt,
                               fvmain_txt=args.fvmain_txt,
                               build_log=args.build_log,
                               build_audit_json=args.build_audit)
    text = json.dumps(report, indent=2, ensure_ascii=False, default=lambda x: x.hex() if isinstance(x, (bytes, bytearray)) else str(x)) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding='utf-8')
    else:
        print(text, end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
