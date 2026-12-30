#!/usr/bin/env python3
"""Offline R2.41 audit: GUID target discriminator, raw-file identity and replay.

Uses the actual A-main modules from the decompressed FD, the real R2.40
reboot image/log evidence, and the final R2.41 boot/FD/payload artifacts.
"""
from __future__ import annotations
import argparse, hashlib, itertools, json, re, struct, sys, zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import cheeseburger_rpm_r240_audit as base
import cheeseburger_cb_rebs_interpret as cb_rebs_interp

ROOT = HERE.parent
WORKSPACE = ROOT.parent
RUN_REL = Path("img/ab-runs/r241-ebs-guid-fix-20261231")
A_FD_REL = base.A_FD_REL
PRIOR_IMG_REL = Path("img/cheeseburger-com-reboot-77f0645f.img")
PRIOR_LOG_REL = Path("img/com-reboot-77f0645f-delayed.log")
R240_FD_REL = Path("img/ab-runs/r240-ebs-fix-20261231/firmware/MSM8998PKG_UEFI.fd")
TEMPLATE_REL = base.TEMPLATE_REL
FALLBACK_REL = base.FALLBACK_REL
FALLBACK_SHA = "d363ff96c6252958572ddbc54b01a66633f7c3792fbec8aaa28f6ab2fd4aab89"
A_FD_SHA = base.A_FD_SHA
NPA_SHA = base.NPA_SHA
GLINK_SHA = base.GLINK_SHA
DALSYS_SHA = base.DALSYS_SHA
R240_FD_SHA = "451e202819666113842d3abac5b363afc61d0a21ed676af81e665cf8a788753a"
R240_BOOT_SHA = "442dfe5854f9dc587519265fd2efaa441bb98f058b1a81c564d402a19cc903d4"
R241_BOOT_SHA = "f25871aad25ed2445adac9c66b0ca3d996bca5832c527f68438a4ae9f9060b18"
R241_PAYLOAD_SHA = "ab4c55cd0a9d925828f89ac10537ef162901775dfb1f0d791c17a45e638c4920"
R241_KERNEL_SHA = "57c227cb49ca022d3d58d4c1b004a4f8d0ffb267bdcf8ddc5e8b7644cab0baaf"
R241_KERNEL_BUILD_SHA = "93e8474eae31bf5cb10f2ec43b3ca907b9c07d3e193a33d77ce913e5974b1ef1"
R241_ADT_SHA = "15359448193fa0f27eac31c9a4ba291866fe31648010a1ec78627067ad46749c"
R241_FD_SHA = "aba7257009bf485589e93ad1c8086d72c2357dbc30b1f5742733a62573703bbf"
R241_DXE_SHA = "760ac8de339028e8d561c2a68805170b59c08f309ef54358be9c26b583d290d7"

# Raw bytes as stored in the FFS file header / MEDIA_PIWG_FW_FILE_DP.FvFileName.
C000_NAMES = {
    "5772cf80ab87f947a3fed50b76d89541": "PcdDxe",
    "eba74279d5b72e4eb908831e4de55b58": "GlinkDxe",
    "23bd327a35f7574faa1a447d2fe3be0d": "SPI",
    "cf622e2dcf9eb743821994e7fc713dfe": "UsbKbDxe",
    "a7b4b49fc042cd4b85409bcc6711f83e": "UsbMassStorageDxe",
    "9ef3a11ffffeae4abd7b38a070a3b609": "PartitionDxe",
}
# Relevant same-size entries in the fixed cheeseburger APRIORI.inc: line 21
# PartitionDxe, line 46 GlinkDxe, line 55 SPI, line 65 UsbKbDxe. PcdDxe and
# UsbMassStorageDxe are not in that APRIORI file.
APRIORI_ORDER = ["PartitionDxe", "GlinkDxe", "SPI", "UsbKbDxe"]
APRIORI_LINES = {"PartitionDxe": 21, "GlinkDxe": 46, "SPI": 55, "UsbKbDxe": 65}
GLINK_GUID = "eba74279d5b72e4eb908831e4de55b58"
FAIL_NOT_RUN = 1
FAIL_LOAD_RECORD_REJECTED = 20
FAIL_IMAGE_RECORD_MISSING = 6


def sha(b): return hashlib.sha256(b).hexdigest()


def extract_boot_fd(img):
    fields = struct.unpack_from("<8s10I", img, 0)
    kernel_size = fields[1]; page = int(fields[8]); version = int(fields[9])
    ksec = img[page:page + kernel_size]
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    fd = d.decompress(ksec)
    return fd, d.unused_data, {"kernel_section_bytes": kernel_size, "page_size": page, "header_version": version}


def six_c000_modules(fd):
    inner, mods = base.extract_inner(fd)
    found = {}
    for index, (g, q, size) in enumerate(mods):
        pe = base.module_pe(inner, mods, g)
        if pe is not None and len(pe) == 0xc000:
            name = C000_NAMES.get(g)
            if name is None:
                raise ValueError(f"unknown 0xc000 module FFS GUID bytes {g}")
            found[name] = {
                "index": index,
                "ffs_guid_bytes": g,
                "pe": pe,
                "pe_bytes": len(pe),
                "raw_sha256": sha(pe),
                "text_sha256": sha(pe[base.pe_text_section(pe)[0]:base.pe_text_section(pe)[0] + base.pe_text_section(pe)[1]]),
            }
    if set(found) != set(C000_NAMES.values()):
        raise ValueError(f"expected six 0xc000 modules, got {sorted(found)}")
    return found


def simulate_order(order, modules, fixed):
    """Replay the GUID/size-level load-order model.

    R2.40 selected by PE size only; R2.41 selects by the raw FFS/FV file GUID.
    This model intentionally uses ``ffs_guid_bytes`` rather than a module name;
    exact DevicePath node/prefix parsing is covered by
    ``scripts/cheeseburger_rpm_r244_fvpath_audit.py`` and its host C++ fixture.
    """
    slot = None
    failure = FAIL_NOT_RUN
    events = []
    for position, name in enumerate(order):
        mod = modules[name]
        kind_is_glink = (
            (mod["ffs_guid_bytes"] == GLINK_GUID)
            if fixed else
            (mod["pe_bytes"] == 0xc000)
        )
        if not kind_is_glink:
            events.append({"name": name, "action": "ignore"})
            continue
        if kind_is_glink and mod["raw_sha256"] == GLINK_SHA:
            slot = {"name": name, "handle": f"H{position}", "raw_sha256": mod["raw_sha256"],
                    "text_sha256": mod["text_sha256"], "load_serial": len(events) + 1}
            events.append({"name": name, "action": "accept_target"})
        else:
            slot = None
            if failure in (0, FAIL_NOT_RUN):
                failure = FAIL_LOAD_RECORD_REJECTED
            events.append({"name": name, "action": "reject_and_clear"})
    first_failure = failure
    if slot is not None:
        # BeginEbs clears the initial NOT_RUN sentinel on a clean path. A prior
        # load-time failure remains visible only as the latched first failure.
        if first_failure == FAIL_NOT_RUN:
            first_failure = 0
        final_failure = 0
    else:
        # ValidateImages records IMAGE_RECORD_MISSING as the final EBS failure
        # while a prior load rejection remains the latched first failure.
        if first_failure == FAIL_NOT_RUN:
            first_failure = FAIL_IMAGE_RECORD_MISSING
        final_failure = FAIL_IMAGE_RECORD_MISSING
    return {"slot_valid": slot is not None, "slot": slot, "first_failure": first_failure,
            "final_failure": final_failure,
            "ebs_result": "record_ready" if slot is not None else f"fail_{final_failure}"}


def make_module_variant(mod, *, guid_hex=None, pe_bytes=None, flip_byte=False):
    pe = bytearray(mod["pe"] if pe_bytes is None else pe_bytes)
    if flip_byte:
        va, text_size, _ = base.pe_text_section(bytes(pe))
        pe[va + text_size // 2] ^= 1
    pe = bytes(pe)
    raw_bytes = bytes.fromhex(guid_hex if guid_hex is not None else mod["ffs_guid_bytes"])
    return {
        "ffs_guid_bytes": raw_bytes.hex(), "pe": pe, "pe_bytes": len(pe), "raw_sha256": sha(pe),
        "text_sha256": sha(pe[base.pe_text_section(pe)[0]:base.pe_text_section(pe)[0] + base.pe_text_section(pe)[1]]),
    }


def replay_actual_fd(a_fd):
    modules = six_c000_modules(a_fd)
    all_names = list(modules)
    apriori = [n for n in APRIORI_ORDER if n in modules]
    orders = {
        "apriori_subset": apriori,
        "glink_then_apriori_followers": ["GlinkDxe", "SPI", "UsbKbDxe"],
        "glink_then_all_others": ["GlinkDxe"] + [n for n in all_names if n != "GlinkDxe"],
        "reverse_apriori_subset": list(reversed(apriori)),
    }
    replay = {name: {"before_r241": simulate_order(order, modules, False),
                     "r241_guid_filter": simulate_order(order, modules, True)}
              for name, order in orders.items()}
    perms = [list(p) for p in itertools.permutations(all_names)]
    before_cleared = sum(not simulate_order(p, modules, False)["slot_valid"] for p in perms)
    before_fail20 = sum(simulate_order(p, modules, False)["first_failure"] == FAIL_LOAD_RECORD_REJECTED for p in perms)
    after_valid = sum(simulate_order(p, modules, True)["slot_valid"] for p in perms)
    after_fail = sum(simulate_order(p, modules, True)["first_failure"] != 0 or simulate_order(p, modules, True)["final_failure"] != 0 for p in perms)

    glink = modules["GlinkDxe"]
    spi = modules["SPI"]
    replaced = make_module_variant(glink, pe_bytes=spi["pe"])
    tampered = make_module_variant(glink, flip_byte=True)
    glink_body_under_spi_guid = make_module_variant(glink, guid_hex=spi["ffs_guid_bytes"])
    replacement_cases = {
        "spi_pe_under_glink_guid": simulate_order(["SPI", "GlinkDxe"], modules, True) | {
            "basis": "target GUID with replaced PE bytes",
        },
        "glink_pe_tampered": simulate_order(["GlinkDxe"], modules, True) | {
            "basis": "target GUID with one-byte PE change",
        },
        "glink_body_under_spi_guid": simulate_order(["SPI"], {"SPI": glink_body_under_spi_guid}, True) | {
            "basis": "non-target GUID must be ignored even with target bytes",
        },
    }
    # Make explicit replacement replay through the same target-GUID path.
    replacement_cases["spi_pe_under_glink_guid"] = simulate_order(
        ["GlinkDxe"], {"GlinkDxe": replaced}, True) | {"basis": "target GUID with SPI PE bytes"}
    replacement_cases["glink_pe_tampered"] = simulate_order(
        ["GlinkDxe"], {"GlinkDxe": tampered}, True) | {"basis": "target GUID with one-byte PE change"}
    replacement_cases["glink_body_under_spi_guid"] = simulate_order(
        ["SPI"], {"SPI": glink_body_under_spi_guid}, True) | {
            "basis": "non-target GUID with target PE bytes; must not touch target slot"}

    # Unload/reload and stale record validation model.
    live = {}
    slot = None
    serial = 0
    def load(mod, name, handle, base_addr):
        nonlocal slot, serial
        kind = "Glink" if mod["ffs_guid_bytes"] == GLINK_GUID else 0
        if kind == 0:
            return
        serial += 1
        slot = {"handle": handle, "base": base_addr, "serial": serial,
                "raw_sha256": mod["raw_sha256"], "text_sha256": mod["text_sha256"]}
        live[handle] = slot
    def validate(rec):
        return rec is not None and live.get(rec["handle"]) == rec
    load(glink, "GlinkDxe", "H1", 0x70000000)
    old_record = dict(slot)
    live.pop("H1")
    slot = None
    stale_after_unload = validate(old_record)
    load(glink, "GlinkDxe", "H2", 0x70000000)
    old_record_still_stale = validate(old_record)
    new_record_valid = validate(slot) and slot["serial"] == 2 and slot["handle"] == "H2"
    return {
        "model_scope": "GUID/size load-order model; exact DevicePath parsing is covered by R2.44 host C++ audit",
        "six_modules": {n: {"index": m["index"], "ffs_guid_bytes": m["ffs_guid_bytes"],
                            "pe_bytes": m["pe_bytes"], "raw_sha256": m["raw_sha256"],
                            "text_sha256": m["text_sha256"]} for n, m in modules.items()},
        "apriori_subset_order": apriori,
        "apriori_lines": APRIORI_LINES,
        "orders": replay,
        "permutations_all_six": {
            "total": len(perms),
            "before_r241_glink_cleared": before_cleared,
            "before_r241_fail20": before_fail20,
            "r241_glink_valid": after_valid,
            "r241_fail20": after_fail,
        },
        "replacement_tamper": replacement_cases,
        "unload_reload": {
            "stale_old_handle_after_unload": stale_after_unload,
            "old_record_after_new_load": old_record_still_stale,
            "new_handle_and_serial_valid": new_record_valid,
        },
    }


def prior_evidence(workspace):
    img_path = workspace / PRIOR_IMG_REL
    log_path = workspace / PRIOR_LOG_REL
    r240_fd = (workspace / R240_FD_REL).read_bytes()
    img = img_path.read_bytes()
    fd, dtb, boot_meta = extract_boot_fd(img)
    raw = log_path.read_bytes()
    # Use the shared line-aware normalizer: transport `tx=<counter>` markers
    # are removed without corrupting a legitimate trailing `ctx=<n>` field.
    normalized = cb_rebs_interp.normalize_capture_bytes(raw).decode("utf-8", "replace")
    cbrebs = [line for line in normalized.splitlines() if "CB-REBS" in line]
    slot_m = re.search(
        r"CB-REBS slot present=(\d+) len=(\d+) magic=([0-9a-fA-F]+) zero=(\d+) "
        r"state=(\d+) events=(\d+) hdr=(\d+) assess=(\d+) crc=([0-9a-fA-F]+)/([0-9a-fA-F]+)",
        normalized,
    )
    status_m = re.search(
        r"CB-REBS status present=(\d+) decoded=(\d+) proto=(\d+) sig=([0-9a-fA-F]+) "
        r"ver=(\d+) stage=(\d+) fail=(\d+) cb=(\d+) rec=(\d+) ev=(\d+) darwin=(\d+) "
        r"dfail=(\d+) slot=([0-9a-fA-F]+)/(\d+)/(\d+)/(\d+) nonce=([0-9a-fA-F]+)",
        normalized,
    )
    parsed = None
    if slot_m and status_m:
        parsed = {
            "slot": {"present": int(slot_m.group(1)), "len": int(slot_m.group(2)),
                     "magic": slot_m.group(3), "zero": int(slot_m.group(4)),
                     "state": int(slot_m.group(5)), "events": int(slot_m.group(6)),
                     "hdr": int(slot_m.group(7)), "assess": int(slot_m.group(8)),
                     "crc": [slot_m.group(9), slot_m.group(10)]},
            "status": {"present": int(status_m.group(1)), "decoded": int(status_m.group(2)),
                       "proto": int(status_m.group(3)), "sig": status_m.group(4),
                       "ver": int(status_m.group(5)), "stage": int(status_m.group(6)),
                       "fail": int(status_m.group(7)), "cb": int(status_m.group(8)),
                       "rec": int(status_m.group(9)), "ev": int(status_m.group(10)),
                       "darwin": int(status_m.group(11)), "dfail": int(status_m.group(12)),
                       "slot": [status_m.group(13), int(status_m.group(14)),
                                int(status_m.group(15)), int(status_m.group(16))],
                       "nonce": status_m.group(17)},
        }
    expected_log = bool(parsed and parsed["slot"] == {"present": 1, "len": 4608, "magic": "00000000",
        "zero": 1, "state": 0, "events": 0, "hdr": 0, "assess": 0, "crc": ["00000000", "00000000"]}
        and parsed["status"] == {"present": 1, "decoded": 1, "proto": 1, "sig": "53424552", "ver": 2,
        "stage": 6, "fail": 20, "cb": 0, "rec": 0, "ev": 0, "darwin": 2, "dfail": 22,
        "slot": ["00000000", 1, 4608, 0], "nonce": "778d89a0031499c9"})
    return {
        "image_path": str(PRIOR_IMG_REL).replace("\\", "/"),
        "image_sha256": sha(img), "image_bytes": len(img),
        "fd_sha256": sha(fd), "fd_matches_r240": sha(fd) == R240_FD_SHA,
        "dtb_bytes": len(dtb), "boot": boot_meta,
        "log_path": str(PRIOR_LOG_REL).replace("\\", "/"), "log_sha256": sha(raw),
        "normalized_cbrebs_lines": cbrebs,
        "parsed": parsed, "matches_expected_r240_failure_evidence": expected_log,
        "interpretation": (
            "proto=1/ver=2/stage=6/fail=20/rec=0 and slot all-zero are real R2.40 reboot evidence. "
            "fail=20 is the latched first LOAD_RECORD_REJECTED, not proof of which module failed last "
            "or of RPM reset/ownership; the offline six-module APRIORI replay reproduces this signature."
        ),
    }


def audit(workspace, repo):
    a_fd = (workspace / A_FD_REL).read_bytes()
    assert sha(a_fd) == A_FD_SHA
    prior = prior_evidence(workspace)

    run = workspace / RUN_REL
    fd = (run / "firmware/MSM8998PKG_UEFI.fd").read_bytes()
    replay = replay_actual_fd(fd)
    inner, mods = base.extract_inner(fd)
    dxe = base.module_pe(inner, mods, "7fcba2d6186a2f4eb43b9920a733700a")
    npa = base.module_pe(inner, mods, "d1f429cb377f9246a41693e82e219711")
    glink = base.module_pe(inner, mods, "eba74279d5b72e4eb908831e4de55b58")
    dalsys = base.module_pe(inner, mods, "60d19b8e84b1df1194e20800200c9a66")
    built_dxe = (run / "firmware/DxeCore-r241.efi").read_bytes()
    boot = (run / "cheeseburger-r241-A-rebs.img").read_bytes()
    boot_fd, dtb, boot_meta = extract_boot_fd(boot)
    template = (workspace / TEMPLATE_REL).read_bytes()
    pj = json.loads((run / "payload.json").read_text(encoding="utf-8"))
    args = pj["kernel_args"].split()
    kernel = (run / "r241.kernel").read_bytes()
    adt = (run / "r241.adt").read_bytes()
    dis = (run / "disassembly-evidence.txt").read_text(encoding="utf-8", errors="replace")
    fl = (run / "fd-build.log").read_text(encoding="utf-8", errors="replace")
    fvmain_line = next((x for x in fl.splitlines() if "FVMAIN [" in x), None)
    compact_line = next((x for x in fl.splitlines() if "FVMAIN_COMPACT [" in x), None)
    glue = (repo / "tools/rpm-trace-probe/uefi-r241/rpm_ebs_dxe_glue.h").read_text(encoding="utf-8", errors="replace")
    patcher = (repo / "tools/rpm-trace-probe/uefi-r241/patch_dxecore.py").read_text(encoding="utf-8", errors="replace")
    img_hdr = (repo / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsImage.h").read_text(encoding="utf-8", errors="replace")
    r241_test = (repo / "tests/macos/cheeseburger_rpm_r241_core.cpp").read_text(encoding="utf-8", errors="replace")
    status_hdr = (repo / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h").read_text(encoding="utf-8", errors="replace")
    build_script = (repo / "scripts/build-cheeseburger-input.py").read_text(encoding="utf-8", errors="replace")

    def placeholder(name):
        idx = adt.find(name)
        if idx < 0: return None
        n = int.from_bytes(adt[idx + 32:idx + 36], "little")
        return {"offset": idx, "length": n, "all_zero": not any(adt[idx + 36:idx + 36 + n])}
    li = adt.find(b"unixnu-log")
    unixnu_log = {}
    if li >= 0:
        seg = adt[li:li + 240]
        for key in (b"debug", b"sinks", b"serial"):
            j = seg.find(key)
            unixnu_log[key.decode()] = int.from_bytes(seg[j + 36:j + 40], "little") if j >= 0 else None

    # The final FD should preserve all six 0xc000 modules from A byte-for-byte.
    a_c000 = six_c000_modules(a_fd)
    r241_c000 = six_c000_modules(fd)
    follower_modules_unchanged = all(
        r241_c000[n]["raw_sha256"] == a_c000[n]["raw_sha256"]
        for n in ("GlinkDxe", "SPI", "UsbKbDxe")
    )
    target_guid_hexes = (
        "60d19b8e84b1df1194e20800200c9a66",
        "d1f429cb377f9246a41693e82e219711",
        "eba74279d5b72e4eb908831e4de55b58",
    )
    embedded_guids = [bytes.fromhex(g) in dxe for g in target_guid_hexes]
    out = {
        "scope": "R2.41 FV GUID target discrimination, raw-file identity contract, actual-FD ordering replay and final R2.41 package",
        "prior_r240_reboot_evidence": prior,
        "actual_fd_replay": replay,
        "source": {
            "r241_glue_uses_fv_guid": "RpmEbsFvGuidFromDevicePath" in glue and "RpmEbsImageKindForFvGuid" in glue,
            "r241_glue_uses_raw_file_identity": "mRpmEbsImages[1].RawFileSha256" in glue and "mRpmEbsImages[2].RawFileSha256" in glue,
            "r241_glue_does_not_use_loaded_text_for_capture": "mRpmEbsImages[1].LoadedTextSha256" not in glue,
            "patcher_passes_original_file_path": "OriginalFilePath" in patcher,
            "image_header_has_fv_guid_map": "RpmEbsImageKindForFvGuid" in img_hdr,
            "r241_integration_test_wired": "cheeseburger_rpm_r241_core" in build_script,
            "r241_integration_test_requires_ident": "a.ImageIdentityValid == 1U" in r241_test and "bad.ImageIdentityValid == 0U" in r241_test,
            "r241_first_and_final_failure_distinct": "FinalFailure" in glue and "mRpmEbsProtocol.Failure = RPM_EBS_FAIL_NONE" in glue,
            "status_sidecar_has_first_and_final": "ProtocolFinalFailure" in status_hdr and "ProtocolFailure" in status_hdr,
            "old_endian_compare_absent": "0xfd7bbfa9" not in glue.lower(),
        },
        "fd": {
            "bytes": len(fd), "sha256": sha(fd), "matches": sha(fd) == R241_FD_SHA,
            "modules": len(mods), "a_modules": len(base.extract_inner(a_fd)[1]),
            "same_guid_order": [m[0] for m in mods] == [m[0] for m in base.extract_inner(a_fd)[1]],
            "dalsys_unchanged": sha(dalsys) == DALSYS_SHA, "npa_unchanged": sha(npa) == NPA_SHA,
            "glink_unchanged": sha(glink) == GLINK_SHA,
            "glink_spi_usbkb_same_as_a": follower_modules_unchanged,
            "dxecore_bytes": len(dxe), "dxecore_sha256": sha(dxe), "dxecore_matches": sha(dxe) == R241_DXE_SHA,
            "dxecore_matches_built": sha(built_dxe) == sha(dxe),
            "protocol_guid_in_dxe": bytes.fromhex("6e5f8b1c2a4d3b4f9e773a22c15b6107") in dxe,
            "expected_fv_guid_arrays_in_dxe": all(embedded_guids),
            "expected_image_digest_prefixes_in_dxe": all(bytes.fromhex(h) in dxe for h in (NPA_SHA[:16], GLINK_SHA[:16], DALSYS_SHA[:16])),
        },
        "boot": {
            "bytes": len(boot), "sha256": sha(boot), "matches": sha(boot) == R241_BOOT_SHA,
            "template_bytes": len(template), "template_margin": len(template) - len(boot), "fits": len(boot) <= len(template),
            "fd_sha256": sha(boot_fd), "fd_matches": sha(boot_fd) == sha(fd),
            "dtb_bytes": len(dtb), **boot_meta,
        },
        "payload": {
            "sha256": sha((run / "payload.img").read_bytes()), "matches": sha((run / "payload.img").read_bytes()) == R241_PAYLOAD_SHA,
            "kernel_build_sha256": pj["kernel_sha256"], "payload_kernel_sha256": pj["payload_kernel_sha256"],
            "adt_sha256": pj["adt_sha256"], "args_bytes_with_nul": pj["kernel_args_bytes_with_nul"],
            "args_limit": pj["kernel_args_limit_bytes"], "args_count": len(args), "args_unique": len(set(args)),
            "has_cufsroot": "cufsroot=1" in args, "has_offline_scaler": "offline-scaler-cpu=1" in args,
            "has_cb_rebs": "cb-rebs=1" in args, "debug_log": unixnu_log,
            "trust_cache_sha256": pj["trust_cache_sha256"], "gpu_addon_sha256": pj["gpu_addon_sha256"],
            "data_ramdisk_sha256": pj["data_ramdisk_sha256"], "skip_setup": pj["skip_setup"],
        },
        "kernel": {"sha256": sha(kernel), "matches": sha(kernel) == R241_KERNEL_SHA,
                   "has_cb_rebs": b"CB-REBS" in kernel, "has_capture_property": b"unixnu,rpm-ebs-capture-v1" in kernel,
                   "has_status_property": b"unixnu,rpm-ebs-status-v1" in kernel, "has_config_error": b"config-error" in kernel},
        "adt": {"sha256": sha(adt), "matches": sha(adt) == R241_ADT_SHA,
                "capture_placeholder": placeholder(b"unixnu,rpm-ebs-capture-v1"),
                "status_placeholder": placeholder(b"unixnu,rpm-ebs-status-v1"), "unixnu_log": unixnu_log},
        "disassembly": {
            "exists": bool(dis),
            "npa_correct_compare": re.search(r"mov\s+w\d+, #0x7bfd", dis) is not None and re.search(r"movk\s+w\d+, #0xa9bf, lsl #16", dis) is not None,
            "glink_correct_compare": re.search(r"mov\s+w\d+, #0xded", dis) is not None and re.search(r"movk\s+w\d+, #0x1400, lsl #16", dis) is not None,
            "old_compare_absent": "0xfd7b" not in dis and "#0xbfa9" not in dis,
            "load_hook": "RpmEbsR239ObserveLoadedImage" in dis and "DevicePathNodeLength" in dis,
            "unload_hook": "RpmEbsR239ObserveUnloadedImage" in dis,
            "alloc_hook": "RpmEbsR239AllocHook" in dis,
            "ebs_order": "RpmEbsR239BeginEbs" in dis and "RpmEbsR239FinishEbs" in dis,
        },
        "fvmain_line": fvmain_line, "compact_line": compact_line,
        "fallback": {"path": str(FALLBACK_REL).replace("\\", "/"), "sha256": sha((workspace / FALLBACK_REL).read_bytes()) if (workspace / FALLBACK_REL).is_file() else None},
    }
    orders = replay["orders"]
    perms = replay["permutations_all_six"]
    rep = replay["replacement_tamper"]
    unload = replay["unload_reload"]
    out["all_checks"] = bool(
        prior["fd_matches_r240"] and prior["matches_expected_r240_failure_evidence"] and
        orders["apriori_subset"]["before_r241"]["slot_valid"] is False and
        orders["apriori_subset"]["before_r241"]["first_failure"] == 20 and
        orders["apriori_subset"]["before_r241"]["final_failure"] == 6 and
        orders["apriori_subset"]["r241_guid_filter"]["slot_valid"] is True and
        orders["apriori_subset"]["r241_guid_filter"]["first_failure"] == 0 and
        orders["apriori_subset"]["r241_guid_filter"]["final_failure"] == 0 and
        perms["total"] == 720 and perms["before_r241_fail20"] > 0 and
        perms["r241_glink_valid"] == 720 and perms["r241_fail20"] == 0 and
        rep["spi_pe_under_glink_guid"]["slot_valid"] is False and
        rep["spi_pe_under_glink_guid"]["first_failure"] == 20 and
        rep["glink_pe_tampered"]["slot_valid"] is False and
        rep["glink_body_under_spi_guid"]["first_failure"] == 6 and
        unload["stale_old_handle_after_unload"] is False and
        unload["old_record_after_new_load"] is False and unload["new_handle_and_serial_valid"] is True and
        all(out["source"].values()) and out["fd"]["matches"] and out["fd"]["modules"] == 81 and
        out["fd"]["same_guid_order"] and out["fd"]["dalsys_unchanged"] and out["fd"]["npa_unchanged"] and
        out["fd"]["glink_unchanged"] and out["fd"]["glink_spi_usbkb_same_as_a"] and out["fd"]["dxecore_matches"] and
        out["fd"]["dxecore_matches_built"] and out["fd"]["protocol_guid_in_dxe"] and
        out["fd"]["expected_fv_guid_arrays_in_dxe"] and out["fd"]["expected_image_digest_prefixes_in_dxe"] and
        out["boot"]["matches"] and out["boot"]["fits"] and out["boot"]["fd_matches"] and out["boot"]["dtb_bytes"] > 0 and
        out["payload"]["matches"] and out["payload"]["payload_kernel_sha256"] == R241_KERNEL_SHA and
        out["payload"]["kernel_build_sha256"] == R241_KERNEL_BUILD_SHA and
        out["payload"]["has_cufsroot"] and out["payload"]["has_offline_scaler"] and out["payload"]["has_cb_rebs"] and
        out["payload"]["args_bytes_with_nul"] <= 1024 and out["payload"]["args_count"] == out["payload"]["args_unique"] and
        out["kernel"]["matches"] and out["kernel"]["has_cb_rebs"] and out["kernel"]["has_capture_property"] and
        out["kernel"]["has_status_property"] and out["adt"]["matches"] and out["adt"]["capture_placeholder"]["length"] == 4608 and
        out["adt"]["capture_placeholder"]["all_zero"] and out["adt"]["status_placeholder"]["length"] == 96 and
        out["adt"]["status_placeholder"]["all_zero"] and out["adt"]["unixnu_log"] == {"debug": 1, "sinks": 2, "serial": 1} and
        all(out["disassembly"].values()) and out["fvmain_line"] is not None and out["compact_line"] is not None and
        out["fallback"]["sha256"] == FALLBACK_SHA)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--write", action="store_true"); args = ap.parse_args()
    r = audit(WORKSPACE, ROOT)
    text = json.dumps(r, indent=2) + "\n"
    if args.write:
        p = WORKSPACE / RUN_REL / "r241-preflight.json"
        p.write_text(text, encoding="utf-8", newline="\n")
        print("wrote", p, sha(p.read_bytes()))
    else:
        print(text)
    raise SystemExit(0 if r["all_checks"] else 2)
