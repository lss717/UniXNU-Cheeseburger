#!/usr/bin/env python3
"""Offline audit of the Android kernel baseline for the B3e RPM capture.

This reads only local host artifacts.  It never calls adb/fastboot and never
changes the device.  A B3e boot_id proves correlation inside that capture, but
without same-boot uname/fingerprint/config/boot evidence it cannot identify the
kernel binary.  Package candidates therefore remain candidates/references.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import zlib
from pathlib import Path
import xml.etree.ElementTree as ET

SCHEMA = 1
KIND = "cheeseburger-android-kernel-baseline-audit"
CAPTURE_REL = Path("img/b3e-rpm-trace-20261229")
HISTORICAL_DMESG_REL = Path("img/android-dmesg-ramoops.txt")
OPS_200908_REL = Path("img/a7-boot-handoff-20261228/cheeseburger_23_O.01_200908.ops")
SETTINGS_200908_REL = Path(
    "img/ab-runs/a3-inspect-923d3616-20261227-1715/offline-rescue-200908/settings.xml"
)
OTA_BOOT_REF_REL = Path("img/vendor-cheeseburger-boot-reference.img")
OTA_KERNEL_RAW_REL = Path("img/vendor-kernel.raw")
VENDOR_DTB_REL = Path("img/vendor-kernel.dtb")
LINEAGE_REL = Path(
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-"
    "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
)
PROGRESS_REL = Path("PROGRESS.md")

OFFICIAL_Q10_SOURCE_REFERENCE = {
    "repository": "https://github.com/OnePlusOSS/android_kernel_oneplus_msm8998",
    "branch": "oneplus/QC8998_Q_10.0",
    "commit": "2103804389449d228b7b1080b99ccdbab7148668",
    "makefile_version": "4.4.205",
    "observed_via": "git ls-remote and raw.githubusercontent.com at the pinned commit (2026-12-29)",
    "file_hashes": {
        "Makefile": "008fc0e2a53c4498368ca8cc6b929741fde129de497d72c310fbb9814f700213",
        "drivers/soc/qcom/rpm-smd.c": "2dd8fd79e80c438ff1bea41d2211afdb5211426090c63cb85d1d7f1ae2f2c2ef",
        "include/trace/events/trace_rpm_smd.h": "5610b4feb9ba2abb2186b4fbfd78e32e7684513e4b5eb297a271fe822162583b",
        "arch/arm/boot/dts/qcom/cheeseburger-v2.1-pvt1.dts": "200541e5e100ec0e448d642533b4d6005c5aa5997bd17410c3a35a39fff80428",
        "arch/arm64/configs/msm-perf_defconfig": "2e7d61601e9426077661ca0cb776444e33b5ce9e2d7955ba104562a22e261293",
        "AndroidKernel.mk": "b4e856358a23a88d41eda72ae88cf6d07bcbdc3eb2b5b0c53f1da6725c183b5f",
        "drivers/misc/bootloader_log.c": "5dbcb4c80066cf890604dfd0cdec603c70300e775a5007b673a42ef6509095cf",
    },
    "target_files_equal_to_local_reference": [
        "drivers/soc/qcom/rpm-smd.c",
        "include/trace/events/trace_rpm_smd.h",
        "arch/arm/boot/dts/qcom/cheeseburger-v2.1-pvt1.dts",
    ],
    "conclusion": (
        "Official Q10 source matches the 4.4.205 package-kernel version and "
        "the target rpm trace files are byte-identical to the local reference; "
        "this is the right source candidate for a later experimental build, "
        "but it is not yet proven to be the live device kernel."
    ),
}

SAME_BOOT_HANDOFF_CANDIDATES = {
    "proc_bootloader_log": {
        "source": "Official OnePlus Q10 drivers/misc/bootloader_log.c",
        "driver_sha256": "5dbcb4c80066cf890604dfd0cdec603c70300e775a5007b673a42ef6509095cf",
        "interface": "/proc/bootloader_log",
        "same_boot": True,
        "read_only_existing_android_interface": True,
        "historical_evidence": (
            "img/android-dmesg-ramoops.txt lines 206-207 show "
            "XCB bootloader_log_probe and bootloader_log!, proving the driver "
            "was probed in that historical Android boot"
        ),
        "status": "candidate_only_not_read_this_round",
        "content_verifies_ap_fifo_handoff": "unknown",
        "next_safe_step": (
            "After separate user authorization, read /proc/bootloader_log "
            "through the existing Android procfs interface on the same boot, "
            "record length/hash and redacted matches for exact AP FIFO "
            "addresses/indices, owner, OPEN/release/cleanup and boot nonce; "
            "do not dump unrelated serial/device data and do not treat a log "
            "line as proof unless it names the same FIFO and final owner state"
        ),
        "limits": (
            "PVT1 DT reserves 1 MiB at 0x9fff7000 while XBL AddMem names a "
            "32 KiB Log Buffer; the actual written extent and whether it "
            "contains RPM/GLINK ownership information are unverified"
        ),
    },
    "independent_xpu_owner_query": {
        "status": "not_available_locally",
        "requirement": (
            "A platform/TZ/XPU interface that reports the owner/access state of "
            "the same AP FIFO index page; static TZ dispatch has no such query"
        ),
    },
}

PROBE_BUILD_JUDGMENT = {
    "build_now": False,
    "technical_value": "high_prepared_for_next_compile_review",
    "ready_for_next_compile_review": True,
    "reasons": [
        "Official OnePlus Q10 commit 2103804389449d228b7b1080b99ccdbab7148668 is 4.4.205 and its rpm-smd.c/trace header are byte-identical to the reference used by the patch.",
        "Official source and a matching aarch64-linux-android GCC 4.9 toolchain (Lineage prebuilt commit 5e030eafe024784a73cdf47e6936ac0dbfc763dc) have been prepared locally.",
        "Three vendor modules extracted from the 200908 OPS vendor image all carry vermagic 4.4.205-perf+ SMP preempt mod_unload modversions aarch64, PKCS#7 signatures, and non-empty __versions sections.",
        "Current running kernel uname/build string is 4.4.205-perf+ Thu Dec 3 03:34:06 CST 2020 and matches the 201203 OTA boot reference, while the 200908/201203 config raw hash matches both candidates.",
        "Remaining blockers: unprivileged ADB cannot read the installed boot partition or /sys/firmware/fdt, current-kernel signing key/exported-symbol CRC trust is not verified, and no native-Linux compile/image build has been performed or authorized."
    ],
    "build_gate": (
        "Confirm or otherwise bind the installed boot image, verify current-kernel "
        "module signing key and exported-symbol CRCs against vendor modules, use "
        "the prepared official Q10 source and GCC 4.9 toolchain in a native Linux "
        "build tree, then review a no-flash temporary boot image."
    ),
}

CONFIG_KEYS = (
    "CONFIG_IKCONFIG",
    "CONFIG_IKCONFIG_PROC",
    "CONFIG_KPROBES",
    "CONFIG_KPROBE_EVENTS",
    "CONFIG_UPROBES",
    "CONFIG_FTRACE",
    "CONFIG_FUNCTION_TRACER",
    "CONFIG_TRACING",
    "CONFIG_TRACEPOINTS",
    "CONFIG_BPF_SYSCALL",
    "CONFIG_BPF_EVENTS",
    "CONFIG_DEBUG_INFO_BTF",
    "CONFIG_MODULES",
    "CONFIG_MODULE_SIG",
    "CONFIG_MODULE_SIG_FORCE",
    "CONFIG_MODVERSIONS",
    "CONFIG_PERF_EVENTS",
    "CONFIG_SECURITY_PERF_EVENTS_RESTRICT",
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_read(path: Path) -> tuple[bytes | None, str | None]:
    if not path.is_file():
        return None, None
    try:
        return path.read_bytes(), None
    except OSError as exc:
        return None, str(exc)


def parse_linux_version(raw: bytes) -> str | None:
    m = re.search(rb"Linux version [^\x00\r\n]+", raw)
    return m.group(0).decode("utf-8", "replace") if m else None


def parse_config_flags(text: str) -> dict[str, str | None]:
    values: dict[str, str | None] = {key: None for key in CONFIG_KEYS}
    wanted = set(CONFIG_KEYS)
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("# ") and line.endswith(" is not set"):
            key = line[2:-len(" is not set")]
            if key in wanted:
                values[key] = "n"
        elif "=" in line:
            key, value = line.split("=", 1)
            if key in wanted:
                values[key] = value
    return values


def extract_ikconfig(raw: bytes) -> tuple[str | None, str | None]:
    start = raw.find(b"IKCFG_ST")
    end = raw.find(b"IKCFG_ED", start + 1)
    if start < 0 or end < 0:
        return None, None
    gz = raw.find(b"\x1f\x8b\x08", start, end)
    if gz < 0:
        return None, None
    try:
        data = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw[gz:end])
        text = data.decode("utf-8", "replace")
    except zlib.error:
        return None, None
    return text, sha256(text.encode("utf-8"))


def parse_boot_image(boot: bytes) -> dict:
    result: dict = {
        "identity_status": "unknown",
        "bytes": len(boot),
        "sha256_raw": sha256(boot) if boot else None,
        "sha256_4k_padded": (
            sha256(boot + b"\x00" * ((-len(boot)) % 4096)) if boot else None
        ),
        "android_boot_magic": boot[:8] == b"ANDROID!",
    }
    if not boot or not result["android_boot_magic"] or len(boot) < 64:
        result["parse_error"] = "empty-or-not-an-Android-boot-image"
        return result
    (kernel_size, _kernel_addr, ramdisk_size, _ramdisk_addr,
     _second_size, _second_addr, _tags_addr, page_size,
     _header_version, _os_version) = struct.unpack_from("<10I", boot, 8)
    result.update({
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "page_size": page_size,
        "cmdline": boot[64:576].split(b"\x00", 1)[0].decode("utf-8", "replace"),
    })
    if page_size <= 0 or page_size < 2048 or page_size + kernel_size > len(boot):
        result["parse_error"] = "invalid-boot-image-geometry"
        return result
    kernel = boot[page_size:page_size + kernel_size]
    result["kernel_gzip_sha256"] = sha256(kernel)
    if kernel[:2] != b"\x1f\x8b":
        result["parse_error"] = "kernel-gzip-error:bad-magic"
        return result
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = dec.decompress(kernel) + dec.flush()
    except zlib.error as exc:
        result["parse_error"] = f"kernel-gzip-error:{exc}"
        return result
    if not raw:
        result["parse_error"] = "empty-decompressed-kernel"
        return result
    result["kernel_raw_bytes"] = len(raw)
    result["kernel_raw_sha256"] = sha256(raw)
    result["linux_version"] = parse_linux_version(raw)
    result["embedded_dtb_bytes"] = len(dec.unused_data)
    result["embedded_dtb_sha256"] = (
        sha256(dec.unused_data) if dec.unused_data.startswith(b"\xd0\x0d\xfe\xed")
        else None
    )
    cfg_text, cfg_hash = extract_ikconfig(raw)
    result["embedded_config_sha256"] = cfg_hash
    result["config_flags"] = parse_config_flags(cfg_text) if cfg_text else None
    result["config_parse_status"] = "ok" if cfg_text else "unknown"
    if result["linux_version"]:
        result["identity_status"] = "parsed_candidate_not_same_boot"
    else:
        result["parse_error"] = "linux-version-not-found"
    return result


def find_ops_boot(settings_path: Path, ops_path: Path) -> dict:
    try:
        root = ET.parse(settings_path).getroot()
        boot_node = None
        for node in root.iter("program"):
            if node.attrib.get("filename") == "boot.img":
                boot_node = node
                break
        if boot_node is None:
            return {"present": False, "identity_status": "unknown",
                    "reason": "boot.img entry absent from settings.xml"}
        offset = int(boot_node.attrib["FileOffsetInSrc"]) * 512
        size = int(boot_node.attrib["SizeInByteInSrc"])
        expected = boot_node.attrib.get("Sha256", "").lower()
        partition_sector_bytes = int(boot_node.attrib.get("SECTOR_SIZE_IN_BYTES", "0"))
        partition_sectors = int(boot_node.attrib.get("num_partition_sectors", "0"))
        partition_bytes = partition_sector_bytes * partition_sectors
    except (OSError, ValueError, KeyError, ET.ParseError) as exc:
        return {"present": False, "identity_status": "unknown",
                "reason": f"settings-unreadable-or-invalid:{exc}"}
    try:
        with ops_path.open("rb") as handle:
            handle.seek(offset)
            data = handle.read(size)
    except OSError as exc:
        return {
            "present": ops_path.is_file(), "identity_status": "unknown",
            "read_ok": False, "read_error": str(exc),
            "expected_offset_bytes": offset, "expected_size_bytes": size,
        }
    if len(data) != size:
        return {
            "present": True, "identity_status": "unknown", "read_ok": False,
            "read_error": "short-read-from-OPS",
            "expected_offset_bytes": offset, "expected_size_bytes": size,
            "actual_bytes_read": len(data),
        }
    parsed = parse_boot_image(data)
    parsed.update({
        "present": True,
        "read_ok": True,
        "extraction": {
            "source": OPS_200908_REL.as_posix(),
            "settings": SETTINGS_200908_REL.as_posix(),
            "offset_bytes": offset,
            "size_bytes": size,
            "actual_bytes_read": len(data),
            "expected_sha256_field": expected,
            "expected_sha256_scope": "4KiB-padded-package-boot-image",
            "expected_is_4k_padded": parsed["sha256_4k_padded"] == expected,
            "raw_exact_range_sha256": parsed["sha256_raw"],
            "padded_4k_sha256": parsed["sha256_4k_padded"],
            "raw_hash_matches_package_metadata": parsed["sha256_raw"] == expected,
            "padded_hash_matches_package_metadata": parsed["sha256_4k_padded"] == expected,
        },
        "hash_scopes": {
            "ops_boot_exact_bytes": {
                "length_bytes": size,
                "sha256": parsed["sha256_raw"],
                "purpose": "compare only with exactly this many bytes from boot partition start",
            },
            "ops_boot_4k_padded": {
                "length_bytes": size + (-size % 4096),
                "sha256": parsed["sha256_4k_padded"],
                "purpose": "OPS package metadata only; not a device comparison hash",
            },
            "whole_boot_partition": {
                "length_bytes": partition_bytes or None,
                "sha256": None,
                "purpose": "must be reported separately if collected; not equivalent to boot image bytes",
            },
        },
        "device_comparison_contract": {
            "device": "/dev/block/by-name/boot",
            "offset_bytes": 0,
            "length_bytes": size,
            "sha256": parsed["sha256_raw"],
            "verify_actual_read_length_bytes": size,
            "whole_partition_hash_is_not_equivalent": True,
            "padded_4k_hash_is_not_for_device_comparison": True,
        },
    })
    return parsed


def scan_capture_kernel_metadata(capture_dir: Path) -> dict:
    files = (
        "REPORT.md", "capture_start.txt", "capture_config_after.txt",
        "initial_trace_config.txt", "final_verify.txt", "restore_verify.txt",
        "bt_before_valid.txt", "dmesg_rpm_before.txt", "uptime_before.txt",
    )
    blob = "\n".join(
        (capture_dir / name).read_text(encoding="utf-8", errors="replace")
        for name in files if (capture_dir / name).is_file()
    )
    linux_versions = sorted(set(re.findall(r"Linux version [^\r\n]+", blob)))
    fingerprints = sorted(set(re.findall(
        r"OnePlus/OnePlus5/OnePlus5:10/[^\s]+", blob
    )))
    boot_id_file = capture_dir / "boot_id_sha256.txt"
    return {
        "present": capture_dir.is_dir(),
        "boot_id_sha256": (
            boot_id_file.read_text(encoding="utf-8").strip()
            if boot_id_file.is_file() else None
        ),
        "report_android_version": "Android 10 (report metadata)" if "Android 10" in blob else None,
        "linux_version_observed": linux_versions[0] if linux_versions else None,
        "fingerprint_observed": fingerprints[0] if fingerprints else None,
        "uname_observed": False,
        "config_observed": False,
        "boot_sha256_observed": False,
        "same_boot_kernel_identity_proven": False,
    }


def parse_lineage_source(source: Path) -> dict:
    if not source.is_dir():
        return {"present": False}
    makefile = (source / "Makefile").read_text(encoding="utf-8", errors="replace")
    version = {}
    for name in ("VERSION", "PATCHLEVEL", "SUBLEVEL"):
        m = re.search(rf"^{name}\s*=\s*(\d+)\s*$", makefile, re.M)
        version[name.lower()] = int(m.group(1)) if m else None
    release = None
    if all(version.get(k) is not None for k in ("version", "patchlevel", "sublevel")):
        release = f"{version['version']}.{version['patchlevel']}.{version['sublevel']}"
    cfg_path = source / "arch/arm64/configs/lineage_oneplus5_defconfig"
    cfg_text = cfg_path.read_text(encoding="utf-8", errors="replace") if cfg_path.is_file() else ""
    dts = source / "arch/arm/boot/dts/qcom/cheeseburger-v2.1-pvt1.dts"
    return {
        "present": True,
        "tree_label": LINEAGE_REL.name,
        "git_metadata_present": (source / ".git").exists(),
        "makefile_version": release,
        "selected_config": "arch/arm64/configs/lineage_oneplus5_defconfig",
        "selected_config_sha256": sha256(cfg_text.encode("utf-8")) if cfg_text else None,
        "selected_config_flags": parse_config_flags(cfg_text) if cfg_text else None,
        "pvt1_dts_present": dts.is_file(),
        "pvt1_dts_sha256": sha256(dts.read_bytes()) if dts.is_file() else None,
        "role": "reference_only_unmatched_version",
    }


def historical_recorded_fingerprint(progress: Path) -> dict | None:
    if not progress.is_file():
        return None
    text = progress.read_text(encoding="utf-8", errors="replace")
    values = sorted(set(re.findall(r"OnePlus/OnePlus5/OnePlus5:10/QKQ1\.191014\.012/\d{10}:user/release-keys", text)))
    if not values:
        return None
    return {
        "fingerprint": values[-1],
        "source": "PROGRESS.md historical record; not same-boot evidence for B3e",
    }


def audit(root: Path) -> dict:
    capture_dir = root / CAPTURE_REL
    capture = scan_capture_kernel_metadata(capture_dir) if capture_dir.is_dir() else {
        "present": False, "same_boot_kernel_identity_proven": False,
        "linux_version_observed": None, "fingerprint_observed": None,
        "boot_id_sha256": None, "uname_observed": False,
        "config_observed": False, "boot_sha256_observed": False,
    }

    hist = {"present": False, "identity_status": "unknown"}
    hist_bytes, hist_error = safe_read(root / HISTORICAL_DMESG_REL)
    if hist_bytes is not None:
        first_lines = b"\n".join(hist_bytes.splitlines()[:40])
        hist = {
            "present": True,
            "identity_status": "parsed_reference_not_same_boot",
            "sha256": sha256(hist_bytes),
            "linux_version": parse_linux_version(first_lines),
            "role": "historical_ramoops_reference_only",
            "same_boot_as_b3e": False,
        }
    elif hist_error is not None:
        hist = {"present": True, "identity_status": "unknown",
                "read_error": hist_error}

    ops = root / OPS_200908_REL
    settings = root / SETTINGS_200908_REL
    if ops.is_file() and settings.is_file():
        ops_boot = find_ops_boot(settings, ops)
    else:
        ops_boot = {"present": False, "identity_status": "unknown",
                    "reason": "OPS or settings.xml absent"}
    if ops_boot.get("present"):
        ops_boot["role"] = "200908_rescue_ops_boot_candidate_not_live_backup"
        ops_boot["same_boot_proven"] = False

    ota_boot = {"present": False, "identity_status": "unknown"}
    ota_bytes, ota_error = safe_read(root / OTA_BOOT_REF_REL)
    if ota_bytes is not None:
        ota_boot = parse_boot_image(ota_bytes)
        ota_boot.update({
            "present": True,
            "role": "201203_ota_boot_reference_not_current_200908_fingerprint",
            "same_boot_proven": False,
        })
    elif ota_error is not None:
        ota_boot = {"present": True, "identity_status": "unknown",
                    "read_error": ota_error}

    vendor_dtb, dtb_error = safe_read(root / VENDOR_DTB_REL)
    dtb = {
        "present": vendor_dtb is not None or dtb_error is not None,
        "identity_status": "reference_only" if vendor_dtb is not None else "unknown",
        "sha256": sha256(vendor_dtb) if vendor_dtb is not None else None,
        "read_error": dtb_error,
        "matches_ops_200908_boot_embedded_dtb": bool(
            vendor_dtb is not None and ops_boot.get("embedded_dtb_sha256") == sha256(vendor_dtb)
        ),
    }

    try:
        lineage = parse_lineage_source(root / LINEAGE_REL)
    except OSError as exc:
        lineage = {"present": True, "read_error": str(exc),
                   "role": "reference_only_unreadable"}
    progress_fp = historical_recorded_fingerprint(root / PROGRESS_REL)

    return {
        "schema": SCHEMA,
        "kind": KIND,
        "capture_b3e": capture,
        "local_candidates": {
            "historical_ramoops": hist,
            "ops_200908_boot_candidate": ops_boot,
            "ota_201203_boot_reference": ota_boot,
            "vendor_dtb_reference": dtb,
        },
        "lineage_source_reference": lineage,
        "official_q10_source_reference": OFFICIAL_Q10_SOURCE_REFERENCE,
        "probe_build_judgment": PROBE_BUILD_JUDGMENT,
        "same_boot_handoff_candidates": SAME_BOOT_HANDOFF_CANDIDATES,
        "project_history_fingerprint_record": progress_fp,
        "current_baseline": {
            "kernel_identity": "unknown",
            "same_version_source_proven": False,
            "lineage_9932c9e3_role": "reference_only",
            "reason": (
                "B3e capture records boot_id and Android 10 only; it has no "
                "uname, kernel config, boot-image hash, fingerprint, or live "
                "module metadata.  Local package candidates and historical "
                "ramoops have different provenance and cannot be substituted."
            ),
        },
        "minimal_readonly_acquisition_when_authorised": [
            "adb shell 'getprop ro.build.fingerprint; getprop ro.bootimage.build.fingerprint; getprop ro.build.display.id; getprop ro.build.version.incremental'",
            "adb shell 'uname -a; cat /proc/version; cat /proc/cmdline'",
            "adb shell 'sha256sum /sys/firmware/fdt; cat /sys/firmware/devicetree/base/model; cat /sys/firmware/devicetree/base/compatible'",
            "adb shell 'dd if=/dev/block/by-name/boot bs=22345000 count=1 2>/dev/null | wc -c'  # must report 22345000",
            "adb shell 'dd if=/dev/block/by-name/boot bs=22345000 count=1 2>/dev/null | sha256sum'  # compare with raw exact-range OPS SHA-256 only",
            "adb shell 'zcat /proc/config.gz 2>/dev/null | grep -E CONFIG_FTRACE; zcat /proc/config.gz 2>/dev/null | grep -E CONFIG_KPROBES; zcat /proc/config.gz 2>/dev/null | grep -E CONFIG_BPF_SYSCALL; zcat /proc/config.gz 2>/dev/null | sha256sum'",
            "adb shell 'cat /proc/modules; ls -l /vendor/lib/modules 2>/dev/null; sha256sum /vendor/lib/modules/*.ko 2>/dev/null || true'",
            "adb shell 'sha256sum /proc/sys/kernel/random/boot_id'",
            "record every reply with the same boot_id digest; do not hash the whole boot partition or use the 4KiB-padded OPS hash for the device comparison",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        report = audit(args.root.resolve())
    except (OSError, ValueError, ET.ParseError, KeyError) as exc:
        parser.exit(2, f"FAIL: {exc}\n")
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
