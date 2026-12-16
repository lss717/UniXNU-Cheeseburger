"""UniXNULog configuration shared by payload, ADT and userdata builders."""

MIB = 1 << 20
BLOCK = 4096
METADATA_BLOCKS = 32
FIXED_SLOT_KIB = 128
RING_MAGIC = "UNXNLG1"
RING_VERSION = 1
STOP_AFTER_DESKTOP_PROPERTY = "stop-disk-after-desktop"

DEFAULTS = {
    "debug": True,
    "sinks": ["disk", "usb"],
    "ring_mib": 32,
    "slot_kib": FIXED_SLOT_KIB,
    "interval_ms": 60000,
    "usb_attach_delay_ms": 60000,
    "usb_stable_ms": 2000,
    "usb_stall_ms": 1500,
    "usb_min_completions": 8,
    "panic_flush": True,
    "stop_disk_after_desktop_without_usb": True,
}

ALLOWED_KEYS = set(DEFAULTS)
SINK_BITS = {"disk": 1, "usb": 2}


def _integer(spec, key, minimum=0, maximum=0xFFFFFFFF):
    value = spec[key]
    if type(value) is not int or value < minimum or value > maximum:
        raise ValueError(f"[logging] {key} must be an integer in {minimum}..{maximum}")
    return value


def _boolean(spec, key):
    value = spec[key]
    if type(value) is not bool:
        raise ValueError(f"[logging] {key} must be true or false")
    return value


def settings(board):
    """Return validated logging settings, or None when the board has no [logging]."""
    spec = board.get("logging") if isinstance(board, dict) else None
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError("[logging] must be a table")
    unknown = sorted(set(spec) - ALLOWED_KEYS)
    if unknown:
        raise ValueError("unknown [logging] key(s): " + ", ".join(unknown))
    merged = dict(DEFAULTS)
    merged.update(spec)
    sinks = merged["sinks"]
    if not isinstance(sinks, list) or len(set(sinks)) != len(sinks):
        raise ValueError("[logging] sinks must be a list of unique sink names")
    for sink in sinks:
        if sink not in SINK_BITS:
            raise ValueError(f"[logging] unknown sink {sink!r}; expected disk or usb")
    result = {
        "debug": _boolean(merged, "debug"),
        "sinks": list(sinks),
        "ring_mib": _integer(merged, "ring_mib", 1, 1024),
        "slot_kib": _integer(merged, "slot_kib", FIXED_SLOT_KIB, FIXED_SLOT_KIB),
        "interval_ms": _integer(merged, "interval_ms", 1),
        "usb_attach_delay_ms": _integer(merged, "usb_attach_delay_ms", 0),
        "usb_stable_ms": _integer(merged, "usb_stable_ms", 1),
        "usb_stall_ms": _integer(merged, "usb_stall_ms", 1),
        "usb_min_completions": _integer(merged, "usb_min_completions", 1),
        "panic_flush": _boolean(merged, "panic_flush"),
        "stop_disk_after_desktop_without_usb": _boolean(merged, "stop_disk_after_desktop_without_usb"),
    }
    total_blocks = result["ring_mib"] * MIB // BLOCK
    slot_blocks = result["slot_kib"] * 1024 // BLOCK
    usable = total_blocks - METADATA_BLOCKS
    if usable <= 0 or usable % slot_blocks:
        raise ValueError("[logging] ring_mib leaves no integral 128 KiB slot area")
    result["ring_bytes"] = result["ring_mib"] * MIB
    result["total_blocks"] = total_blocks
    result["slot_blocks"] = slot_blocks
    result["slot_count"] = usable // slot_blocks
    result["sink_mask"] = sum(SINK_BITS[sink] for sink in result["sinks"]) if result["debug"] else 0
    return result


def window(logging, partition_bytes):
    """Return the userdata_ios log window for an enabled configuration."""
    if logging is None or not logging["debug"]:
        return None
    if type(partition_bytes) is not int or partition_bytes <= 0 or partition_bytes % BLOCK:
        raise ValueError("logging window requires a positive 4 KiB-aligned partition")
    size = logging["ring_bytes"]
    if partition_bytes <= size + BLOCK:
        raise ValueError("logging window leaves no room for the root image and guard block")
    return {
        "offset": partition_bytes - size,
        "size": size,
        "block_size": BLOCK,
        "geometry": {
            "magic": RING_MAGIC,
            "version": RING_VERSION,
            "metadata_blocks": METADATA_BLOCKS,
            "slot_blocks": logging["slot_blocks"],
            "slot_count": logging["slot_count"],
        },
    }


def adt_node(board):
    """Convert [logging] to the /chosen/unixnu-log node used by the kernel."""
    logging = settings(board)
    if logging is None:
        return None
    u32 = {
        "debug": 1 if logging["debug"] else 0,
        "sinks": logging["sink_mask"],
        "interval-ms": logging["interval_ms"],
        "usb-attach-delay-ms": logging["usb_attach_delay_ms"],
        "usb-stable-ms": logging["usb_stable_ms"],
        "usb-stall-ms": logging["usb_stall_ms"],
        "usb-min-completions": logging["usb_min_completions"],
        "panic-flush": 1 if logging["panic_flush"] else 0,
        STOP_AFTER_DESKTOP_PROPERTY: 1 if logging["stop_disk_after_desktop_without_usb"] else 0,
    }
    return {
        "u32": u32,
        "u64": {"ring-bytes": logging["ring_bytes"] if logging["debug"] else 0},
    }