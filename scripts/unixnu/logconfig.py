"""USB-only UniXNULog settings translated into the /chosen/unixnu-log node."""

# The image selects exactly one USB personality:
#   debug && serial  -> CDC ACM diagnostic serial (requires the usb sink)
#   otherwise        -> Apple USB only (sinks alone can never open the port)
ALLOWED_KEYS = {"debug", "serial", "sinks"}
SINK_BITS = {"usb": 2}


def _boolean(spec, key):
    value = spec[key]
    if type(value) is not bool:
        raise ValueError(f"[logging] {key} must be true or false")
    return value


def settings(board):
    """Return validated live-log settings, or None when [logging] is absent."""
    spec = board.get("logging") if isinstance(board, dict) else None
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError("[logging] must be a table")
    unknown = sorted(set(spec) - ALLOWED_KEYS)
    if unknown:
        raise ValueError("unknown [logging] key(s): " + ", ".join(unknown))
    missing = sorted(ALLOWED_KEYS - set(spec))
    if missing:
        raise ValueError(
            "[logging] requires explicit key(s): " + ", ".join(missing))
    debug = _boolean(spec, "debug")
    serial = _boolean(spec, "serial")
    sinks = spec["sinks"]
    if not isinstance(sinks, list) or len(set(sinks)) != len(sinks):
        raise ValueError("[logging] sinks must be a list of unique sink names")
    for sink in sinks:
        if sink not in SINK_BITS:
            raise ValueError(
                f"[logging] unsupported sink {sink!r}; only 'usb' is supported")
    if debug and serial and "usb" not in sinks:
        raise ValueError(
            "[logging] serial=true requires debug=true and the usb sink")
    sink_mask = SINK_BITS["usb"] if debug and "usb" in sinks else 0
    cdc = 1 if debug and serial and "usb" in sinks else 0
    return {
        "debug": debug,
        "serial": serial,
        "sinks": list(sinks),
        "sink_mask": sink_mask,
        "cdc": cdc,
    }


def adt_node(board):
    """Convert [logging] to the /chosen/unixnu-log node used by the kernel."""
    logging = settings(board)
    if logging is None:
        return None
    return {
        "u32": {
            "debug": 1 if logging["debug"] else 0,
            "sinks": logging["sink_mask"],
            "serial": 1 if logging["serial"] else 0,
        },
    }
