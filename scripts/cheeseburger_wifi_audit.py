"""Offline OnePlus 5 PVT1 WLAN bring-up checks. Requires fdt and pyfatfs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import plistlib
import zipfile
import struct


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bundles(kernel):
    start = kernel.index(b"<dict><key>_PrelinkInfoDictionary</key>")
    xml = kernel[start:].split(b"\0", 1)[0]
    entries = plistlib.loads(b"<plist>" + xml + b"</plist>")["_PrelinkInfoDictionary"]
    return sorted({e["CFBundleIdentifier"] for e in entries if "CFBundleIdentifier" in e})


def board(blob):
    import fdt
    tree = blob[0x134a15:0x134a15 + 0x66e07]
    if digest(tree) != "a89d990b41445dabf10b0fe09a6f2536649e074faf583e0e006aef3f55f47afc":
        raise ValueError("expected the verified OnePlus 5 PVT1 reference DTB")
    dt = fdt.parse_dtb(tree)
    nodes = {}
    for name in ("icnss@18800000", "mss@4080000", "smem@86000000",
                 "ipc_router_modem_xprt", "glink-smem-native-xprt-modem@86000000"):
        node = dt.get_node("/soc/qcom," + name)
        nodes[name] = {p.name: getattr(p, "data", True) for p in node.props}
    regions = {}
    for path, _, props in dt.walk():
        if not path.startswith("/reserved-memory/"):
            continue
        values = {p.name: getattr(p, "data", None) for p in props}
        if "phandle" in values and "reg" in values:
            regions[values["phandle"][0]] = values["reg"]
    for name, suffix in (("modem", ""), ("mba", "/qcom,mba-mem@0")):
        node = dt.get_node("/soc/qcom,mss@4080000" + suffix)
        handle, = node.get_property("memory-region").data
        hi, lo, size_hi, size_lo = regions[handle]
        nodes[name + "_region"] = [hi << 32 | lo, size_hi << 32 | size_lo]
    return nodes


def load_segments(data, split=False):
    """List ELF32 PT_LOAD records. Never interpret hash metadata as a load."""
    if len(data) < 52 or data[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError("expected little-endian ELF32")
    offset, = struct.unpack_from("<I", data, 28)
    stride, count = struct.unpack_from("<HH", data, 42)
    if offset < 52 or stride != 32 or offset + count * stride > len(data):
        raise ValueError("invalid program header table")
    segments = []
    for idx in range(count):
        kind, pos, _, pa, size, mem, flags, _ = struct.unpack_from(
            "<8I", data, offset + idx * stride)
        if kind != 1 or (flags & 0x07000000) == 0x02000000:
            continue
        if not mem or size > mem or pa + mem > 1 << 32:
            raise ValueError(f"invalid segment {idx}")
        if not split and size and pos + size > len(data):
            raise ValueError(f"truncated segment {idx}")
        segments.append(dict(index=idx, address=pa, filesz=size, memsz=mem,
                             relocatable=bool(flags & 0x08000000)))
    if not segments:
        raise ValueError("no loadable segments")
    return segments


def check_modem(mdt, read, region):
    segments = load_segments(mdt, split=True)
    if read("MODEM.B00") + read("MODEM.B01") != mdt:
        raise ValueError("MDT differs from B00 + B01")
    start, length = region
    end = start
    for seg in sorted(segments, key=lambda x: x["address"]):
        addr = seg["address"]
        end_next = addr + seg["memsz"]
        if addr < end or end_next > start + length:
            raise ValueError(f"overlap or out of bounds: {seg['index']}")
        end = end_next
        if seg["filesz"]:
            name = "MODEM.B%02d" % seg["index"]
            raw = read(name)
            if len(raw) != seg["filesz"]:
                raise ValueError(f"size mismatch: {name}")
            seg.update(file=name, sha256=digest(raw))
    return segments


def firmware(ota, reference):
    from pyfatfs.PyFatFS import PyFatBytesIOFS
    with zipfile.ZipFile(ota) as z:
        image = z.read("firmware-update/NON-HLOS.bin")
    result = {"NON-HLOS.bin": digest(image)}
    report = {}
    with PyFatBytesIOFS(io.BytesIO(image)) as fs:
        def read(name):
            return fs.readbytes("/IMAGE/" + name)
        for name in ("MBA.MBN", "MODEM.MDT", "WLANMDSP.MBN"):
            raw = read(name)
            result[name] = digest(raw)
            if name == "MODEM.MDT":
                report[name] = check_modem(raw, read, reference["modem_region"])
            else:
                report[name] = load_segments(raw)
            if name == "MBA.MBN" and len(raw) > reference["mba_region"][1]:
                raise ValueError("MBA file exceeds staging capacity")
    return result, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("dtb", "ota", "run"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    kernel = (args.run / "payload-kernel.macho").read_bytes()
    adt = (args.run / "payload-adt.bin").read_bytes()
    ids = bundles(kernel)
    reference = board(args.dtb.read_bytes())
    hashes, segments = firmware(args.ota, reference)
    markers = ("icnss", "glink", "smem", "wlfw", "wlan", "wifi")
    print(json.dumps(dict(kernel_sha256=digest(kernel), adt_sha256=digest(adt),
                          adt_string_hits=[k for k in markers if k.encode() in adt.lower()],
                          prelink_ids=ids, reference=reference, firmware_segments=segments,
                          firmware_sha256=hashes), indent=2))


if __name__ == "__main__":
    main()
