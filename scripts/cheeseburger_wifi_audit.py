"""Offline OnePlus 5 PVT1 WLAN bring-up checks. Requires fdt and pyfatfs."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import plistlib
import zipfile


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
    return nodes


def firmware(ota):
    from pyfatfs.PyFatFS import PyFatBytesIOFS
    with zipfile.ZipFile(ota) as z:
        image = z.read("firmware-update/NON-HLOS.bin")
    result = {"NON-HLOS.bin": digest(image)}
    with PyFatBytesIOFS(io.BytesIO(image)) as fs:
        for name in ("MBA.MBN", "MODEM.MDT", "WLANMDSP.MBN"):
            result[name] = digest(fs.readbytes("/IMAGE/" + name))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("dtb", "ota", "run"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    kernel = (args.run / "payload-kernel.macho").read_bytes()
    adt = (args.run / "payload-adt.bin").read_bytes()
    ids = bundles(kernel)
    markers = ("icnss", "glink", "smem", "wlfw", "wlan", "wifi")
    print(json.dumps(dict(kernel_sha256=digest(kernel), adt_sha256=digest(adt),
                          adt_string_hits=[k for k in markers if k.encode() in adt.lower()],
                          prelink_ids=ids, reference=board(args.dtb.read_bytes()),
                          firmware_sha256=firmware(args.ota)), indent=2))


if __name__ == "__main__":
    main()
