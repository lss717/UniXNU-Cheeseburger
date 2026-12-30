"""Request a normal Android reboot over the UniXNU USB CDC debug port."""

import argparse
import secrets
import struct
import time
import zlib

from unixnu.log import UsbStreamDecoder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True)
    args = parser.parse_args()
    import serial

    request = secrets.randbelow(0xFFFFFFFF) + 1
    header = struct.pack("<4sBBHI", b"UXC1", 1, 1, 0, request)
    frame = header + struct.pack("<I", zlib.crc32(header))
    expected = f"CB USB: ack req={request} op=reboot.android".encode()
    decoder = UsbStreamDecoder()
    try:
        with serial.Serial(args.port, 115200, timeout=0.2, write_timeout=2) as port:
            if port.write(frame) != len(frame):
                parser.exit(1, "Incomplete COM write. Check device state before retrying.\n")
            deadline = time.monotonic() + 5
            tail = b""
            while time.monotonic() < deadline:
                for record in decoder.feed(port.read(2048)):
                    payload = tail + record["payload"]
                    if expected in payload:
                        print(f"Reboot request {request} accepted. Verify Android has booted.")
                        return
                    tail = payload[-len(expected):]
    except serial.SerialException as error:
        parser.exit(1, f"COM error: {error}. Check device state before retrying.\n")
    parser.exit(1, f"No ACK for request {request}. Check device state before retrying.\n")


if __name__ == "__main__":
    main()
