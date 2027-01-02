"""Host state-machine regression tests for reboot-android-com.py."""

from __future__ import annotations

import importlib.util
import struct
import sys
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from unixnu.log import UsbStreamDecoder, pack_usb_frame

SCRIPT = ROOT / "scripts/reboot-android-com.py"
SPEC = importlib.util.spec_from_file_location("reboot_android_com", SCRIPT)
reboot = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = reboot
SPEC.loader.exec_module(reboot)


class StepClock:
    def __init__(self, step=0.001):
        self.value = 0.0
        self.step = step

    def now(self):
        self.value += self.step
        return self.value

    def sleep(self, seconds):
        self.value += seconds


class FakeDevice:
    """Small model of the two state transitions relevant to COM reboot."""

    def __init__(self, *, boot_id=0x39548723, old_session=11):
        self.boot_id = boot_id
        self.old_boot_id = boot_id ^ 0x1000
        self.port_state = old_session
        self.busy = True
        self.busy_session = old_session       # parked RX OUT from previous open
        self.rx_submit = 1
        self.rx_complete = 0
        self.rx_abort = 0
        self.tx_submit = 3
        self.tx_complete = 3
        self.tx_abort = 0
        self.sequence = 100
        self.heartbeat = 0
        self.device_us = 10_000_000
        self.raw = bytearray()
        self.writes = []
        self.reboot_packets = []
        self.initial_statuses = 2
        self.ack_behavior = "normal"
        self.stall_sync = False
        self.change_session_on_sync = False
        self.change_boot_on_sync = False
        self.change_abort_on_sync = False

    def set_dtr(self, value):
        value = bool(value)
        if (self.port_state & 1) != int(value):
            self.port_state = ((self.port_state + 2) & ~1) | int(value)
            if value:
                for _ in range(self.initial_statuses):
                    self.emit_status()

    def _cd_words(self):
        return [16, 16, self.rx_submit, self.rx_complete, self.rx_abort,
                self.tx_submit, self.tx_complete, self.tx_abort]

    def emit_status(self, count=1, *, session=None, boot_id=None):
        for _ in range(count):
            self.sequence += 1
            self.heartbeat += 1
            self.device_us += 100_000
            sess = self.port_state if session is None else session
            cd = "".join(f"{word:08x}" for word in self._cd_words())
            payload = (
                f"HB={self.heartbeat} stage=18 err=0 role=1 link=5 t={self.device_us} "
                f"sess={sess} cd={cd} cpu=on=4 idle=0 ps= x=1\n"
            ).encode("ascii")
            self.raw.extend(pack_usb_frame({
                "type": 3, "flags": 1,
                "boot_id": self.boot_id if boot_id is None else boot_id,
                "sequence": self.sequence, "dropped_bytes": 0, "payload": payload,
            }))

    def emit_ack(self, request, op="reboot.android", *, boot_id=None):
        self.sequence += 1
        payload = f"CB USB: ack req={request} op={op}\n".encode("ascii")
        self.raw.extend(pack_usb_frame({
            "type": 1, "flags": 1,
            "boot_id": self.boot_id if boot_id is None else boot_id,
            "sequence": self.sequence, "dropped_bytes": 0, "payload": payload,
        }))

    def _complete_one(self):
        self.rx_complete += 1
        self.busy = False

    def _rearm_if_open(self):
        if self.port_state & 1:
            self.busy = True
            self.busy_session = self.port_state
            self.rx_submit += 1

    def receive(self, data):
        data = bytes(data)
        self.writes.append(data)
        if data == b"\x00":
            if self.stall_sync:
                return len(data)
            if self.change_boot_on_sync:
                self.boot_id ^= 0x2000
                self.emit_status(1)
                return len(data)
            if self.change_session_on_sync:
                self.set_dtr(False)
                self.emit_status(1, session=self.port_state)
                return len(data)
            if self.change_abort_on_sync:
                self.rx_abort += 1
                self.emit_status(1)
                return len(data)
            if self.busy:
                self._complete_one()
            self._rearm_if_open()
            self.emit_status(1)
            return len(data)

        if data.startswith(b"UXC1"):
            self.reboot_packets.append(data)
            if not self.busy or self.busy_session != self.port_state:
                # The packet completes a stale session transfer and is dropped.
                if self.busy:
                    self._complete_one()
                    self.emit_status(1)
                return len(data)
            if len(data) != 16 or int.from_bytes(data[8:12], "little") == 0:
                return len(data)
            crc = zlib.crc32(data[:12]) & 0xFFFFFFFF
            if crc != int.from_bytes(data[12:16], "little"):
                return len(data)
            request = int.from_bytes(data[8:12], "little")
            if self.ack_behavior == "normal":
                self.emit_ack(request)
            elif self.ack_behavior == "wrong_request":
                self.emit_ack((request + 1) & 0xFFFFFFFF or 1)
            elif self.ack_behavior == "wrong_op":
                self.emit_ack(request, "reboot.android.extra")
            elif self.ack_behavior == "old_boot":
                self.emit_ack(request, boot_id=self.old_boot_id)
            # "none" deliberately generates no ACK.
            return len(data)
        return len(data)


class FakeSerial:
    def __init__(self, device, chunks=(2048,)):
        self.device = device
        self.chunks = tuple(chunks)
        self.chunk_index = 0
        self.writes = []
        self.write_policy = None
        self._dtr = True
        device.set_dtr(True)

    @property
    def dtr(self):
        return self._dtr

    @dtr.setter
    def dtr(self, value):
        self._dtr = bool(value)
        self.device.set_dtr(self._dtr)

    def reset_input_buffer(self):
        self.device.raw.clear()

    def read(self, size):
        if not self.device.raw:
            return b""
        limit = self.chunks[self.chunk_index % len(self.chunks)]
        self.chunk_index += 1
        count = min(size, limit, len(self.device.raw))
        data = bytes(self.device.raw[:count])
        del self.device.raw[:count]
        return data

    def write(self, data):
        self.writes.append(bytes(data))
        if self.write_policy is not None:
            result = self.write_policy(bytes(data))
            if result is not None:
                return result
        return self.device.receive(data)


def run(port, **kwargs):
    clock = StepClock()
    defaults = dict(request=4242, session_timeout=3.0, sync_timeout=3.0,
                    ack_timeout=3.0, settle=0.0, clock=clock.now, sleep=clock.sleep)
    defaults.update(kwargs)
    return reboot.execute(port, **defaults)


class RebootAndroidComTests(unittest.TestCase):
    def test_parse_real_shape_hb_and_ack_boundary(self):
        payload = (b"HB=2 stage=18 err=0 t=84396374 sess=3 "
                   b"cd=0000001000000010000000010000000000000000000000090000000900000000 "
                   b"cpu=on=4 idle=0\n")
        status = reboot.parse_hb_status({
            "type": 3, "boot_id": 7, "sequence": 9, "payload": payload})
        self.assertIsNotNone(status)
        self.assertEqual(status.session, 3)
        self.assertEqual(status.rx_submit, 1)
        self.assertEqual(status.rx_complete, 0)
        self.assertEqual(status.rx_abort, 0)

        frame = FakeDevice()
        frame.emit_ack(4242, "reboot.android.extra")
        records = list(UsbStreamDecoder().feed(bytes(frame.raw)))
        self.assertEqual(len(records), 1)
        self.assertNotIn(b"CB USB: ack req=4242 op=reboot.android\n", records[0]["payload"])

    def test_legacy_one_shot_is_lost_in_parked_stale_out(self):
        device = FakeDevice()
        port = FakeSerial(device)
        port.dtr = False
        port.reset_input_buffer()
        port.dtr = True
        # Old script wrote immediately after open; no sync byte preceded it.
        device.raw.clear()
        legacy = reboot.build_reboot_frame(123)
        port.write(legacy)
        payloads = [record["payload"] for record in UsbStreamDecoder().feed(bytes(device.raw))]
        self.assertFalse(any(b"CB USB: ack" in payload for payload in payloads))
        self.assertEqual(device.rx_complete, 1)
        self.assertFalse(device.busy)
        self.assertEqual(device.reboot_packets, [legacy])

    def test_sync_rearms_and_single_uxc1_is_acked(self):
        device = FakeDevice()
        port = FakeSerial(device, chunks=(3, 7, 13, 64, 2048))
        result = run(port, request=0x12345678)
        self.assertEqual(result["request"], 0x12345678)
        self.assertEqual(len(port.writes), 2)
        self.assertEqual(port.writes[0], b"\x00")
        self.assertEqual(port.writes[1], reboot.build_reboot_frame(0x12345678))
        self.assertEqual(device.reboot_packets, [reboot.build_reboot_frame(0x12345678)])
        self.assertGreater(result["sync_after"][3], result["sync_before"][3])
        self.assertGreater(result["sync_after"][2], result["sync_before"][2])
        self.assertEqual(device.rx_abort, 0)

    def test_sync_only_never_sends_uxc1(self):
        device = FakeDevice()
        port = FakeSerial(device)
        result = run(port, sync_only=True)
        self.assertTrue(result["sync_only"])
        self.assertEqual(port.writes, [b"\x00"])
        self.assertEqual(device.reboot_packets, [])

    def test_sync_timeout_blocks_uxc1(self):
        device = FakeDevice()
        device.stall_sync = True
        port = FakeSerial(device)
        with self.assertRaisesRegex(reboot.RebootComError, "Refusing to send a reboot"):
            run(port, sync_timeout=0.03)
        self.assertEqual(port.writes, [b"\x00"])
        self.assertEqual(device.reboot_packets, [])

    def test_session_change_during_sync_blocks_uxc1(self):
        device = FakeDevice()
        device.change_session_on_sync = True
        port = FakeSerial(device)
        with self.assertRaisesRegex(reboot.RebootComError, "session changed"):
            run(port)
        self.assertEqual(port.writes, [b"\x00"])
        self.assertEqual(device.reboot_packets, [])

    def test_boot_change_during_sync_blocks_uxc1(self):
        device = FakeDevice()
        device.change_boot_on_sync = True
        port = FakeSerial(device)
        with self.assertRaisesRegex(reboot.RebootComError, "Boot ID changed"):
            run(port)
        self.assertEqual(port.writes, [b"\x00"])
        self.assertEqual(device.reboot_packets, [])

    def test_rx_abort_during_sync_blocks_uxc1(self):
        device = FakeDevice()
        device.change_abort_on_sync = True
        port = FakeSerial(device)
        with self.assertRaisesRegex(reboot.RebootComError, "RX abort"):
            run(port)
        self.assertEqual(port.writes, [b"\x00"])
        self.assertEqual(device.reboot_packets, [])

    def test_buffered_stale_status_is_cleared_before_live_session(self):
        device = FakeDevice()
        device.emit_status(2, session=11)
        port = FakeSerial(device)
        result = run(port, sync_only=True)
        self.assertNotEqual(result["session"], 11)
        self.assertEqual(result["session"] & 1, 1)
        self.assertEqual(port.writes, [b"\x00"])
        self.assertEqual(device.reboot_packets, [])

    def test_single_hb_is_not_enough_to_establish_live_session(self):
        device = FakeDevice()
        device.initial_statuses = 1
        port = FakeSerial(device)
        with self.assertRaisesRegex(reboot.RebootComError, "No stable live COM session"):
            run(port)
        self.assertEqual(port.writes, [])
        self.assertEqual(device.reboot_packets, [])

    def test_unsigned_counter_wrap_is_accepted(self):
        self.assertTrue(reboot._u32_increased(0, 0xFFFFFFFF))
        self.assertFalse(reboot._u32_increased(0xFFFFFFFF, 0xFFFFFFFF))

    def test_sync_short_write_blocks_uxc1(self):
        device = FakeDevice()
        port = FakeSerial(device)
        port.write_policy = lambda data: 0 if data == b"\x00" else None
        with self.assertRaisesRegex(reboot.RebootComError, "not retrying"):
            run(port)
        self.assertEqual(port.writes, [b"\x00"])
        self.assertEqual(device.reboot_packets, [])

    def test_uxc1_short_write_is_not_retried(self):
        device = FakeDevice()
        port = FakeSerial(device)
        port.write_policy = lambda data: 0 if data.startswith(b"UXC1") else None
        with self.assertRaisesRegex(reboot.RebootComError, "not retrying"):
            run(port)
        self.assertEqual(len(port.writes), 2)
        self.assertEqual(port.writes[0], b"\x00")
        self.assertTrue(port.writes[1].startswith(b"UXC1"))
        self.assertEqual(device.reboot_packets, [])

    def test_wrong_or_stale_ack_never_succeeds(self):
        for behavior in ("wrong_request", "wrong_op", "old_boot", "none"):
            with self.subTest(behavior=behavior):
                device = FakeDevice()
                device.ack_behavior = behavior
                port = FakeSerial(device)
                with self.assertRaises(reboot.RebootComError):
                    run(port, ack_timeout=0.04)
                self.assertEqual(len(port.writes), 2)
                self.assertEqual(port.writes[0], b"\x00")
                self.assertTrue(port.writes[1].startswith(b"UXC1"))
                self.assertEqual(device.reboot_packets, [port.writes[1]])

    def test_ack_split_across_records_and_reads_is_reassembled(self):
        class SplitAckDevice(FakeDevice):
            def emit_ack(self, request, op="reboot.android", *, boot_id=None):
                payload = f"CB USB: ack req={request} op={op}\n".encode("ascii")
                for index in range(0, len(payload), 5):
                    self.sequence += 1
                    self.raw.extend(pack_usb_frame({
                        "type": 1, "flags": 1, "boot_id": self.boot_id,
                        "sequence": self.sequence, "dropped_bytes": 0,
                        "payload": payload[index:index + 5],
                    }))

        device = SplitAckDevice()
        port = FakeSerial(device, chunks=(1, 2, 9, 2048))
        result = run(port, request=0x41424344)
        self.assertEqual(result["request"], 0x41424344)
        self.assertEqual(len(port.writes), 2)


if __name__ == "__main__":
    unittest.main()
