# Cheeseburger Bluetooth B0/B1 host core

This directory is an offline host-test core for the WCN3990 Bluetooth path. It
is not registered as a device component and does not run on the phone.

The fixed Linux references are:

- LineageOS 18.1 `9932c9e3` `drivers/bluetooth/hci_qca.c` and `btqca.c` for the
  QCA IBS one-byte protocol, the WCN3990 startup ordering and standard HCI
  definitions;
- mainline `drivers/bluetooth/hci_qca.c`, `btqca.c` and OnePlus 5 common DTS for
  the WCN3990 power-pulse and S4 reference needed to identify the PVT1 S3/S4
  discrepancy.

The files are intentionally split:

- `uartdm_backend.h` is the UARTDM abstraction. It exposes CTS, bounded write,
  flow-control enable/disable and TX flush. B4 may bind a real UARTDM driver to
  it; B1 uses a fake backend and never touches BLSP1 UART3/BAM.
- `hci_h4.h` is the bounded H4 framer. It handles command, ACL, SCO, event and
  ISO headers, splits and coalescing. An oversized frame latches an error until
  reset, preventing accidental resynchronization inside bad payload.
- `hci_version.h` reads standard HCI Read Local Version (`0x1001`) and matches
  Command Complete `0x0e` by opcode. It records asynchronous events and wrong
  opcodes without completing the request, enforces CTS/response timeouts and
  rejects a stale callback generation after reconnect. `hci_version_is_supported`
  is a fail-closed policy gate for board-selected version ranges; the test
  vector is a protocol fixture, not a claim about a measured controller.
- `hci_ibs.h` models QCA in-band-sleep `WAKE_IND(0xfd)`, `WAKE_ACK(0xfc)` and
  `SLEEP_IND(0xfe)` as raw bytes outside H4. Missing wake ACK retransmits at a
  fixed interval and fails after a bounded retry count (a host safety limit, not
  a vendor timeout claim).
- `wcn_bt_power.h` models a shared WCN power vote and a reverse-order resource
  release stack. It makes no regulator or RPM calls.

`tests/hci_version.c` covers:

- H4 byte-wise fragmentation, coalesced event/response packets, zero-length
  event completion, invalid packet type and oversized ACL latch;
- independent fixed bytes for Read Local Version command and response;
- asynchronous event and wrong-opcode filtering before matching completion;
- CTS timeout, partial write, response timeout and version-unknown rejection;
- disconnect/restart stale callback rejection;
- IBS lost ACK retransmit/bounded timeout and controller WAKE_IND acknowledgement;
- Wi-Fi shared vote surviving BT release, and reverse-order rollback with a
  release error that must not leak older resources.

Compile and run locally with C11 warnings as errors:

```sh
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/hci_version.c -o /tmp/hci_version
/tmp/hci_version
```

The host tests do not establish WCN3990 UART pins, power, firmware, IBS on real
wire, or any device result. B0 resource evidence and the B2/B3 boundary are in
the project Bluetooth plan and `PROGRESS.md`.