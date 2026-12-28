# Cheeseburger Bluetooth B0/B1/B2 host core

This directory is an offline host-test core for the WCN3990 Bluetooth path. It
is not registered as a device component and does not run on the phone.

The fixed references are:

- LineageOS 18.1 `9932c9e3` `drivers/bluetooth/bluetooth-power.c`,
  `drivers/pinctrl/qcom/pinctrl-msm8998.c` and `pinctrl-msm.c` for the vendor
  power order, TLMM tile/bit layout and register side effects;
- the offline BTFM 200908/201203 containers (`CRBTFW*.TLV` / `CRNV*.BIN`) for
  product/rom_build/patch_version values and file names;
- mainline `drivers/bluetooth/btqca.c` / `hci_qca.c` (local reference copies in
  `img/b0-bt-analysis/`) for the WCN3990 vendor version event and
  `qca_btsoc_version`/`qca_uart_setup()` mapping.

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
  rejects a stale callback generation after reconnect. This alone cannot pick a
  QCA patch.
- `hci_qca_version.h` sends the WCN3990 vendor EDL version request
  (`0xFC00/0x19`, H4 `01 00 fc 01 19`) and parses the vendor event `0xFF`
  (`cresp=0x00`, `rtype=0x02`, 14-byte parameter block): le32 product_id,
  le16 patch_ver, le16 rom_ver, le32 soc_id. It derives the WCN3990 firmware
  suffix with the mainline formula
  `((rom_ver & 0x0f00) >> 4) | (rom_ver & 0x0f)` (`0x0201 -> 21`) and
  selects from an explicit `qca_bt_firmware_binding` table. Unknown, zeroed,
  ambiguous or misnamed entries are rejected; there is no "largest suffix"
  fallback. It can also parse a patch TLV header and cross-check product_id,
  rom_build and patch_version against the selected binding.
- `hci_ibs.h` models QCA in-band-sleep `WAKE_IND(0xfd)`, `WAKE_ACK(0xfc)` and
  `SLEEP_IND(0xfe)` as raw bytes outside H4. Missing wake ACK retransmits at a
  fixed interval and fails after a bounded retry count (a host safety limit, not
  a vendor timeout claim).
- `wcn_bt_power.h` models a shared WCN power vote and a reverse-order resource
  release stack. It makes no regulator or RPM calls. The gate distinguishes
  definite failure from an unknown (timeout/lost-ACK) outcome; the last holder
  is cleared only after `set_power(0)` succeeds, and `contains-unknown` states
  refuse new holders until `wcn_power_recover_off()` proves the baseline. The
  resource stack keeps a failed/unknown item and its still-held dependency
  component (it never clears `acquired` on a failed release), keeps releasing
  independent components in reverse order, refuses new acquisitions until a
  retry drains everything, and reports released/failed/unknown/held/skipped
  masks.
- `bt_b2_tlmm.h` is the B2 read-only TLMM snapshot model for GPIO45-48
  (BLSP1 UART3). `pinctrl-msm8998.c` puts GPIO45-48 on the EAST tile
  (`0x900000`), `0x1000` stride, ctl at +0 and io at +4, so the window is
  `0x03d2d000..0x03d30008` (the working touch driver uses the same formula
  for GPIO87). `pinctrl-msm.c` maps the block without a clock gate and reads
  ctl/io with plain `readl` (no read side effects; interrupt status is
  write-acknowledged). Only the eight ctl/io words are whitelisted; no
  interrupt, UART/BAM, GCC or PMIC register is reachable.

`tests/hci_version.c` covers H4 framing, standard Read Local Version, CTS and
response timeout, stale callback, IBS lost ACK, and the power/rollback state
machine: last-vote failure keeps the ticket, unknown (lost ACK) keeps the
ticket and blocks new holders, duplicate acquire/release, partial failure with
dependent retained and independent cleanup, retry, and the Wi-Fi shared ticket.

`tests/qca_version.c` covers the exact vendor command bytes, byte-wise vendor
event reassembly, async/wrong-response filtering and fail-closed on bad
length/status/zero ids, CTS/response timeout and stale generation, TLV patch
header parsing and binding cross-check, and exact version selection from the
three offline CR pairs (11/20/21) with rejection of unknown, ambiguous and
misnamed entries.

`tests/bt_b2_tlmm.c` covers the GPIO45-48 EAST geometry, the 8-address
whitelist with neighbouring/touch/WEST windows refused, register field decode
and the PVT1 `blsp1_uart3_on` / sleep words.

Compile and run locally with C11 warnings as errors:

```sh
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/hci_version.c -o /tmp/hci_version
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/qca_version.c -o /tmp/qca_version
zig cc -std=c11 -Wall -Wextra -Werror drivers/Bluetooth/tests/bt_b2_tlmm.c -o /tmp/bt_b2_tlmm
/tmp/hci_version && /tmp/qca_version && /tmp/bt_b2_tlmm
```

The host tests do not establish WCN3990 UART pins, power, firmware, IBS on a
real wire, a measured controller version or any device result. B0 resource
evidence and the B2/B3 boundary are in the project Bluetooth plan and
`PROGRESS.md`.
