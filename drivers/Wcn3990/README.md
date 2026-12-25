# Cheeseburger Wi-Fi offline bring-up

Run python scripts/cheeseburger_wifi_audit.py <vendor-kernel.dtb> <stock-OTA.zip> <run-directory>
with fdt and pyfatfs installed. The run must contain payload-kernel.macho and payload-adt.bin.
Only the known PVT1 reference tree and XML prelink format are supported.

## W0 inventory (b77f0832)

- Hardware reference: SMEM at 0x86000000 (2 MiB), MPSS GLINK SPI 452, mask 0x8000.
  IPCRTR uses fragmented data, link 1, transport version 1. ICNSS SPI indices
  413–418 and 420–425 are not contiguous. These are reference values, not live mappings.
- Firmware in stock NON-HLOS: MBA.MBN, MODEM.MDT and WLANMDSP.MBN.
  Board data, calibration source, physical carveouts and live ownership remain unverified.
- System: 40 unique prelink IDs, no standalone IO80211Family, AppleBCMWLANCore
  or IONetworkingFamily entries. IO80211APIUserClient strings alone do not prove service
  registration. Verify built-ins, wifid and matching at runtime before selecting a bridge.
- No icnss/glink/smem/wlfw/wlan/wifi string hits in this ADT. Check actual reserved
  ranges and IPC ownership before mapping anything.

## W1 offline

Compile tests/discovery.c as C11 and run it. Supply only reassembled QRTR control
messages to wlfw_observe after verifying the transport format. Initialize one zeroed
peer per remote and instance. Clear it on remote restart or channel loss.
No hardware transport, firmware readiness or network interface is provided here.
Next check the MPSS SMEM layout and actual IPCRTR wire format before attaching a reader.
