# CheeseburgerUsb

OnePlus 5 MSM8998 USB bring-up component.

## A0 scope

`CheeseburgerUsb` binds the `/arm-io/dwc3` platform node exported by the board
DTS.  It maps the DWC3 core and QSCRATCH windows only after confirming that the
firmware handoff left the USB30 GDSC, required GCC clocks and resets, and the
QUSB2 PHY initialized.  It then waits a bounded 20 ms for a valid Synopsys
`0x5533xxxx` GSNPSID and samples HWPARAMS, role, DSTS, QSCRATCH VBUS override
state and the UniXNULog policy node.

A0 is read-only: it never writes the controller, attaches an IRQ, submits a
transfer, changes GCC or PMIC state, or exposes CDC.  Failure records the
first unmet precondition and unwinds this service while the rest of XNU
continues booting.  A later stage can build on the same single controller
ownership path.

`/chosen/unixnu-log` is interpreted independently of Apple USB.  CDC is
requested only by the exact little-endian pair `debug=1, sinks=2`; absent or
malformed values leave it disabled.

## Evidence

Compile with `scripts/build-arm-driver.py CheeseburgerUsb` after kernel
preparation.  The on-screen `U1` page reports stage, first error, GSNPSID,
GCC check mask, QUSB2 status, powerdown, role, VBUS, link state, IRQ count and
policy state.  Hardware transfer, enumeration and Apple Mux are not claimed by
A0.
