# Agent instructions

Maintain only the OnePlus 5 MSM8998 USB bring-up path in this component.

- Keep A0 read-only until power, clock, reset and QUSB2 ownership are known.
- Never write GCC, QUSB2/QSCRATCH or DWC3 from a probe stage.
- Do not attach an IRQ or submit a transfer before a valid `0x5533xxxx` ID.
- Keep Apple USB independent of the `[logging]` CDC policy.
- Validate changes with `scripts/build-arm-driver.py CheeseburgerUsb` and the
  host policy tests before packaging a boot image.
