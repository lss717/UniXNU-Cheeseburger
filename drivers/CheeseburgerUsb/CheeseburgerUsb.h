// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef CHEESEBURGER_USB_H
#define CHEESEBURGER_USB_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A0 board probe milestones.  Zero means the IOKit personality never bound. */
enum CheeseburgerUsbStage {
    kCheeseburgerUsbStageIdle = 0,
    kCheeseburgerUsbStageMapped = 1,
    kCheeseburgerUsbStageGccReady = 2,
    kCheeseburgerUsbStageQusbReady = 3,
    kCheeseburgerUsbStageIdValid = 4,
    kCheeseburgerUsbStageSampled = 5,
};

/* First failed precondition, retained for the on-screen diagnostic after the
 * service locally unwinds.  The probe never writes hardware in A0. */
enum CheeseburgerUsbError {
    kCheeseburgerUsbErrorNone = 0,
    kCheeseburgerUsbErrorProviderWindow = 1,
    kCheeseburgerUsbErrorWindowGeometry = 2,
    kCheeseburgerUsbErrorMap = 3,
    kCheeseburgerUsbErrorGccMap = 4,
    kCheeseburgerUsbErrorGdscOff = 5,
    kCheeseburgerUsbErrorClockOff = 6,
    kCheeseburgerUsbErrorResetAsserted = 7,
    kCheeseburgerUsbErrorQusbNotReady = 8,
    kCheeseburgerUsbErrorIdInvalid = 9,
};

extern volatile uint32_t cheeseburger_usb_stage;
extern volatile uint32_t cheeseburger_usb_error;
extern volatile uint32_t cheeseburger_usb_id;
extern volatile uint32_t cheeseburger_usb_hwparams[8];
extern volatile uint32_t cheeseburger_usb_gcc_checks;
extern volatile uint32_t cheeseburger_usb_qusb_status;
extern volatile uint32_t cheeseburger_usb_qusb_powerdown;
extern volatile uint32_t cheeseburger_usb_qscratch_hs;
extern volatile uint32_t cheeseburger_usb_qscratch_ss;
extern volatile uint32_t cheeseburger_usb_gctl;
extern volatile uint32_t cheeseburger_usb_dcfg;
extern volatile uint32_t cheeseburger_usb_dsts;
extern volatile uint32_t cheeseburger_usb_role;
extern volatile uint32_t cheeseburger_usb_link;
extern volatile uint32_t cheeseburger_usb_vbus;
extern volatile uint32_t cheeseburger_usb_irq_count;
extern volatile uint32_t cheeseburger_usb_policy_state;
extern volatile uint32_t cheeseburger_usb_cdc_requested;

#ifdef __cplusplus
}
#endif

#endif
