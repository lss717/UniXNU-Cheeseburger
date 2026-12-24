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
    kCheeseburgerUsbStageProviderReady = 6,
    kCheeseburgerUsbStageDeviceStart = 10,
    kCheeseburgerUsbStageDeviceOpened = 11,
    kCheeseburgerUsbStageDeviceCore = 12,
    kCheeseburgerUsbStageDeviceDma = 13,
    kCheeseburgerUsbStageDeviceQueues = 14,
    kCheeseburgerUsbStageDeviceFamily = 15,
    kCheeseburgerUsbStageDeviceReady = 16,
    kCheeseburgerUsbStageBusEntered = 17,
    kCheeseburgerUsbStageBusOnline = 18,
    kCheeseburgerUsbStageBusOffline = 19,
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
    kCheeseburgerUsbErrorDeviceNoProvider = 20,
    kCheeseburgerUsbErrorDeviceOpen = 21,
    kCheeseburgerUsbErrorDeviceCore = 22,
    kCheeseburgerUsbErrorDeviceDma = 23,
    kCheeseburgerUsbErrorDeviceQueues = 24,
    kCheeseburgerUsbErrorDeviceFamily = 25,
    kCheeseburgerUsbErrorBusOnline = 26,
    kCheeseburgerUsbErrorDmaPool = 27,
    kCheeseburgerUsbErrorDeviceFamilyLoad = 28,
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
extern volatile uint32_t cheeseburger_usb_bus_status;
/* Live DWC3/QSCRATCH/QUSB2 snapshot refreshed by QcomUSBDevice.
 * [0] GCTL [1] GUSB2PHYCFG [2] DCFG [3] DCTL [4] DSTS [5] DALEPENA
 * [6] GEVNTADRLO0 [7] GEVNTSIZ0 [8] GEVNTCOUNT0 [9] DEVTEN
 * [10] QSCRATCH HS_PHY_CTRL [11] QSCRATCH GENERAL_CFG
 * [12] QUSB2 PLL_STATUS(0x1a0) [13] PORT_TUNE1(0x23c)
 * [14] PORT_TUNE2(0x240) [15] PLL_ANALOG_CONTROLS_TWO(0x004) */
extern volatile uint32_t cheeseburger_usb_bus_regs[16];
extern volatile uint32_t cheeseburger_usb_poll_count;
extern volatile uint32_t cheeseburger_usb_event_count;
extern volatile uint32_t cheeseburger_usb_last_event;
extern volatile uint32_t cheeseburger_usb_fault_code;
extern volatile uint32_t cheeseburger_usb_ctl_diag[12];
/* Bounded AppleUSBMux data-path counters for the debug-only U1 page.
 * [0] createPipeGated calls [1] create failures [2] activateEndpoint calls
 * [3] activate failures [4] non-control ioGated calls [5] bulk submissions
 * [6] bulk completions [7] last completion: ep | result<<8 | bytes_lo16<<16 */
extern volatile uint32_t cheeseburger_usb_mux_diag[8];
/* Per-endpoint mux submission diagnostics.  Index by physical endpoint. */
extern volatile uint32_t cheeseburger_usb_mux_ep_submit[4];
extern volatile uint32_t cheeseburger_usb_mux_ep_fail[4];
extern volatile uint32_t cheeseburger_usb_mux_ep_complete[4];
extern volatile uint32_t cheeseburger_usb_mux_ep_last_status[4];
/* Last bulk data packet words for the debug-only U1 page.
 * [0..5] last OUT, [6..11] last IN, big-endian byte order. */
extern volatile uint32_t cheeseburger_usb_mux_pkt[16];
/* First printable payload received from the mux on bulk IN, such as an
 * AppleUSBDeviceMux RST diagnostic message.  Debug-only; bounded. */
extern volatile char cheeseburger_usb_mux_peer_text[96];
extern volatile uint32_t cheeseburger_usb_mux_peer_ready;
/* Debug-only: enable AppleUSBDeviceMux runtime DebugLevel as soon as the
 * prelinked mux service matches.  No effect unless /chosen/unixnu-log selects
 * debug logging without requesting CDC. */
extern void cheeseburger_usb_arm_mux_debug(void);
/* Private CDC transport counters retained for the STATUS frame.
 * [0] control calls [1] control handled [2] RX submit [3] RX complete
 * [4] RX abort [5] TX submit [6] TX complete [7] TX abort
 * [8] notification submit [9] notification complete [10] notification abort
 * [11] operation errors [12] port state [13] pending TX [14] RX bytes
 * [15] TX bytes */
extern volatile uint32_t cheeseburger_usb_console_diag[16];
/* Exact port-state value for the session whose first TX frame completed.
 * It is cleared when DTR changes, so a disconnected or newly opened host
 * cannot satisfy the diagnostic COM-ready check with stale counters. */
extern volatile uint32_t cheeseburger_usb_console_tx_ready;

#ifdef __cplusplus
}
#endif

#endif
