// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef CHEESEBURGER_UFS_H
#define CHEESEBURGER_UFS_H

#include <stdint.h>

struct CheeseburgerUfsWindow {
    uint64_t base;
    uint64_t bytes;
};

extern "C" {
/* Published only after the matching platform-device window has been mapped. */
bool cheeseburger_ufs_controller_window(CheeseburgerUfsWindow *window);
bool cheeseburger_ufs_phy_window(CheeseburgerUfsWindow *window);

/* Challenge/response diagnostic state. transport_failure is zero only after a
 * NOP, exact challenge validation, one bounded response write and an internal
 * READ(10) comparison; values 1..12 identify the first failed stage. The marker
 * is confined to the measured userdata_ios tail block. */
extern volatile uint32_t cheeseburger_ufs_transport_attempts;
extern volatile uint32_t cheeseburger_ufs_link_ready;
extern volatile uint32_t cheeseburger_ufs_nop_ready;
extern volatile uint32_t cheeseburger_ufs_marker_write;
extern volatile uint32_t cheeseburger_ufs_marker_readback;
extern volatile uint32_t cheeseburger_ufs_challenge_valid;
extern volatile uint32_t cheeseburger_ufs_response_stage;
extern volatile uint32_t cheeseburger_ufs_transport_failure;
extern volatile uint64_t cheeseburger_ufs_marker_lba;

/* Set only after the ordinary ml_parse_cpu_topology() call returns. */
extern volatile uint32_t cheeseburger_topology_return_stage;
}

#endif
