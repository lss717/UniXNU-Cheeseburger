// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef CHEESEBURGER_UFS_H
#define CHEESEBURGER_UFS_H

#include <stdint.h>

struct CheeseburgerUfsWindow {
    uint64_t base;
    uint64_t bytes;
};

extern "C" {
/* Published only after the matching platform-device window has been mapped.
 * These interfaces expose discovery state; they do not claim that the UFS
 * link, doorbells, command queues or storage media are usable. */
bool cheeseburger_ufs_controller_window(CheeseburgerUfsWindow *window);
bool cheeseburger_ufs_phy_window(CheeseburgerUfsWindow *window);
}

#endif
