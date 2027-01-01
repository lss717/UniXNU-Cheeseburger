// SPDX-License-Identifier: BSD-2-Clause
// R2.103 shared non-blocking mailbox lock used by the USB log producer.
#pragma once

#include <stdint.h>

struct CheeseburgerUsbLogLock {
    volatile uint32_t state;
};

static inline int
CheeseburgerUsbLogLockTry(struct CheeseburgerUsbLogLock *lock)
{
    return __atomic_exchange_n(&lock->state, 1u, __ATOMIC_ACQUIRE) == 0u;
}

static inline void
CheeseburgerUsbLogLockRelease(struct CheeseburgerUsbLogLock *lock)
{
    __atomic_store_n(&lock->state, 0u, __ATOMIC_RELEASE);
}