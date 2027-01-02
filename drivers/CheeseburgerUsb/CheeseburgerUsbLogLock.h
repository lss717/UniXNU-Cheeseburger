// SPDX-License-Identifier: BSD-2-Clause
// R2.103/R2.108 shared non-blocking mailbox lock used by the USB log producer.
//
// The single state word distinguishes an idle lock, a writer-held lock and a
// drainer-held lock.  A failed acquisition reports the exact old value returned
// by the compare-exchange, so a caller never needs a second racy read to
// classify who held the lock.
#pragma once

#include <stdint.h>

#define CHEESEBURGER_USB_LOG_LOCK_IDLE     0u
#define CHEESEBURGER_USB_LOG_LOCK_WRITER   1u
#define CHEESEBURGER_USB_LOG_LOCK_DRAINER  2u

#define CHEESEBURGER_USB_LOG_LOCK_HELD_WRITER   0u
#define CHEESEBURGER_USB_LOG_LOCK_HELD_DRAINER  1u
#define CHEESEBURGER_USB_LOG_LOCK_HELD_UNKNOWN  2u

struct CheeseburgerUsbLogLock {
    volatile uint32_t state;
};

static inline int
CheeseburgerUsbLogLockTryRole(struct CheeseburgerUsbLogLock *lock,
                              uint32_t role, uint32_t *observed)
{
    uint32_t expected = CHEESEBURGER_USB_LOG_LOCK_IDLE;
    if (lock == 0 ||
        (role != CHEESEBURGER_USB_LOG_LOCK_WRITER &&
         role != CHEESEBURGER_USB_LOG_LOCK_DRAINER)) {
        if (observed != 0) {
            *observed = lock == 0 ? CHEESEBURGER_USB_LOG_LOCK_IDLE
                                  : __atomic_load_n(&lock->state, __ATOMIC_RELAXED);
        }
        return 0;
    }
    if (__atomic_compare_exchange_n(&lock->state, &expected, role, 0,
                                    __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (observed != 0) {
            *observed = CHEESEBURGER_USB_LOG_LOCK_IDLE;
        }
        return 1;
    }
    if (observed != 0) {
        *observed = expected;
    }
    return 0;
}

static inline int
CheeseburgerUsbLogLockReleaseRole(struct CheeseburgerUsbLogLock *lock,
                                  uint32_t role)
{
    uint32_t expected = role;
    if (lock == 0 ||
        (role != CHEESEBURGER_USB_LOG_LOCK_WRITER &&
         role != CHEESEBURGER_USB_LOG_LOCK_DRAINER)) {
        return 0;
    }
    return __atomic_compare_exchange_n(&lock->state, &expected,
                                       CHEESEBURGER_USB_LOG_LOCK_IDLE, 0,
                                       __ATOMIC_RELEASE, __ATOMIC_RELAXED) ? 1 : 0;
}

static inline uint32_t
CheeseburgerUsbLogLockHeldClass(uint32_t observed)
{
    if (observed == CHEESEBURGER_USB_LOG_LOCK_WRITER) {
        return CHEESEBURGER_USB_LOG_LOCK_HELD_WRITER;
    }
    if (observed == CHEESEBURGER_USB_LOG_LOCK_DRAINER) {
        return CHEESEBURGER_USB_LOG_LOCK_HELD_DRAINER;
    }
    return CHEESEBURGER_USB_LOG_LOCK_HELD_UNKNOWN;
}

/* Legacy single-role wrappers remain writer-only and non-destructive when the
   state word is held by another role or contains an unknown value. */
static inline int
CheeseburgerUsbLogLockTry(struct CheeseburgerUsbLogLock *lock)
{
    return CheeseburgerUsbLogLockTryRole(
        lock, CHEESEBURGER_USB_LOG_LOCK_WRITER, 0);
}

static inline void
CheeseburgerUsbLogLockRelease(struct CheeseburgerUsbLogLock *lock)
{
    (void)CheeseburgerUsbLogLockReleaseRole(
        lock, CHEESEBURGER_USB_LOG_LOCK_WRITER);
}
