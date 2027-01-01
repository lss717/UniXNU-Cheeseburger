#pragma once
#include "r280_state.h"
typedef void *thread_t;
typedef int wait_result_t;
typedef void (*thread_continue_t)(void *, wait_result_t);
#define KERN_SUCCESS 0
inline thread_t current_thread() { return nullptr; }
inline void thread_terminate(thread_t thread) {
    (void)thread;
    r280_host::thread_terminate_calls()++;
}
inline wait_result_t kernel_thread_start(thread_continue_t start,
                                         void *argument,
                                         thread_t *thread) {
    r280_host::thread_start_calls()++;
    if (thread != nullptr) *thread = nullptr;
    if (start != nullptr) start(argument, 0);
    return KERN_SUCCESS;
}
inline void thread_deallocate(thread_t thread) { (void)thread; }
