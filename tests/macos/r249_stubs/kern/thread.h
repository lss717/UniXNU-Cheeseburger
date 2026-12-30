#pragma once
typedef void *thread_t;
typedef int wait_result_t;
typedef void (*thread_continue_t)(void *, wait_result_t);

#define KERN_SUCCESS 0
inline thread_t current_thread() { return nullptr; }
inline void thread_terminate(thread_t thread) { (void)thread; }
inline wait_result_t kernel_thread_start(thread_continue_t start,
                                         void *argument,
                                         thread_t *thread) {
    (void)start; (void)argument;
    if (thread != nullptr) { *thread = nullptr; }
    return 1;
}
inline void thread_deallocate(thread_t thread) { (void)thread; }
