/* SPDX-License-Identifier: GPL-3.0-only */
/* Private to the paged runtime. Guest addresses and host metadata never alias. */
#define M25Global (M24Global+1024)
#define M25Main (M25Global+48)
#define M25Concurrent (M25Global+64)
#define M25TimerType (M25Global+80)
#define M25Handle UINT64_C(0x7e0000000000)
enum {
    M25Objects=64, M25Jobs=64, M25Depth=12, M25Budget=4096,
    M25Copies=64, M25Bytes=512, M25Label=128,
    M25Storage=M25Copies*M25Bytes+M25Objects*M25Label,
    M25Queue=1, M25Group, M25Semaphore, M25Timer,
    M25Sync, M25Once, M25MainLoop, M25AppKit
};
static const char *m25_globals[]={
    "__NSConcreteStackBlock","__NSConcreteGlobalBlock","__NSConcreteMallocBlock",
    "__dispatch_main_q","__dispatch_queue_attr_concurrent","__dispatch_source_type_timer"
};
static const char *m25_names[]={
    "__Block_copy","__Block_release","_dispatch_queue_create","_dispatch_queue_get_label",
    "_dispatch_get_global_queue","_dispatch_get_main_queue","_dispatch_main",
    "_dispatch_async","_dispatch_async_f","_dispatch_sync","_dispatch_sync_f",
    "_dispatch_barrier_async","_dispatch_barrier_async_f",
    "_dispatch_barrier_sync","_dispatch_barrier_sync_f",
    "_dispatch_once","_dispatch_once_f","_dispatch_apply","_dispatch_apply_f",
    "_dispatch_after","_dispatch_after_f","_dispatch_time",
    "_dispatch_group_create","_dispatch_group_enter","_dispatch_group_leave",
    "_dispatch_group_async","_dispatch_group_async_f","_dispatch_group_notify",
    "_dispatch_group_notify_f","_dispatch_group_wait",
    "_dispatch_semaphore_create","_dispatch_semaphore_signal","_dispatch_semaphore_wait",
    "_dispatch_suspend","_dispatch_resume","_dispatch_activate","_dispatch_retain",
    "_dispatch_release","_dispatch_set_context","_dispatch_get_context",
    "_dispatch_source_create","_dispatch_source_set_timer","_dispatch_source_get_data",
    "_dispatch_source_set_event_handler","_dispatch_source_set_event_handler_f",
    "_dispatch_source_set_cancel_handler","_dispatch_source_set_cancel_handler_f",
    "_dispatch_source_cancel","_dispatch_source_testcancel"
};
typedef struct Mac25 Mac25;
typedef struct M25Object M25Object;
typedef struct M25Work M25Work;
typedef struct M25Frame M25Frame;
typedef struct M25Call M25Call;
struct M25Call {
    uint64_t pc, arg;
    unsigned block;
};
struct M25Object {
    unsigned kind, refs, paused, busy, cancelled, concurrent, barrier;
    uint64_t count, context, due, interval, label;
    M25Object *queue;
    M25Call event, cancel;
};
struct M25Work {
    M25Object *queue, *group, *notify, *timer;
    M25Call call;
    uint64_t due;
    unsigned ticket, barrier;
    M25Frame *owner;
    uint64_t iterations;
};
struct M25Frame {
    uint64_t sp, link, deadline, once, index;
    unsigned kind, done;
    M25Object *wait;
    M25Work job;
};
struct Mac25 {
    uint64_t base, now;
    unsigned used, serial, queued, high, depth, deepest, invoked, completed;
    unsigned copies, held, refs[M25Copies], timeouts, fired, cancelled;
    M25Object objects[M25Objects];
    M25Work jobs[M25Jobs];
    M25Frame frames[M25Depth];
};
