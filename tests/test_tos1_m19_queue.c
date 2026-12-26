/* SPDX-License-Identifier: GPL-3.0-only */
#include "../ryzova-foundations/compact-macos-pro/m17/ryz_objc_gcd_m17.h"
#include <assert.h>
#include <stdatomic.h>

static uint64_t inherited(ryz_objc_obj_t *o, ryz_sel_t s, uint64_t x)
{
    (void)o;
    (void)s;
    return x + 1;
}

static uint64_t override(ryz_objc_obj_t *o, ryz_sel_t s, uint64_t x)
{
    (void)o;
    (void)s;
    return x + 2;
}

typedef struct {
    ryz_gcd_queue_t *q;
    ryz_objc_obj_t *o;
    ryz_sel_t sel;
    atomic_int phase;
    atomic_int calls;
} Job;

static void before(void *ctx)
{
    Job *job = ctx;
    assert(atomic_load(&job->phase) == 0);
    assert(ryz_objc_msg_send(job->o, job->sel, 40) == 42);
    atomic_fetch_add(&job->calls, 1);
}

static void after(void *ctx)
{
    Job *job = ctx;
    assert(atomic_load(&job->phase) == 2);
    atomic_fetch_add(&job->calls, 1);
}

static void exclusive(void *ctx)
{
    Job *job = ctx;
    assert(atomic_load(&job->calls) == 128);
    atomic_store(&job->phase, 1);
    assert(ryz_gcd_barrier_sync(job->q, before, ctx) == -1);
    for (int i = 0; i < 128; ++i)
        assert(ryz_gcd_async(job->q, after, ctx) == 0);
    atomic_store(&job->phase, 2);
}

int main(void)
{
    ryz_objc_class_t root = {0}, mid = {.super = &root}, leaf = {.super = &mid};
    Job job = {.sel = ryz_sel_register("render:"), .o = ryz_objc_alloc(&leaf, 0)};
    assert(job.o);
    ryz_class_add_method(&root, job.sel, inherited);
    assert(ryz_objc_msg_send(job.o, job.sel, 40) == 41);
    assert(ryz_objc_msg_send(job.o, job.sel, 40) == 41);
    ryz_class_add_method(&mid, job.sel, override);
    assert(ryz_objc_msg_send(job.o, job.sel, 40) == 42);
    assert(leaf.cache_misses == 2 && leaf.cache_hits == 1);
    for (int i = 0; i < 20; ++i) {
        job.q = ryz_gcd_create_queue(i % 2 ? 4 : 1);
        assert(job.q);
        atomic_store(&job.calls, 0);
        atomic_store(&job.phase, 0);
        for (int j = 0; j < 128; ++j)
            assert(ryz_gcd_async(job.q, before, &job) == 0);
        assert(ryz_gcd_barrier_sync(job.q, exclusive, &job) == 0);
        ryz_gcd_destroy_queue(job.q);
        assert(atomic_load(&job.calls) == 256);
    }
    ryz_objc_release(job.o);
    return 0;
}
