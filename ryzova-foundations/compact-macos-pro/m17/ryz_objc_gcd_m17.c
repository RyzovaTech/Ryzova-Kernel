/* SPDX-License-Identifier: GPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include "ryz_objc_gcd_m17.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

ryz_sel_t ryz_sel_register(const char *name) {
    uint64_t h = 14695981039346656037ULL;
    for (const char *p = name; p && *p; p++) {
        h ^= (uint64_t)(unsigned char)(*p);
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

/* Classes can live on a caller's stack. Invalidate inherited entries lazily
 * without keeping a global list of descendant pointers. Method lookup is
 * synchronized, while callbacks always run outside the registry lock. */
static pthread_mutex_t method_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t method_generation = 1;

void ryz_class_add_method(ryz_objc_class_t *cls, ryz_sel_t sel, ryz_imp_t imp) {
    if (!cls || !sel || !imp) return;
    pthread_mutex_lock(&method_lock);
    uint32_t i = 0;
    while (i < cls->method_count && cls->methods[i].sel != sel) i++;
    if (i == cls->method_count && i < RYZ_OBJC_MAX_METHODS) {
        cls->methods[i].sel = sel;
        cls->methods[i].imp = imp;
        cls->method_count++;
        method_generation++;
    }
    pthread_mutex_unlock(&method_lock);
}

ryz_objc_obj_t *ryz_objc_alloc(ryz_objc_class_t *cls, uint64_t tag) {
    if (!cls) return NULL;
    ryz_objc_obj_t *o = (ryz_objc_obj_t *)calloc(1, sizeof(*o));
    if (!o) return NULL;
    o->isa = cls;
    o->refcount = 1;
    o->tag = tag;
    return o;
}

ryz_objc_obj_t *ryz_objc_retain(ryz_objc_obj_t *obj) {
    if (!obj) return NULL;
    __atomic_add_fetch(&obj->refcount, 1, __ATOMIC_SEQ_CST);
    return obj;
}

void ryz_objc_release(ryz_objc_obj_t *obj) {
    if (!obj) return;
    if (__atomic_sub_fetch(&obj->refcount, 1, __ATOMIC_SEQ_CST) == 0) {
        if (obj->isa && obj->isa->dealloc) {
            obj->isa->dealloc(obj);
        }
        free(obj);
    }
}

static ryz_imp_t lookup_locked(ryz_objc_class_t *cls, ryz_sel_t sel) {
    if (cls->cache_generation != method_generation) {
        memset(cls->cache, 0, sizeof(cls->cache));
        cls->cache_generation = method_generation;
    }
    uint32_t slot = (uint32_t)(sel & (RYZ_OBJC_CACHE_SIZE - 1U));
    if (cls->cache[slot].sel == sel && cls->cache[slot].imp) {
        cls->cache_hits++;
        return cls->cache[slot].imp;
    }
    cls->cache_misses++;
    for (ryz_objc_class_t *cur = cls; cur; cur = cur->super) {
        for (uint32_t i = 0; i < cur->method_count; i++) {
            if (cur->methods[i].sel == sel) {
                cls->cache[slot].sel = sel;
                cls->cache[slot].imp = cur->methods[i].imp;
                return cur->methods[i].imp;
            }
        }
    }
    return 0;
}

uint64_t ryz_objc_msg_send(ryz_objc_obj_t *obj, ryz_sel_t sel, uint64_t arg) {
    if (!obj || !obj->isa || !sel) return 0;
    pthread_mutex_lock(&method_lock);
    ryz_imp_t imp = lookup_locked(obj->isa, sel);
    pthread_mutex_unlock(&method_lock);
    return imp ? imp(obj, sel, arg) : 0;
}

void ryz_cf_dict_set(ryz_cf_dict_t *d, const char *key, const char *val) {
    if (!d || !key) return;
    for (uint32_t i = 0; i < RYZ_CF_DICT_CAP; i++) {
        if (d->used[i] && strcmp(d->keys[i], key) == 0) {
            d->vals[i] = val;
            return;
        }
    }
    for (uint32_t i = 0; i < RYZ_CF_DICT_CAP; i++) {
        if (!d->used[i]) {
            d->used[i] = 1;
            d->keys[i] = key;
            d->vals[i] = val;
            return;
        }
    }
}

const char *ryz_cf_dict_get(const ryz_cf_dict_t *d, const char *key) {
    if (!d || !key) return NULL;
    for (uint32_t i = 0; i < RYZ_CF_DICT_CAP; i++) {
        if (d->used[i] && strcmp(d->keys[i], key) == 0) return d->vals[i];
    }
    return NULL;
}

typedef struct gcd_task {
    ryz_gcd_block_t  fn;
    void            *ctx;
    struct gcd_task *next;
    int barrier, done;
} gcd_task_t;

struct ryz_gcd_queue {
    pthread_mutex_t mu;
    pthread_cond_t  cv_work;
    pthread_cond_t  cv_idle;
    pthread_t      *threads;
    uint32_t        nthreads;
    gcd_task_t     *head;
    gcd_task_t     *tail;
    uint32_t        active;
    uint8_t         stop, exclusive;
};

static _Thread_local ryz_gcd_queue_t *current_queue;

static void *gcd_worker(void *arg) {
    ryz_gcd_queue_t *q = (ryz_gcd_queue_t *)arg;
    current_queue = q;
    for (;;) {
        pthread_mutex_lock(&q->mu);
        while (!q->stop && (!q->head || q->exclusive ||
                            (q->head->barrier && q->active))) {
            pthread_cond_wait(&q->cv_work, &q->mu);
        }
        if (q->stop && !q->head) {
            pthread_mutex_unlock(&q->mu);
            return NULL;
        }
        gcd_task_t *t = q->head;
        q->head = t->next;
        if (!q->head) q->tail = NULL;
        q->active++;
        q->exclusive = t->barrier;
        pthread_mutex_unlock(&q->mu);

        t->fn(t->ctx);

        pthread_mutex_lock(&q->mu);
        q->active--;
        if (t->barrier) {
            q->exclusive = 0;
            t->done = 1;
            pthread_cond_broadcast(&q->cv_idle);
        } else {
            free(t);
        }
        if (!q->active && q->head) pthread_cond_broadcast(&q->cv_work);
        if (!q->head && q->active == 0) {
            pthread_cond_broadcast(&q->cv_idle);
        }
        pthread_mutex_unlock(&q->mu);
    }
}

ryz_gcd_queue_t *ryz_gcd_create_queue(uint32_t worker_count) {
    if (worker_count == 0) return NULL;
    ryz_gcd_queue_t *q = (ryz_gcd_queue_t *)calloc(1, sizeof(*q));
    if (!q) return NULL;
    if (pthread_mutex_init(&q->mu, NULL)) goto fail;
    if (pthread_cond_init(&q->cv_work, NULL)) goto fail_mutex;
    if (pthread_cond_init(&q->cv_idle, NULL)) goto fail_work;
    q->threads = (pthread_t *)calloc(worker_count, sizeof(pthread_t));
    if (!q->threads) {
        pthread_cond_destroy(&q->cv_idle);
        goto fail_work;
    }
    q->nthreads = worker_count;
    for (uint32_t i = 0; i < worker_count; i++) {
        if (pthread_create(&q->threads[i], NULL, gcd_worker, q) != 0) {
            q->nthreads = i;
            ryz_gcd_destroy_queue(q);
            return NULL;
        }
    }
    return q;

fail_work:
    pthread_cond_destroy(&q->cv_work);
fail_mutex:
    pthread_mutex_destroy(&q->mu);
fail:
    free(q);
    return NULL;
}

void ryz_gcd_destroy_queue(ryz_gcd_queue_t *q) {
    if (!q) return;
    ryz_gcd_wait_idle(q);
    pthread_mutex_lock(&q->mu);
    q->stop = 1;
    pthread_cond_broadcast(&q->cv_work);
    pthread_mutex_unlock(&q->mu);
    for (uint32_t i = 0; i < q->nthreads; i++) {
        pthread_join(q->threads[i], NULL);
    }
    free(q->threads);
    pthread_cond_destroy(&q->cv_idle);
    pthread_cond_destroy(&q->cv_work);
    pthread_mutex_destroy(&q->mu);
    free(q);
}

static void enqueue_locked(ryz_gcd_queue_t *q, gcd_task_t *t) {
    if (q->tail) q->tail->next = t;
    else q->head = t;
    q->tail = t;
    pthread_cond_signal(&q->cv_work);
}

int ryz_gcd_async(ryz_gcd_queue_t *q, ryz_gcd_block_t fn, void *ctx) {
    if (!q || !fn) return -1;
    gcd_task_t *t = calloc(1, sizeof(*t));
    if (!t) return -1;
    t->fn = fn;
    t->ctx = ctx;
    pthread_mutex_lock(&q->mu);
    enqueue_locked(q, t);
    pthread_mutex_unlock(&q->mu);
    return 0;
}

void ryz_gcd_wait_idle(ryz_gcd_queue_t *q) {
    if (!q) return;
    pthread_mutex_lock(&q->mu);
    while (q->head || q->active > 0) {
        pthread_cond_wait(&q->cv_idle, &q->mu);
    }
    pthread_mutex_unlock(&q->mu);
}

int ryz_gcd_barrier_sync(ryz_gcd_queue_t *q, ryz_gcd_block_t fn, void *ctx) {
    if (!q || !fn || current_queue == q) return -1;
    /* The waiting caller owns this task until the worker publishes done. */
    gcd_task_t barrier = {.fn = fn, .ctx = ctx, .barrier = 1};
    pthread_mutex_lock(&q->mu);
    enqueue_locked(q, &barrier);
    while (!barrier.done) pthread_cond_wait(&q->cv_idle, &q->mu);
    pthread_mutex_unlock(&q->mu);
    return 0;
}
