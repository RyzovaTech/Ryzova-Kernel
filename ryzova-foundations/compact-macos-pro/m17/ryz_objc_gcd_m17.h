/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZ_OBJC_GCD_M17_H
#define RYZ_OBJC_GCD_M17_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Clean-room Objective-C runtime subset */
#define RYZ_OBJC_CACHE_SIZE 64U
#define RYZ_OBJC_MAX_METHODS 16U

typedef struct ryz_objc_obj ryz_objc_obj_t;
typedef uint64_t ryz_sel_t;
typedef uint64_t (*ryz_imp_t)(ryz_objc_obj_t *self, ryz_sel_t sel, uint64_t arg);
typedef void (*ryz_dealloc_t)(ryz_objc_obj_t *self);

typedef struct ryz_objc_method {
    ryz_sel_t sel;
    ryz_imp_t imp;
} ryz_objc_method_t;

typedef struct ryz_objc_cache_entry {
    ryz_sel_t sel;
    ryz_imp_t imp;
} ryz_objc_cache_entry_t;

typedef struct ryz_objc_class {
    const char             *name;
    struct ryz_objc_class  *super;
    ryz_dealloc_t           dealloc;
    uint32_t                method_count;
    ryz_objc_method_t       methods[RYZ_OBJC_MAX_METHODS];
    ryz_objc_cache_entry_t  cache[RYZ_OBJC_CACHE_SIZE];
    uint64_t                cache_generation;
    uint64_t                cache_hits;
    uint64_t                cache_misses;
} ryz_objc_class_t;

struct ryz_objc_obj {
    ryz_objc_class_t *isa;
    int32_t           refcount;
    uint64_t          tag;
};

ryz_sel_t       ryz_sel_register(const char *name);
void            ryz_class_add_method(ryz_objc_class_t *cls, ryz_sel_t sel, ryz_imp_t imp);
ryz_objc_obj_t *ryz_objc_alloc(ryz_objc_class_t *cls, uint64_t tag);
ryz_objc_obj_t *ryz_objc_retain(ryz_objc_obj_t *obj);
void            ryz_objc_release(ryz_objc_obj_t *obj);
uint64_t        ryz_objc_msg_send(ryz_objc_obj_t *obj, ryz_sel_t sel, uint64_t arg);

/* Minimal CoreFoundation dictionary (clip metadata) */
#define RYZ_CF_DICT_CAP 32U
typedef struct ryz_cf_dict {
    const char *keys[RYZ_CF_DICT_CAP];
    const char *vals[RYZ_CF_DICT_CAP];
    uint8_t     used[RYZ_CF_DICT_CAP];
} ryz_cf_dict_t;

void        ryz_cf_dict_set(ryz_cf_dict_t *d, const char *key, const char *val);
const char *ryz_cf_dict_get(const ryz_cf_dict_t *d, const char *key);

/* General Multi-Queue GCD Dispatcher (serial FIFO + concurrent pool + barrier) */
typedef void (*ryz_gcd_block_t)(void *ctx);
typedef struct ryz_gcd_queue ryz_gcd_queue_t;

ryz_gcd_queue_t *ryz_gcd_create_queue(uint32_t worker_count); /* 1 => serial FIFO */
/* Stop external submitters before destruction. Never wait or destroy from a queue worker. */
void             ryz_gcd_destroy_queue(ryz_gcd_queue_t *q);
int              ryz_gcd_async(ryz_gcd_queue_t *q, ryz_gcd_block_t fn, void *ctx);
int              ryz_gcd_barrier_sync(ryz_gcd_queue_t *q, ryz_gcd_block_t fn, void *ctx);
void             ryz_gcd_wait_idle(ryz_gcd_queue_t *q);

#ifdef __cplusplus
}
#endif

#endif /* RYZ_OBJC_GCD_M17_H */
