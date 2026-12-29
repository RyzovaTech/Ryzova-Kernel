/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZ_COMPACT_PROCESS_H
#define RYZ_COMPACT_PROCESS_H
#include "subset_vm.h"
#include "elf64.h"
#define RYZ_PROCESS_MAX_SPAN (16U * 1024U * 1024U)
#define RYZ_APP_SPAN (48U * 1024U * 1024U)
#define RYZ_PROCESS_IMAGE_MAX (4U * 1024U * 1024U)
#define RYZ_PROCESS_STACK 65536U
#define RYZ_LARGE_STACK 524288U
#define RYZ_PROCESS_STEPS 262144U
#define RYZ_PROCESS_ARGS 16U
#define RYZ_PAGE 4096U
#define RYZ_MAP 8U
#define RYZ_READ 4U
#define RYZ_WRITE 2U
#define RYZ_EXEC 1U
#define RYZ_SHARED_FILE 32U
#define RYZ_FILEMAP_PAGES 64U
/* Sparse file-page bindings; dirty baselines are allocated only on first map. */
typedef struct RyzFilePage {
    uint64_t page, offset;
    unsigned int vnode, maywrite, borrowed,dirty_start,dirty_end;
    unsigned int private_map,detached,anonymous_id;
} RyzFilePage;
typedef struct RyzFutexKey {void *memory;uint64_t identity,offset;unsigned int kind,index;} RyzFutexKey;
/* Optional caller-supplied, synchronous source for the paged interpreter.
 * Return bytes read, zero for EOF, or RYZ_INPUT_INTR for a guest interrupt. */
#define RYZ_INPUT_INTR (-4)
#define RYZ_INPUT_LIMIT 65536U
typedef struct RyzPagedInput {
    int (*read_input)(void *,unsigned char *,size_t);
    void *context;
    int finite; /* Source was already checked for EOF at or below the limit. */
} RyzPagedInput;
/* Only the demand-paged jobs profiles allocate this table. A page belongs to a load segment,
 * a buffered executable grant or an anonymous mapping. */
#define RYZ_VM_PAGES (RYZ_COW_SPAN/RYZ_PAGE)
#define RYZ_READY 128U
#define RYZ_GRANT 64U
typedef struct RyzAppSpace {
    const RyzElf64Source *source;
    const unsigned char *images[2];
    RyzElf64Plan plans[2];
    unsigned char pages[RYZ_VM_PAGES],region[RYZ_VM_PAGES],state[RYZ_VM_PAGES];
    uint16_t offset[RYZ_VM_PAGES];
    unsigned int live,peak;
    /* A loan always names the arena holding the original bytes, never
     * a chain. Slot numbers are private to a family of fork snapshots. */
    struct RyzAppSpace *peer[RYZ_COW_SLOTS];
    unsigned char *cow_bytes;
    unsigned int slot;
    uint64_t shared,write_copies,read_copies,handoffs;
    uint64_t faults,elf_faults,grant_faults,discarded,read_bytes;
    void (*release)(unsigned char *,size_t);
} RyzAppSpace;
#define VM_PAGES(m) ((m)->vm?(m)->vm->pages:(m)->pages)
#define VM_REGION(m) ((m)->vm?(m)->vm->region:(m)->region)
typedef struct RyzLinuxMemory {
    RyzAppSpace *vm;
    const RyzPagedInput *paged_input;
    unsigned char *bytes;
    uint64_t base, size, heap, brk, stack;
    int dynamic;
    RyzLinuxWorld *world;
    RyzFilePage filepages[RYZ_FILEMAP_PAGES];
    unsigned int file_count, bus_valid;
    uint64_t file_dirty, bus_address;
    unsigned char *file_baseline;
    RyzLinuxProcess *process;
    unsigned int mapped_pages,tracked;
    unsigned char pages[RYZ_APP_SPAN / RYZ_PAGE];
    unsigned char region[RYZ_APP_SPAN / RYZ_PAGE];
    /* Optional sparse backend. No contiguous arena is exposed in this mode. */
    void *pager;
    /* A NULL buffer asks only for a permission check, including R|W. */
    int (*transfer)(void *,uint64_t,unsigned char *,size_t,unsigned int);
    /* Optional resident, executable bytes only. Never fault ahead. */
    unsigned (*code_window)(void *,uint64_t,unsigned char *,unsigned);
} RyzLinuxMemory;
typedef struct RyzProcessArgs {
    const char *const *argv, *const *envp;
    size_t argc, envc;
} RyzProcessArgs;
/* Physical x87 slots, each in AMD64 extended-real memory format. */
typedef struct RyzX87 {
    unsigned char slots[8][10];
    unsigned int top, tags, control, condition;
} RyzX87;
#define RYZ_X87_DEFAULT 0x037fU
typedef struct RyzCpu {
    uint64_t r[16],ip,cur,code_end,flags,fsbase,gsbase,segment,tid_address;
    unsigned char xmm[16][16];
    RyzX87 x87;
    uint32_t extra_steps;
    int repeat,operand16;
    uint64_t paged_frames[8],paged_thread_signals;
    unsigned int paged_depth,paged_bytes;
    unsigned int paged_exit_signal,paged_exit_group,paged_child_pid,paged_child_status;
    unsigned int rex,rex_present,size;
    int fault;
    RyzLinuxMemory *m;
    RyzLinuxProcess *p;
    RyzVmResult *result;
} RyzCpu;
#define RYZ_CPU_BLOCKED 7
#define RYZ_JOB_DEADLOCK 8
#define RYZ_CPU_EXECUTED 9
#define RYZ_CPU_MOVED 10
/* Detached state for a register-only K5 burst. No guest memory pointers. */
typedef struct RyzBurst RyzBurst;
struct RyzBurst {
    uint64_t r[16],flags,ip,base,last;
    unsigned char code[256];
    unsigned span,count;
};
unsigned ryz_cpu_burst(RyzBurst *,unsigned);
void ryz_cpu_init(RyzCpu *,RyzLinuxProcess *,RyzLinuxMemory *,uint64_t,uint64_t,RyzVmResult *);
int ryz_cpu_tick(RyzCpu *);
int ryz_cpu_paged_child(RyzCpu *,unsigned,unsigned,int *,int *);
int ryz_cpu_slice(RyzCpu *,unsigned int *,uint64_t *);
int ryz_prepare_vm(const unsigned char *,size_t,unsigned char *,size_t,const RyzProcessArgs *,
    RyzLinuxWorld *,RyzLinuxMemory *,uint64_t *,uint64_t *,RyzAppSpace *);
int ryz_prepare_job(const unsigned char *,size_t,unsigned char *,size_t,const RyzProcessArgs *,RyzLinuxWorld *,RyzLinuxMemory *,uint64_t *,uint64_t *);
int ryz_prepare_segments(const unsigned char *,size_t,const RyzElf64Source *,unsigned int,
    unsigned char *,size_t,const RyzProcessArgs *,RyzLinuxMemory *,uint64_t *,uint64_t *);
int ryz_prepare_process(const unsigned char *,size_t,unsigned char *,size_t,
    const RyzProcessArgs *,RyzLinuxMemory *,uint64_t *,uint64_t *);
int ryz_memory_futex_key(RyzLinuxMemory *,uint64_t,int,RyzFutexKey *);
void ryz_memory_key_ref(RyzLinuxWorld *,const RyzFutexKey *,int);
int ryz_memory_access(RyzLinuxMemory *, uint64_t, uint64_t, unsigned int);
int64_t ryz_memory_call(void *, const RyzLinuxRegs *);
void ryz_memory_commit(RyzLinuxMemory *,int);
void ryz_memory_drop(RyzLinuxMemory *);
unsigned int ryz_memory_slots(unsigned int,const RyzFsResources *,uint64_t);
int ryz_memory_fork(RyzLinuxMemory *,RyzLinuxMemory *,unsigned char *);
int ryz_memory_read(void *, uint64_t, uint64_t);
int ryz_memory_write(void *, uint64_t, uint64_t);
int ryz_cpu_run(RyzLinuxProcess *, RyzLinuxMemory *, uint64_t entry,
                uint64_t stack, RyzVmResult *);
int ryz_vm_run_process_elf(const unsigned char *, size_t,
    unsigned char *, size_t, RyzLinuxFiles *, const RyzProcessArgs *,
    RyzLinuxWrite, void *, RyzVmResult *);
/* Optional W10 transport in a dedicated single-app Compact process.
 * The default NULL leaves the instruction unavailable. */
#define RYZ_X11_BASE UINT64_C(0xffffffffff200000)
extern int (*ryz_x11_load)(RyzLinuxMemory *,const unsigned char *,uint64_t);
extern int (*ryz_x11_call)(RyzCpu *);
extern int (*ryz_linux_present)(const unsigned char *,unsigned int);
#endif
