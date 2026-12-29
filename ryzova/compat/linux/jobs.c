/* SPDX-License-Identifier: GPL-3.0-only */
/* Cooperative bounded guest processes. No native fork, exec or pipe forwarding. */
#include "jobs.h"
#ifdef RYZ_PLAN9
#include <ryzmem.h>
#else
#include "../../../sys/include/ryzmem.h"
#endif
#ifndef RYZ_PLAN9
#include <stdlib.h>
#endif
#define FREE 0
#define RUN 1
#define VFORK_WAIT 2
#define ZOMBIE 3
#define STOPPED 4
typedef struct SignalEvent {
    unsigned int sig,pid,uid;
    int code,status;
    uint64_t sequence,address;
} SignalEvent;
typedef struct FutexRestart {uint64_t frame,ip,address,deadline;int active;} FutexRestart;
typedef struct Task {
    RyzCpu cpu;
    RyzLinuxProcess process;
    int state,vfork_parent,mm_held;
    unsigned int mm;
    uint32_t vfork_parent_pid,vfork_wait_token,vfork_token;
    int blocked,suspended,term_signal,stop_event,continue_event;
    int executed,thread,notified,futex_waiting,futex_woken,yielded;
    struct Task *leader;
    uint64_t futex_address,futex_deadline,robust_head,poll_deadline;
    int poll_active;
    uint32_t futex_mask;
    RyzFutexKey futex_key;
    FutexRestart futex_frames[8],futex_restart;
    uint64_t suspend_mask,alt_sp,alt_size,signal_sequence;
    unsigned int signal_depth;
    int sleep_kind;
    uint64_t sleep_deadline,sleep_remaining,alarm_deadline,alarm_interval;
    SignalEvent signals[64],process_signals[64];
} Task;
typedef struct MemorySlot {RyzLinuxMemory memory;unsigned int refs;int used,owned;} MemorySlot;
typedef struct Jobs {
    MemorySlot memories[RYZ_JOB_TASKS];
    RyzLinuxWorld world;
    RyzTerminal terminal;
    Task tasks[RYZ_JOB_TASKS];
    size_t capacity;
    RyzMemBudget arenas;
    uint32_t next_pid;
    unsigned int forks;
} Jobs;
typedef struct ExecArgs {
    char av[RYZ_PROCESS_ARGS][257],ev[RYZ_PROCESS_ARGS][257];
    const char *argv[RYZ_PROCESS_ARGS],*envp[RYZ_PROCESS_ARGS];
    RyzProcessArgs args;
} ExecArgs;
static uint64_t little(const unsigned char *b,unsigned int n)
{
    uint64_t v=0;unsigned int i;for(i=0;i<n;i++)v|=(uint64_t)b[i]<<(8*i);return v;
}
static void encode(unsigned char *b,uint64_t value,unsigned int n)
{
    unsigned int i;for(i=0;i<n;i++)b[i]=(unsigned char)(value>>(8*i));
}
#include "filesystem_state.h"
static int guest_string(RyzCpu *c,uint64_t at,char *out,size_t maximum)
{
    size_t i;
    for(i=0;i<maximum;i++){
        if(at>UINT64_MAX-i || !ryz_memory_access(c->m,at+i,1,RYZ_READ))return -14;
        out[i]=(char)c->m->bytes[(size_t)(at+i-c->m->base)];
        if(out[i]==0)return 0;
    }
    return -7;
}
static int vector(RyzCpu *c,uint64_t at,char strings[RYZ_PROCESS_ARGS][257],const char **pointers,size_t *count)
{
    uint64_t pointer;size_t i;int result;
    if(at==0)return -14;
    for(i=0;i<=RYZ_PROCESS_ARGS;i++){
        if(at>UINT64_MAX-i*8 || !ryz_memory_access(c->m,at+i*8,8,RYZ_READ))return -14;
        pointer=little(c->m->bytes+(size_t)(at+i*8-c->m->base),8);
        if(pointer==0){*count=i;return 0;}
        if(i==RYZ_PROCESS_ARGS)return -7;
        result=guest_string(c,pointer,strings[i],257);if(result)return result;
        pointers[i]=strings[i];
    }
    return -7;
}
static unsigned char *arena_alloc(Jobs *jobs,size_t size)
{
    RyzMemBudget next=jobs->arenas;
    unsigned char *p;
    if(!ryzmem_charge(&next,size))return NULL;
    if(jobs->world.large_jobs>=RYZ_FORK_PROFILE){
#ifdef RYZ_PLAN9
        p=mallocalign(size,RYZ_PAGE,0,0);
#else
#ifdef __linux__
        p=aligned_alloc(RYZ_PAGE,size);
#else
        p=malloc(size);
#endif
#endif
    }else p=malloc(size);
    if(p)jobs->arenas=next;
    return p;
}
static void arena_free(Jobs *jobs,unsigned char *bytes,size_t size)
{if(bytes){free(bytes);ryzmem_release(&jobs->arenas,size);}}
static void mm_release(Jobs *jobs,Task *task)
{
    MemorySlot *slot;
    if(!task->mm_held)return;
    slot=&jobs->memories[task->mm];task->mm_held=0;
    ryz_memory_commit(&slot->memory,1);
    if(--slot->refs==0){
        RyzAppSpace *vm=slot->memory.vm;
        RyzVmResult *result=task->cpu.result;
        ryz_memory_drop(&slot->memory);
        if(vm){
            /* Counters belong to an address space, not to each thread. */
            result->vm_faults+=vm->faults;result->vm_elf+=vm->elf_faults;
            result->vm_grants+=vm->grant_faults;result->vm_reads+=vm->read_bytes;
            result->vm_discarded+=vm->discarded;
            result->vm_shared+=vm->shared;
            result->vm_write_copies+=vm->write_copies;
            result->vm_read_copies+=vm->read_copies;
            result->vm_handoffs+=vm->handoffs;
            if(vm->peak>result->vm_peak)result->vm_peak=vm->peak;
            free(vm);
            slot->memory.vm=NULL;
        }
        jobs->world.memory_barriers[task->mm]=0;
        if(slot->owned)arena_free(jobs,slot->memory.bytes,(size_t)slot->memory.size);
        else ryzmem_release(&jobs->arenas,jobs->capacity);
        memset(slot,0,sizeof(*slot));
    }
}
static int mm_free(Jobs *jobs)
{
    unsigned int i;for(i=0;i<RYZ_JOB_TASKS;i++)if(!jobs->memories[i].used)return (int)i;
    return -1;
}
static Task *group_leader(Jobs *jobs,Task *task)
{
    unsigned int i;for(i=0;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE && jobs->tasks[i].process.ns.pid==task->process.tgid)return &jobs->tasks[i];
    return task;
}
static int group_live(Jobs *jobs,uint32_t tgid)
{
    unsigned int i;
    for(i=0;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE && jobs->tasks[i].state!=ZOMBIE && jobs->tasks[i].process.tgid==tgid)return 1;
    return 0;
}
static void group_exit(Jobs *jobs,Task *task,unsigned int signal,unsigned int code)
{
    unsigned int i;Task *leader=group_leader(jobs,task);
    leader->term_signal=(int)signal;leader->process.exit_status=(uint8_t)code;
    for(i=0;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE && jobs->tasks[i].process.tgid==task->process.tgid){
        jobs->tasks[i].process.exited=1;jobs->tasks[i].process.exit_status=(uint8_t)code;jobs->tasks[i].term_signal=(int)signal;
        if(jobs->tasks[i].state==STOPPED)jobs->tasks[i].state=RUN;
    }
}
static int futex_wake(Jobs *,Task *,uint64_t,uint32_t,uint32_t);
static void robust_exit(Jobs *,Task *);
static void exited(Jobs *,Task *);
static int timer_interrupt(Task *);
#include "jobs_futex.h"
#include "jobs_signals.h"
#include "jobs_timers.h"

/* Once per process, including multithreaded foreground jobs. Never target
 * a host PID or another session. A process leader may already be a zombie. */
static int terminal_group(void *context,uint32_t group,unsigned int sig)
{
    Jobs *jobs=context;
    unsigned int i;
    int found=0;
    for(i=0;i<RYZ_JOB_TASKS;i++){
        Task *t=&jobs->tasks[i];
        if(t->state==FREE || t->thread || t->process.session_pid!=jobs->terminal.session ||
           t->process.group_pid!=group || !group_live(jobs,t->process.tgid))continue;
        found=1;
        if(sig)signal_queue_process(jobs,t,sig,0,128,0);
    }
    if(found && sig)jobs->terminal.signalled=1;
    return found;
}

static void release_vfork(Jobs *jobs,Task *task)
{
    if(task->vfork_parent>=0){Task *parent=&jobs->tasks[task->vfork_parent];if(parent->state==VFORK_WAIT && parent->process.ns.pid==task->vfork_parent_pid && parent->vfork_wait_token==task->vfork_token)parent->state=RUN;task->vfork_parent=-1;}
}
static void finish_group(Jobs *jobs,Task *leader,Task *last)
{
    unsigned int i;Task *parent;
    if(group_live(jobs,leader->process.tgid) || leader->notified)return;
    leader->notified=1;leader->term_signal=last->term_signal;leader->process.exit_status=last->process.exit_status;
    child_notification(jobs,leader,leader->term_signal?2:1,leader->term_signal?leader->term_signal:leader->process.exit_status);
    for(i=1;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE && jobs->tasks[i].process.parent_pid==leader->process.tgid)
        jobs->tasks[i].process.parent_pid=jobs->tasks[0].process.tgid;
    parent=task_parent(jobs,leader);
    if(leader!=&jobs->tasks[0] && parent && (little(RYZ_ACTION(&parent->process,16),8)==1 || (little(RYZ_ACTION(&parent->process,16)+8,8)&2))){
        memset(leader,0,sizeof(*leader));leader->vfork_parent=-1;
    }
}
static void exited(Jobs *jobs,Task *task)
{
    Task *leader=group_leader(jobs,task);
    futex_clear(task);
    robust_exit(jobs,task);
    if(task->cpu.tid_address && ryz_memory_access(task->cpu.m,task->cpu.tid_address,4,RYZ_WRITE)){
        memset(task->cpu.m->bytes+(size_t)(task->cpu.tid_address-task->cpu.m->base),0,4);
        futex_wake(jobs,task,task->cpu.tid_address,1,0xffffffffU);
    }
    ryz_world_close(&task->process,0);mm_release(jobs,task);task->state=ZOMBIE;release_vfork(jobs,task);
    finish_group(jobs,leader,task);
    if(task->thread){memset(task,0,sizeof(*task));task->vfork_parent=-1;}
}
static int process_admit(Jobs *jobs,Task *task)
{
    unsigned int i,count=0;
    for(i=0;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE)count++;
    return count<task->process.nproc_limit;
}
/* Track the largest single address space, independent of the arena ledger.
 * A fork copies the count, whereas CLONE_VM shares the same counter. */
static void track_maps(RyzLinuxMemory *m)
{
    size_t i;
    if(m->world->large_jobs<RYZ_APP_PROFILE)return;
    for(i=0;i<m->size/RYZ_PAGE;i++)if(VM_PAGES(m)[i]&RYZ_MAP)m->mapped_pages++;
    m->tracked=1;
    if(m->mapped_pages*RYZ_PAGE>m->world->mapped_peak)
        m->world->mapped_peak=m->mapped_pages*RYZ_PAGE;
}

static int64_t fork_task(Jobs *jobs,Task *parent,int vfork)
{
    Task *child;unsigned int i;int memory_slot;unsigned char *bytes=NULL;
    if(jobs->world.large_jobs==RYZ_VM_PROFILE)return -95;
    if(!process_admit(jobs,parent) || jobs->forks>=RYZ_JOB_FORKS || parent->vfork_parent>=0)return -11;
    for(i=1;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state==FREE)break;
    if(i==RYZ_JOB_TASKS)return -11;
    memory_slot=vfork?(int)parent->mm:mm_free(jobs);if(memory_slot<0)return -12;
    if(!vfork){
        RyzLinuxMemory *old=parent->cpu.m,*next=&jobs->memories[memory_slot].memory;
        size_t size=(size_t)old->size;
        bytes=arena_alloc(jobs,size);
        if(!bytes)return -12;
        if(!ryz_memory_fork(next,old,bytes)){
            arena_free(jobs,bytes,size);
            return -12;
        }
        if(next->vm)parent->cpu.result->vm_copied+=next->vm->live-next->vm->shared;
    }
    child=&jobs->tasks[i];memset(child,0,sizeof(*child));child->vfork_parent=-1;
    child->process=parent->process;
    memcpy(child->process.signal_actions,RYZ_ACTION(&parent->process,0),sizeof child->process.signal_actions);
    child->process.fs_owner=NULL;child->process.action_owner=NULL;child->process.fd_owner=NULL;child->process.fd_shares=1;child->process.fd_detached=0;child->process.generated_signals=0;child->process.barrier_registered=0;
    child->alt_sp=parent->alt_sp;child->alt_size=parent->alt_size;child->signal_depth=parent->signal_depth;
    for(i=0;i<child->signal_depth;i++)child->futex_frames[i].frame=parent->futex_frames[i].frame;
    ryz_world_fork(&parent->process,&child->process);
    child->process.ns.pid=child->process.tgid=jobs->next_pid++;child->process.parent_pid=parent->process.tgid;
    child->cpu=parent->cpu;child->cpu.p=&child->process;child->cpu.r[0]=0;
    child->cpu.ip=parent->cpu.cur;child->cpu.r[1]=parent->cpu.cur;child->cpu.r[11]=parent->cpu.flags;child->cpu.tid_address=0;
    child->mm=(unsigned int)memory_slot;child->process.memory_index=child->mm;child->mm_held=1;
    if(vfork){child->vfork_parent=(int)(parent-jobs->tasks);child->vfork_parent_pid=parent->process.ns.pid;child->vfork_token=++parent->vfork_wait_token;parent->state=VFORK_WAIT;jobs->memories[child->mm].refs++;}
    else{
        MemorySlot *slot=&jobs->memories[child->mm];slot->used=slot->owned=1;slot->refs=1;
        slot->memory.process=&child->process;
        child->cpu.m=&slot->memory;child->process.guest_bytes=bytes;child->process.memory_context=&slot->memory;
    }
    child->state=RUN;jobs->forks++;parent->cpu.result->forks++;
    {unsigned int live=0;for(i=0;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE)live++;
     if(live>parent->cpu.result->peak_tasks)parent->cpu.result->peak_tasks=live;}
    return (int64_t)child->process.ns.pid;
}
static int64_t wait_task(Jobs *jobs,Task *parent,const RyzLinuxRegs *r)
{
    unsigned int i;Task *child=NULL;int found=0;int64_t wanted=(int64_t)(int32_t)r->rdi;
    if(r->rdx & ~UINT64_C(11))return -22;
    if(r->rsi && !ryz_memory_access(parent->cpu.m,r->rsi,4,RYZ_WRITE))return -14;
    if(r->r10 && !ryz_memory_access(parent->cpu.m,r->r10,144,RYZ_WRITE))return -14;
    for(i=1;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE &&
        jobs->tasks[i].process.parent_pid==parent->process.tgid && !jobs->tasks[i].thread){
        Task *candidate=&jobs->tasks[i];
        if(wanted>0 && (uint64_t)wanted!=candidate->process.ns.pid)continue;
        if(wanted==0 && candidate->process.group_pid!=parent->process.group_pid)continue;
        if(wanted < -1 && (-(uint64_t)wanted)!=candidate->process.group_pid)continue;
        found=1;
        if((r->rdx&2) && candidate->stop_event){
            if(r->rsi)encode(parent->cpu.m->bytes+(size_t)(r->rsi-parent->cpu.m->base),((uint64_t)candidate->stop_event<<8)|127,4);
            candidate->stop_event=0;return candidate->process.ns.pid;
        }
        if((r->rdx&8) && candidate->continue_event){
            if(r->rsi)encode(parent->cpu.m->bytes+(size_t)(r->rsi-parent->cpu.m->base),65535,4);
            candidate->continue_event=0;return candidate->process.ns.pid;
        }
        if(candidate->state==ZOMBIE && !group_live(jobs,candidate->process.tgid)){child=candidate;break;}
    }
    if(!found)return -10;
    if(!child)return r->rdx&1?0:RYZ_LINUX_BLOCKED;
    wanted=child->process.ns.pid;
    if(r->rsi)encode(parent->cpu.m->bytes+(size_t)(r->rsi-parent->cpu.m->base),child->term_signal?(uint64_t)child->term_signal:(uint64_t)child->process.exit_status<<8,4);
    if(r->r10)memset(parent->cpu.m->bytes+(size_t)(r->r10-parent->cpu.m->base),0,144);
    memset(child,0,sizeof(*child));child->vfork_parent=-1;return wanted;
}
static int exec_task(Jobs *jobs,Task *task,const RyzLinuxRegs *r,int64_t *answer)
{
    ExecArgs *snapshot;RyzLinuxMemory *next;RyzVmResult *result=task->cpu.result;
    Task *replacement,*leader=group_leader(jobs,task);int moved=task!=leader;
    unsigned char *bytes;int memory_slot;char path[257];size_t i;uint64_t entry,stack;int status;const RyzLinuxExec *grant=NULL;
    RyzAppSpace *vm=NULL;
    if(jobs->world.large_jobs==RYZ_VM_PROFILE){*answer=-95;return RYZ_VM_OK;}
    if(result->execs>=RYZ_JOB_EXECS){*answer=-11;return RYZ_VM_OK;}
    {int trailing;status=ryz_linux_path(&task->process,(uint64_t)-100,r->rdi,path,1,&trailing);}
    if(status){*answer=status;return RYZ_VM_OK;}
    for(i=0;i<jobs->world.exec_count;i++)if(strcmp(path,jobs->world.execs[i].path)==0)grant=&jobs->world.execs[i];
    if(!grant){*answer=-2;return RYZ_VM_OK;}
    snapshot=malloc(sizeof(*snapshot));next=malloc(sizeof(*next));
    if(!snapshot || !next){free(snapshot);free(next);*answer=-12;return RYZ_VM_OK;}
    memset(snapshot,0,sizeof(*snapshot));
    status=vector(&task->cpu,r->rsi,snapshot->av,snapshot->argv,&snapshot->args.argc);
    if(!status && r->rdx)status=vector(&task->cpu,r->rdx,snapshot->ev,snapshot->envp,&snapshot->args.envc);
    if(!status && snapshot->args.argc==0)status=-22;
    if(status){free(snapshot);free(next);*answer=status;return RYZ_VM_OK;}
    snapshot->args.argv=snapshot->argv;snapshot->args.envp=snapshot->envp;
    bytes=arena_alloc(jobs,jobs->capacity);
    if(!bytes){free(snapshot);free(next);*answer=-12;return RYZ_VM_OK;}
    if(task->cpu.m->vm){
        vm=malloc(sizeof *vm);
        if(!vm){free(snapshot);arena_free(jobs,bytes,jobs->capacity);free(next);*answer=-12;return RYZ_VM_OK;}
        memset(vm,0,sizeof *vm);
        /* The exec grant has its own image. Never reuse the parent's descriptor. */
        vm->release=task->cpu.m->vm->release;
    }
    status=ryz_prepare_vm(grant->image,grant->size,bytes,jobs->capacity,&snapshot->args,&jobs->world,next,&entry,&stack,vm);
    free(snapshot);
    if(status!=RYZ_VM_OK){free(vm);arena_free(jobs,bytes,jobs->capacity);free(next);*answer=-8;return RYZ_VM_OK;}
    {uint64_t mapped=0;for(i=0;i<next->size/RYZ_PAGE;i++)if(VM_PAGES(next)[i]&RYZ_MAP)mapped+=RYZ_PAGE;
     if(mapped>task->process.address_limit){free(vm);arena_free(jobs,bytes,jobs->capacity);free(next);*answer=-12;return RYZ_VM_OK;}}
    memory_slot=jobs->memories[task->mm].refs==1?(int)task->mm:mm_free(jobs);
    if(memory_slot<0){free(vm);arena_free(jobs,bytes,jobs->capacity);free(next);*answer=-12;return RYZ_VM_OK;}
    replacement=malloc(sizeof(*replacement));
    if(!replacement){free(vm);arena_free(jobs,bytes,jobs->capacity);free(next);*answer=-12;return RYZ_VM_OK;}
    /* Keep the shared resource owner intact until the caller has detached. */
    for(i=0;i<RYZ_JOB_TASKS;i++)if(&jobs->tasks[i]!=task && jobs->tasks[i].state!=FREE && jobs->tasks[i].process.tgid==task->process.tgid){
        futex_clear(&jobs->tasks[i]);ryz_world_close(&jobs->tasks[i].process,0);mm_release(jobs,&jobs->tasks[i]);
    }
    futex_clear(task);
    ryz_world_close(&task->process,1);
    *replacement=*task;
    memcpy(replacement->process.signal_actions,RYZ_ACTION(&task->process,0),sizeof replacement->process.signal_actions);
    if(moved){
        memcpy(replacement->process_signals,leader->process_signals,sizeof replacement->process_signals);
        replacement->alarm_deadline=leader->alarm_deadline;replacement->alarm_interval=leader->alarm_interval;
        if(leader->signal_sequence>replacement->signal_sequence)replacement->signal_sequence=leader->signal_sequence;
    }
    replacement->vfork_wait_token=leader->vfork_wait_token+1;
    replacement->process.ns.pid=replacement->process.tgid;
    replacement->process.fd_owner=replacement->process.fs_owner=replacement->process.action_owner=NULL;
    replacement->process.fd_shares=1;replacement->process.fd_detached=0;
    ryz_resource_exec_view(&replacement->process,path);
    replacement->executed=1;replacement->thread=replacement->notified=0;replacement->leader=NULL;replacement->state=RUN;
    release_vfork(jobs,task);replacement->vfork_parent=-1;
    mm_release(jobs,task);
    for(i=0;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE && jobs->tasks[i].process.tgid==replacement->process.tgid){
        memset(&jobs->tasks[i],0,sizeof(Task));jobs->tasks[i].vfork_parent=-1;
    }
    *leader=*replacement;free(replacement);task=leader;
    task->mm=(unsigned int)memory_slot;task->process.memory_index=task->mm;task->mm_held=1;
    jobs->memories[task->mm].used=jobs->memories[task->mm].owned=1;jobs->memories[task->mm].refs=1;
    jobs->memories[task->mm].memory=*next;free(next);
    task->cpu.m=&jobs->memories[task->mm].memory;task->cpu.m->process=&task->process;
    track_maps(task->cpu.m);
    task->process.guest_base=task->cpu.m->base;task->process.guest_bytes=bytes;task->process.guest_size=(size_t)task->cpu.m->size;
    task->process.memory_context=task->cpu.m;
    for(i=0;i<64;i++)if(little(RYZ_ACTION(&task->process,i),8)!=1)memset(RYZ_ACTION(&task->process,i),0,32);
    task->poll_active=0;task->process.barrier_registered=0;task->alt_sp=task->alt_size=0;task->signal_depth=0;task->sleep_kind=0;task->robust_head=0;task->futex_waiting=task->futex_woken=task->futex_restart.active=0;task->futex_deadline=0;task->blocked=task->suspended=0;
    memset(task->futex_frames,0,sizeof task->futex_frames);
    ryz_cpu_init(&task->cpu,&task->process,&jobs->memories[task->mm].memory,entry,stack,result);task->cpu.cur=entry;
    result->execs++;
    if(moved){result->syscall_count++;return RYZ_CPU_MOVED;}
    return RYZ_CPU_EXECUTED;
}
#include "jobs_threads.h"
#include "jobs_process.h"

static int job_call(void *context,void *cpu,const RyzLinuxRegs *r,int64_t *answer)
{
    Jobs *jobs=context;Task *task=NULL;unsigned int i;
    for(i=0;i<RYZ_JOB_TASKS;i++)if(&jobs->tasks[i].cpu==cpu){task=&jobs->tasks[i];break;}
    if(!task)return RYZ_VM_BAD_INPUT;
    if(r->rax==97 || r->rax==160 || r->rax==302 || r->rax==109 || r->rax==112 || r->rax==121 || r->rax==124)return process_call(jobs,task,r,answer);
    if(r->rax==7 || RYZ_EPOLL_WAIT(r->rax)){
        RyzLinuxRegs probe=*r;
        int32_t timeout=(int32_t)(r->rax==7?r->rdx:r->r10);
        uint64_t now=jobs->world.clock;
        if(r->rax==7)probe.rdx=0;
        else probe.r10=0;
        *answer=ryz_linux_syscall(&task->process,&probe);
        if(*answer || !timeout){task->poll_active=0;return RYZ_VM_OK;}
        if(timeout>0){
            if(!task->poll_active){uint64_t duration=(uint64_t)timeout*1000;task->poll_deadline=duration>UINT64_MAX-now?UINT64_MAX:now+duration;task->poll_active=1;}
            if(now>=task->poll_deadline){task->poll_active=0;*answer=0;return RYZ_VM_OK;}
        }
        *answer=RYZ_LINUX_BLOCKED;return RYZ_CPU_BLOCKED;
    }
    if(r->rax==56 || r->rax==202 || r->rax==273 || r->rax==274 || r->rax==24 || r->rax==60 || r->rax==231)return thread_call(jobs,task,r,answer);
    if(r->rax==57 || r->rax==58)*answer=fork_task(jobs,task,r->rax==58);
    else if(r->rax==61)*answer=wait_task(jobs,task,r);
    else if(r->rax==59)return exec_task(jobs,task,r,answer);
    else if(r->rax==35 || r->rax==36 || r->rax==37 || r->rax==38 || r->rax==128 || r->rax==230)return timer_call(task,r,answer);
    else return signal_call(jobs,task,r,answer);
    return *answer==RYZ_LINUX_BLOCKED?RYZ_CPU_BLOCKED:RYZ_VM_OK;
}
static int valid_path(const char *path,size_t length)
{
    size_t i,start=1,n;
    if(length<2 || length>=RYZ_NS_PATH_MAX || path[0]!='/')return 0;
    if(strcmp(path,"/input")==0 || strcmp(path,"/output")==0 || strcmp(path,"/dev/null")==0 ||
       strcmp(path,"/dev/zero")==0 || strcmp(path,"/tmp")==0 || strcmp(path,"/proc/self")==0 ||
       strncmp(path,"/compat/linux",13)==0)return 0;
    for(i=1;i<=length;i++)if(i==length || path[i]=='/'){
        n=i-start;if(n==0 || (n==1 && path[start]=='.') || (n==2 && path[start]=='.' && path[start+1]=='.'))return 0;
        start=i+1;
    }
    return 1;
}
/* Leave room for the parent, a fork and atomic exec staging when
 * possible. The aggregate ledger remains authoritative for every allocation. */
size_t ryz_job_span(const RyzJobConfig *config)
{
    uint64_t share;
    if(config->large>=RYZ_VM_PROFILE){
        size_t span=RYZ_PROFILE_SPAN(config->large);
        share=config->arena_bytes_max;
        if(!share || share>span)return span;
        return (size_t)share&~(size_t)(RYZ_PAGE-1);
    }
    if(config->large!=RYZ_APP_PROFILE)return RYZ_PROCESS_MAX_SPAN;
    if(!config->arena_bytes_max)return RYZ_APP_SPAN;
    share=(config->arena_bytes_max/3)&~UINT64_C(4095);
    if(share<RYZ_PROCESS_MAX_SPAN)return RYZ_PROCESS_MAX_SPAN;
    return share<RYZ_APP_SPAN?(size_t)share:RYZ_APP_SPAN;
}

int ryz_job_profile(const char *option)
{
    if(!strcmp(option,"-b"))return 0;
    if(!strcmp(option,"--large"))return 1;
    if(!strcmp(option,"--app"))return RYZ_APP_PROFILE;
    if(!strcmp(option,"--vm"))return RYZ_VM_PROFILE;
    if(!strcmp(option,"--vm-fork"))return RYZ_FORK_PROFILE;
    if(!strcmp(option,"--vm-cow"))return RYZ_COW_PROFILE;
    return -1;
}

static uint32_t job_limit(unsigned int profile)
{
    if(profile>=RYZ_APP_PROFILE)return RYZ_JOB_APP_STEPS;
    return profile?RYZ_JOB_LARGE_STEPS:RYZ_JOB_STEPS;
}

/* Both runners share one strict decimal parser, including on 32-bit ulong. */
int ryz_job_arena(RyzJobConfig *config,const char *text)
{
    uint32_t n=0;
    if(!config || !text || config->arena_bytes_max)return 0;
    while(*text){
        unsigned int digit=(unsigned int)(*text++-'0');
        if(digit>9 || n>(RYZ_COW_SPAN-digit)/10)return 0;
        n=n*10+digit;
    }
    if(!n)return 0;
    config->arena_bytes_max=n;
    return 1;
}

int ryz_job_budget(RyzJobConfig *config,const char *text,unsigned int large)
{
    uint32_t n=0,limit=job_limit(large);
    if(!config || config->max_steps || !text || large>RYZ_COW_PROFILE)return 0;
    while(*text){
        unsigned int digit=(unsigned int)(*text++-'0');
        if(digit>9 || n>(limit-digit)/10)return 0;
        n=n*10+digit;
    }
    if(!n)return 0;
    config->large=large;
    config->max_steps=n;
    return 1;
}

int ryz_vm_run_jobs_elf(const unsigned char *image,size_t length,unsigned char *arena,size_t capacity,
    RyzLinuxFiles *files,const RyzProcessArgs *args,const RyzJobConfig *config,RyzLinuxWrite output,void *opaque,RyzVmResult *result)
{
    RyzAppSpace *vm=NULL;
    Jobs *jobs;Task *root;uint64_t entry,stack,limit;unsigned int i,j,q;size_t n;int status,progress;
    if(result)memset(result,0,sizeof(*result));
    if(config && config->filesystem){
        RyzFilesystemResources *fs=config->filesystem;fs->output_size=0;
        if((fs->input_size && !fs->input) || fs->input_size>RYZ_FS_SNAPSHOT_MAX || (fs->output && fs->output_capacity<RYZ_FS_SNAPSHOT_MAX) || (!fs->output && fs->output_capacity))return RYZ_VM_BAD_INPUT;
    }
    if(files){
        if(!files->input || !files->output || files->input_size>RYZ_LINUX_FILE_MAX ||
           files->output_capacity==0 || files->output_capacity>RYZ_LINUX_FILE_MAX)return RYZ_VM_BAD_INPUT;
        files->output_size=0;memset(files->output,0,files->output_capacity);
    }
    if(!result || !config || config->root_tree>1 || config->large>RYZ_COW_PROFILE || (config->large && !config->max_steps) ||
       (config->job_locks && (config->job_locks!=1 || !config->resources || !config->root_tree)) ||
       config->max_steps>job_limit(config->large) ||
       config->exec_count>RYZ_PROCESS_ARGS || (config->exec_count && !config->execs))return RYZ_VM_BAD_INPUT;
    if(config->terminal && (!config->terminal->next || !config->terminal->rows ||
       config->terminal->rows>65535 || !config->terminal->columns ||
       config->terminal->columns>65535 || !output))return RYZ_VM_BAD_INPUT;
    if(config->network){
        const RyzNetworkResources *net=config->network;
        if(!net->count || net->count>RYZ_NETWORK_GRANTS || !net->grants || !net->now_ns || !net->wait || net->wall_milliseconds>10000)return RYZ_VM_BAD_INPUT;
        for(i=0;i<net->count;i++){
            const RyzNetworkGrant *g=&net->grants[i];const RyzNetworkOps *ops=g->ops;
            if(!g->address[0] || g->address[0]>=224 || !g->port || g->port>65535 || !ops || !ops->open || !ops->ready || !ops->read || !ops->write || !ops->close)return RYZ_VM_BAD_INPUT;
            for(j=0;j<i;j++)if(g->port==net->grants[j].port && !memcmp(g->address,net->grants[j].address,4))return RYZ_VM_BAD_INPUT;
        }
    }
    for(i=0;i<config->exec_count;i++){
        if(!config->execs[i].path || config->execs[i].path[0]!='/')return RYZ_VM_BAD_INPUT;
        for(n=0;n<=256 && config->execs[i].path[n];n++);
        if(!valid_path(config->execs[i].path,n) || !config->execs[i].image || config->execs[i].size==0 || config->execs[i].size>RYZ_PROCESS_IMAGE_MAX)return RYZ_VM_BAD_INPUT;
        for(j=0;j<i;j++)if(strcmp(config->execs[j].path,config->execs[i].path)==0)return RYZ_VM_BAD_INPUT;
    }
    result->instruction_limit=config->max_steps;
    jobs=malloc(sizeof(*jobs));if(!jobs)return RYZ_VM_BAD_INPUT;memset(jobs,0,sizeof(*jobs));
    for(i=0;i<RYZ_JOB_TASKS;i++)jobs->tasks[i].vfork_parent=-1;
    jobs->capacity=ryz_job_span(config);
    if(capacity<jobs->capacity)jobs->capacity=capacity;
    jobs->capacity &= ~(size_t)(RYZ_PAGE-1);
    limit=config->large==RYZ_VM_PROFILE?RYZ_VM_SPAN:9U*(uint64_t)RYZ_PROCESS_MAX_SPAN;
    if(config->large>=RYZ_FORK_PROFILE){
        /* One span for the parent, a second for a child, a third for atomic
         * exec staging. A fork may also consume the staging slot. */
        if(config->arena_bytes_max>RYZ_PROFILE_SPAN(config->large)){free(jobs);return RYZ_VM_BAD_INPUT;}
        limit=(uint64_t)jobs->capacity*RYZ_DEFAULT_SLOTS;
        /* The v5 four-process profile requires an explicit smaller span.
         * Four arenas combined must fit in the original single COW span. */
        if(config->large==RYZ_COW_PROFILE && config->resources &&
           config->resources->store_mib==RYZ_STORE_MIB_V5 &&
           jobs->capacity<=RYZ_COW_SPAN/RYZ_COW_SLOTS)
            limit=(uint64_t)jobs->capacity*RYZ_COW_SLOTS;
        ryzmem_init(&jobs->arenas,limit);
    }else ryzmem_init(&jobs->arenas,config->arena_bytes_max?config->arena_bytes_max:limit);
    if(jobs->arenas.limit>limit ||
       !ryzmem_charge(&jobs->arenas,jobs->capacity)){free(jobs);return RYZ_VM_BAD_INPUT;}
    jobs->next_pid=1001;jobs->world.execs=config->execs;jobs->world.exec_count=config->exec_count;jobs->world.random=config->random;jobs->world.random_context=config->random_context;
    jobs->world.root_tree=config->root_tree;
    if(config->filesystem && config->filesystem->input && !fs_import(&jobs->world,config->filesystem->input,config->filesystem->input_size)){free(jobs);return RYZ_VM_BAD_INPUT;}
    jobs->world.resources=config->resources;
    jobs->world.job_locks=config->job_locks;
    jobs->world.large_jobs=config->large;
    if(!ryz_resources_install(&jobs->world)){free(jobs);return RYZ_VM_BAD_INPUT;}
    jobs->world.network=config->network;
    if(config->network)jobs->world.network_start=jobs->world.network_last=config->network->now_ns(config->network->context);
    root=&jobs->tasks[0];root->mm_held=1;jobs->memories[0].used=1;jobs->memories[0].refs=1;root->cpu.m=&jobs->memories[0].memory;
    capacity=jobs->capacity;
    if(config->large>=RYZ_VM_PROFILE){
        vm=malloc(sizeof *vm);
        if(!vm){free(jobs);return RYZ_VM_BAD_INPUT;}
        memset(vm,0,sizeof *vm);
        vm->source=config->source;
        vm->release=config->release;
        status=ryz_prepare_vm(image,length,arena,capacity,args,&jobs->world,root->cpu.m,&entry,&stack,vm);
    }else if(config->source){
        status=ryz_prepare_segments(image,length,config->source,config->large,arena,capacity,args,root->cpu.m,&entry,&stack);
        if(status==RYZ_VM_OK)root->cpu.m->world=&jobs->world;
    }else
        status=ryz_prepare_job(image,length,arena,capacity,args,&jobs->world,root->cpu.m,&entry,&stack);
    if(status!=RYZ_VM_OK){free(vm);free(jobs);return status;}
    if(ryz_linux_app_init(&root->process,1,1000,1000,1000,root->cpu.m->base,arena,(size_t)root->cpu.m->size,output,opaque)!=0){free(vm);free(jobs);return RYZ_VM_BAD_INPUT;}
    track_maps(root->cpu.m);
    if(config->large>=RYZ_APP_PROFILE)
        root->process.address_limit=root->process.address_hard=jobs->capacity;
    root->process.parent_pid=1;root->process.files=files;
    root->cpu.m->process=&root->process;root->process.memory_context=root->cpu.m;root->process.memory_read=ryz_memory_read;root->process.memory_write=ryz_memory_write;root->process.memory_call=ryz_memory_call;
    root->process.job_call=job_call;root->process.job_context=jobs;
    if(config->terminal){
        RyzTerminal *t=&jobs->terminal;
        ryz_terminal_init(t,config->terminal);
        /* The cooked foreground console already echoed the input. */
        if(config->console_echoed)t->settings[12]&=~8U; /* ECHO */
        t->session=root->process.session_pid;t->foreground=root->process.group_pid;
        t->group=terminal_group;t->jobs=jobs;jobs->world.terminal=t;
        for(i=0;i<3;i++){
            root->process.fds[i].node=RYZ_NS_TTY;
            root->process.fds[i].mode=2;
        }
    }
    ryz_world_attach(&root->process,&jobs->world);ryz_resource_exec_view(&root->process,"@entry");root->state=RUN;result->peak_tasks=1;
    ryz_cpu_init(&root->cpu,&root->process,&jobs->memories[0].memory,entry,stack,result);
    status=RYZ_VM_OK;
    while(group_live(jobs,root->process.tgid)){
        if(!ryz_network_budget(&jobs->world)){status=RYZ_JOB_NETWORK_LIMIT;break;}
        progress=0;
        if(config->terminal){
            jobs->terminal.waiting=jobs->terminal.signalled=0;
            /* Also poll during CPU-bound jobs so INTR and SUSP reach them. */
            progress=ryz_terminal_pump(&root->process,0);
            if(progress<0){status=RYZ_VM_BAD_INPUT;break;}
        }
        for(i=0;i<RYZ_JOB_TASKS && group_live(jobs,root->process.tgid);i++){
            Task *task=&jobs->tasks[i];
            if(task->state==FREE || task->state==ZOMBIE)continue;
            timer_poll(jobs,task);
            if(signal_deliver(jobs,task))progress=1;
            if(task->process.exited && task->state!=ZOMBIE){exited(jobs,task);progress=1;}
            if(task->state!=RUN)continue;
            for(q=0;q<RYZ_JOB_QUANTUM && task->state==RUN;q++){
                if((q&63)==0 && !ryz_network_budget(&jobs->world)){status=RYZ_JOB_NETWORK_LIMIT;goto done;}
                /* Threads also observe the group leader's timer. */
                if(task->leader || task->alarm_deadline)timer_poll(jobs,task);
                if(signal_deliver(jobs,task))progress=1;
                if(task->process.exited){exited(jobs,task);break;}
                if(task->state!=RUN)break;
                if(task->futex_restart.active && task->cpu.ip!=task->futex_restart.ip)task->futex_restart.active=0;
                task->cpu.m->process=&task->process;
                /* A syscall is the only way a quiet leader can acquire a
                 * timer, pending signal, new mapping or a yield during a turn.
                 * Keep the original single-step path for all other jobs. */
                if(!task->leader && task->process.ns.pid==task->process.tgid &&
                   !task->alarm_deadline && !task->signal_sequence && !task->process.generated_signals &&
                   !task->futex_restart.active && !task->cpu.m->file_count && !task->yielded)
                    status=ryz_cpu_slice(&task->cpu,&q,&jobs->world.clock);
                else
                    status=ryz_cpu_tick(&task->cpu);
                if(jobs->world.clock<UINT64_MAX)jobs->world.clock++;
                if(status==RYZ_CPU_MOVED){status=RYZ_VM_OK;progress=1;break;}
                if(status==RYZ_CPU_BLOCKED){task->blocked=1;result->blocked_syscalls++;status=RYZ_VM_OK;break;}
                if(status==RYZ_VM_MAP_ERROR && task->cpu.m->bus_valid){
                    SignalEvent event;uint64_t handler=little(RYZ_ACTION(&task->process,6),8);
                    memset(&event,0,sizeof(event));event.sig=7;event.code=2;event.address=task->cpu.m->bus_address;task->cpu.m->bus_valid=0;task->cpu.fault=0;
                    if(handler<=1 || (task->process.signal_mask & 64) || !signal_frame(task,&event))signal_fatal(jobs,task,7);
                    status=RYZ_VM_OK;
                }
                if(status!=RYZ_VM_OK)goto done;
                task->blocked=0;task->process.timerfd_wake=0;progress=1;
                if(task->process.exited){exited(jobs,task);break;}
                if(task->yielded){task->yielded=0;break;}
            }
        }
        if(!progress && !jobs->terminal.signalled){
            int waiting=0;
            for(i=0;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state==RUN && jobs->tasks[i].blocked)waiting=1;
            if(waiting && jobs->world.network){
                int idle=ryz_network_idle(&jobs->world);
                if(idle>0)continue;
                if(idle<0){status=RYZ_JOB_NETWORK_LIMIT;break;}
            }
            if(timer_advance(jobs))continue;
            if(jobs->terminal.waiting){
                int event=ryz_terminal_pump(&root->process,1);
                if(event>0)continue;
                if(event<0){status=RYZ_VM_BAD_INPUT;break;}
            }
            status=RYZ_JOB_DEADLOCK;break;
        }
    }
    if(root->state==ZOMBIE){result->exited=1;result->exit_status=(uint8_t)(root->term_signal?128+root->term_signal:root->process.exit_status);}
 done:
    if(jobs->world.network_failed)status=RYZ_JOB_NETWORK_LIMIT;
    result->pipe_bytes=jobs->world.pipe_bytes;
    result->mapped_peak=jobs->world.mapped_peak;result->unmapped_bytes=jobs->world.unmapped_bytes;
    result->arena_peak_bytes=jobs->arenas.peak;result->shared_peak_pages=jobs->world.shared_peak;
    for(i=0;i<RYZ_JOB_TASKS;i++)if(jobs->tasks[i].state!=FREE){futex_clear(&jobs->tasks[i]);ryz_world_close(&jobs->tasks[i].process,0);}
    for(i=0;i<RYZ_JOB_TASKS;i++)mm_release(jobs,&jobs->tasks[i]);
    if(config->filesystem && config->filesystem->output)fs_export(&jobs->world,config->filesystem);
    free(jobs);return status;
}
