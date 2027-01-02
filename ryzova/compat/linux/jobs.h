/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZ_LINUX_JOBS_H
#define RYZ_LINUX_JOBS_H
#include "process.h"
#define RYZ_JOB_TASKS RYZ_COW_SLOTS
#define RYZ_JOB_FORKS 32U
#define RYZ_JOB_EXECS 64U
#define RYZ_JOB_STEPS 16777216U
#define RYZ_JOB_LARGE_STEPS 134217728U
#define RYZ_JOB_APP_STEPS 536870912U
#define RYZ_JOB_QUANTUM 1024U
#define RYZ_JOB_NETWORK_LIMIT 11
#define RYZ_FS_SNAPSHOT_MAX (48U + RYZ_VFS_NODES*(80U+RYZ_NS_PATH_MAX+RYZ_LINUX_FILE_MAX))
typedef struct RyzFilesystemResources {
    const unsigned char *input;
    size_t input_size;
    unsigned char *output;
    size_t output_capacity,output_size;
} RyzFilesystemResources;
typedef struct RyzJobConfig {
    const RyzLinuxExec *execs;
    size_t exec_count;
    uint32_t max_steps;
    RyzLinuxRandom random;
    void *random_context;
    RyzFilesystemResources *filesystem;
    const RyzNetworkResources *network;
    const RyzFsResources *resources;
    uint64_t arena_bytes_max; /* 0 selects the profile default, including exec staging. */
    unsigned int root_tree; /* 0: historical /tmp, 1: isolated guest root. */
    const RyzElf64Source *source; /* Held until job completion. Exec grants stay buffered. */
    const RyzTerminalPort *terminal; /* NULL leaves standard input disconnected. */
    void (*release)(unsigned char *,size_t); /* Optional host discard for --vm. */
    unsigned int large,console_echoed,job_locks;
} RyzJobConfig;
size_t ryz_job_span(const RyzJobConfig *);
int ryz_job_arena(RyzJobConfig *,const char *);
int ryz_job_profile(const char *);
int ryz_job_budget(RyzJobConfig *,const char *,unsigned int);
int ryz_vm_run_jobs_elf(const unsigned char *,size_t,unsigned char *,size_t,
    RyzLinuxFiles *,const RyzProcessArgs *,const RyzJobConfig *,RyzLinuxWrite,void *,RyzVmResult *);
#endif
