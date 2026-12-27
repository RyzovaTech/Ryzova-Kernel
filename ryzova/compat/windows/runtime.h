/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZ_WINDOWS_RUNTIME_H
#define RYZ_WINDOWS_RUNTIME_H
#include "portable.h"
#define CW_MAX_FILE (4U*1024U*1024U)
#define CW_MAX_MEMORY (64U*1024U*1024U)
#define CW_STACK 65536U
#define CW_MAX_SECTIONS 16U
#define CW_MAX_IMPORTS 256U
#define CW_API_WORDS 8U
#define CW_RUNTIME_ABI_VERSION 2U
#define CW_MAX_STEPS 262144U
#define CW_TRACE_MAX_STEPS 16777216U
#define CW_TLS_LIMIT 4096U
#define CW_TLS_CALLBACKS 8U
#define CW_TLS_RESERVE 8192U
#define CW_TLS_RETURN (UINT64_MAX-1)
/* Interpreter-only. Never accepted by the regular PE planner. */
#define CW_PROFILE_CLI 4U
#define CW_PROFILE_DEFER_IMPORTS 1U
#define CW_PROFILE_OPAQUE_UNWIND 2U
#define CW_PROFILE_TRACE (CW_PROFILE_DEFER_IMPORTS|CW_PROFILE_OPAQUE_UNWIND)
#define CW_STEP_LIMIT(flags) ((flags)==CW_PROFILE_TRACE?CW_TRACE_MAX_STEPS:CW_MAX_STEPS)
#define CW_MISSING_IMPORT_BASE UINT64_C(0xffffffffff100000)
#define CW_R 1U
#define CW_W 2U
#define CW_X 4U
/* Recursive service/namespace references are opaque in the native linker
   signature, as with Plan 9 libc's Tzone. Their definitions remain checked
   normally by the compiler in each translation unit. */
typedef struct CwServices CwServices;
typedef struct CwFileNamespace CwFileNamespace;
#ifdef CW_PLAN9
#pragma incomplete CwServices
#pragma incomplete CwFileNamespace
#endif
/* All guest addresses are numbers. No host executable mappings or DLL calls. */
typedef struct CwSection { uint32_t rva, size, raw, bytes, permissions; } CwSection;
typedef struct CwImport { uint32_t iat, api, module_rva, name_rva; } CwImport;
typedef struct CwPlan {
    uint64_t preferred_base, base;
    uint32_t image_bytes, headers, entry, count, reloc_rva, reloc_bytes;
    CwSection sections[CW_MAX_SECTIONS];
    uint32_t import_count, api_mask, iat_rva, iat_bytes;
    CwImport imports[CW_MAX_IMPORTS];
    uint32_t tls_present, tls_rva, tls_bytes, tls_zero, tls_index, tls_count;
    uint32_t tls_callbacks[CW_TLS_CALLBACKS];
    uint32_t api_mask_high[CW_API_WORDS-1];
    uint32_t profile_flags, unresolved_imports;
} CwPlan;
enum CwStatus { CW_OK, CW_HEADER, CW_UNSUPPORTED, CW_BOUNDS, CW_MAPPING,
    CW_RELOCATION, CW_MEMORY, CW_OPCODE, CW_BUDGET, CW_ABI, CW_API, CW_DIVIDE, CW_CRT, CW_UNIMPLEMENTED };
typedef struct CwMachine {
    CwPlan plan;
    unsigned char *image, *stack;
    uint64_t stack_base, initial_sp, r[16], ip, flags;
    unsigned char xmm[16][16];
    uint32_t instructions, exit_code;
    int exited, status;
    uint32_t exit_kind; /* 0: bootstrap RET, 1: ExitProcess */
    struct CwServices *services;
    uint64_t last_guest_ip;
    uint32_t tls_next;
    uint32_t stop_import;
    uint16_t x87_control,x87_status,x87_tag,x87_opcode;
    uint64_t x87_ip,x87_dp;
    unsigned char x87[8][10];
    uint32_t mxcsr;
} CwMachine;
/* Read from a freshly opened descriptor. Caller closes fd and frees bytes.
   A successful read still requires normal admission. Negative means I/O error. */
enum CwInputMode { CW_INPUT_LEGACY, CW_INPUT_PREFIX, CW_INPUT_SECTIONS, CW_INPUT_CERTIFICATE };
typedef struct CwInput {
    unsigned char *bytes;
    size_t size;
    const char *error;
    /* Nonzero for original headers followed by raw data in section-table
       order, then any explicitly admitted certificate table. Use cw_plan_input and cw_load_input to preserve file offsets. */
    uint64_t section_file_size;
} CwInput;
int cw_read_image(int fd,int mode,CwInput *input);
int cw_plan_input(const CwInput *,uint64_t,CwPlan *,uint32_t);
int cw_load_input(const CwInput *,uint64_t,unsigned char *,size_t,CwMachine *,uint32_t);
/* No allocation, mapping or execution on admission failure. */
/* The diagnostic reports UINT32_MAX when no unsupported directory is identified. */
int cw_plan_diagnostic(const unsigned char *, size_t, uint64_t, CwPlan *, uint32_t *);
int cw_plan(const unsigned char *, size_t, uint64_t, CwPlan *);
int cw_plan_profile(const unsigned char *,size_t,uint64_t,CwPlan *,uint32_t);
/* Caller owns arena: exactly plan.image_bytes + CW_STACK required. */
int cw_load(const unsigned char *, size_t, uint64_t, unsigned char *, size_t, CwMachine *);
int cw_load_profile(const unsigned char *,size_t,uint64_t,unsigned char *,size_t,CwMachine *,uint32_t);
/* Rights checked for each access, including instruction fetch; no host syscall. */
int cw_read(CwMachine *, uint64_t, unsigned char *, size_t, unsigned int);
int cw_write(CwMachine *, uint64_t, const unsigned char *, size_t);
int cw_run(CwMachine *, uint32_t);
/* Execute one instruction using caller-initialized guest mappings. */
int cw_cpu_step(CwMachine *);
/* Optional per-step transfer for K3. NULL data means a permission probe.
 * The ordinary machine layout and contiguous memory path stay unchanged. */
typedef struct CwPageIO CwPageIO;
struct CwPageIO {
    void *context;
    int (*transfer)(void *,uint64_t,unsigned char *,size_t,unsigned);
    unsigned (*code_window)(void *,uint64_t,unsigned char *,unsigned);
};
int cw_cpu_paged(CwMachine *,CwPageIO *);
/* Retire a bounded register sequence or one checked scalar instruction.
 * count is the available budget on entry and instructions charged on return.
 * A pager selects the freestanding K3 ABI. Otherwise use the Darwin ABI. */
int cw_cpu_batch(CwMachine *,CwPageIO *,unsigned *count);
/* Trusted synthetic return handling; guest code cannot map these tokens. */
int cw_bootstrap_return(CwMachine *,uint64_t,uint64_t);
int cw_import_label(const unsigned char *,const CwPlan *,uint32_t,char *,char *);
const char *cw_status_name(int);
/* Trusted API code uses this only after validating rights and full spans. */
unsigned char *cw_memory(CwMachine *,uint64_t,size_t,unsigned int);
/* Optional W10 transport in a dedicated single-app Compact process.
 * The default NULL leaves the instruction unavailable. */
extern int (*cw_present)(const unsigned char *,unsigned int);
#endif
