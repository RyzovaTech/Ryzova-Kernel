/* SPDX-License-Identifier: GPL-3.0-only */
/* Generated from ryzova-foundations/compact-win-scale for the isolated pc64 build.
 * Regenerate with python3 scripts/compact_windows_foundations.py --generate.
 * Platform declarations and guest bindings are supplied by scale.c. */

/* Shared K10 PE reader */

/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared with the W14 host reader. A directory size bounds the descriptors,
 * and a section's actual file bytes independently bound every lookup. */
#ifndef RYZ_K10PE_H
#define RYZ_K10PE_H
/* SPDX-License-Identifier: GPL-3.0-only */
/* K10 metadata readers work on a bounded, caller-selected slice. The
 * callback must copy exactly n bytes or fail. No dependency is opened. */
#ifndef RYZ_K10READ_H
#define RYZ_K10READ_H
typedef unsigned long long K10Word;
typedef struct K10Input K10Input;
struct K10Input {
    void *context;
    int (*read)(void *, K10Word, unsigned char *, unsigned);
    K10Word size;
    unsigned bytes;
};

static int
k10get(K10Input *in, K10Word off, unsigned char *p, unsigned n)
{
    if(!n || off>in->size || n>in->size-off || n>4*1024*1024-in->bytes)
        return 0;
    in->bytes+=n;
    return in->read(in->context,off,p,n);
}

static unsigned
k10u32(unsigned char *p)
{
    return p[0] | (unsigned)p[1]<<8 | (unsigned)p[2]<<16 | (unsigned)p[3]<<24;
}

static K10Word
k10u64(unsigned char *p)
{
    return k10u32(p) | (K10Word)k10u32(p+4)<<32;
}
#endif

enum { K10Sections=96, K10Modules=256, K10Slots=16384, K10Name=256 };
typedef struct K10Section K10Section;
typedef struct K10Table K10Table;
struct K10Section {
    K10Word va, span, raw, bytes;
};
struct K10Table {
    unsigned modules,slots,ordinals,matched,missing,unknown;
};

/* Return the number of contiguous, file-backed bytes remaining. */
static K10Word
k10locate(K10Section *sections, unsigned count, K10Word va, K10Word *off)
{
    K10Section *s;
    unsigned i;

    for(i=0;i<count;i++){
        s=&sections[i];
        if(va>=s->va && va-s->va<s->bytes){
            *off=s->raw+(va-s->va);
            return s->bytes-(va-s->va);
        }
    }
    return 0;
}

static int
k10name(K10Input *in,K10Section *s,unsigned n,K10Word va,unsigned hint,char *out)
{
    K10Word off,left;
    unsigned i;
    unsigned char b;

    left=k10locate(s,n,va,&off);
    if(left<=hint)return 0;
    for(i=0;i<K10Name && i<left-hint;i++){
        if(!k10get(in,off+hint+i,&b,1))return 0;
        out[i]=b;
        if(!b)return i!=0;
        if(b<33 || b>126)return 0;
    }
    return 0;
}

static int
k10imports(K10Input *in,K10Section *s,unsigned n,unsigned rva,unsigned size,
           int delay,int strict,int (*lookup)(const char *,const char *),K10Table *t)
{
    unsigned char d[32],v[8];
    char module[K10Name],symbol[K10Name];
    K10Word pos=0,table=0,left,iat=0,iatleft,entry;
    unsigned width,i,j,name,ilt,first;
    int result;

    memset(t,0,sizeof *t);
    if(!rva && !size)return 1;
    width=delay?32:20;
    if(!rva || size<width || k10locate(s,n,rva,&pos)<size)return 0;
    for(i=0;i<=K10Modules && (i+1)*width<=size;i++){
        if(!k10get(in,pos+i*width,d,width))return 0;
        for(j=0;j<width && !d[j];j++)
            ;
        /* GNU ld may include a lone null record even without imports. */
        if(j==width)return 1;
        if(i==K10Modules || (delay && k10u32(d)!=1))return 0;
        name=k10u32(d+(delay?4:12));
        first=k10u32(d+(delay?12:16));
        ilt=k10u32(d+(delay?16:0));
        if(!delay && !ilt)ilt=first;
        if(!first || !ilt || !k10name(in,s,n,name,0,module))return 0;
        left=k10locate(s,n,ilt,&table);
        iatleft=k10locate(s,n,first,&iat);
        t->modules++;
        for(j=0;;j++){
            if((j+1)*8>left || (j+1)*8>iatleft || !k10get(in,table+8*j,v,8))return 0;
            entry=k10u64(v);
            if(!entry){
                if(!j)return 0;
                break;
            }
            if(t->slots>=K10Slots)return 0;
            t->slots++;
            if(entry>>63){
                if((entry&0x7fffffffffff0000ULL) || strict)return 0;
                t->ordinals++;
            }else{
                if(entry>0xffffffffULL || !k10name(in,s,n,entry,2,symbol))return 0;
                if(lookup){
                    result=lookup(module,symbol);
                    if(strict && result!=1)return 0;
                    if(result==1)t->matched++;
                    else if(result==0)t->missing++;
                    else t->unknown++;
                }
            }
        }
    }
    return 0;
}
#endif

/* W14 */

/* W14 raises structural limits from W13's 4 MiB / 256-slot / 4-DLL ceilings
 * to bounded streaming admission for PE32+ (32-bit SizeOfImage). */
#define RYZ_W14_DEFAULT_MAX_VIRTUAL_IMAGE  0xffffffffULL
#define RYZ_W14_MAX_SECTIONS               96U
#define RYZ_W14_MAX_IMPORT_MODULES         256U
#define RYZ_W14_MAX_IMPORT_SLOTS           16384U
#define RYZ_W14_MAX_DELAY_MODULES          256U
#define RYZ_W14_MAX_DELAY_SLOTS            16384U
#define RYZ_W14_MAX_RELOC_BLOCKS           65536U
#define RYZ_W14_MAX_PDATA_ENTRIES          524288U
#define RYZ_W14_MAX_NAME_LEN               256U

/* PE Data Directory indices */
#define RYZ_PE_DIR_EXPORT      0U
#define RYZ_PE_DIR_IMPORT      1U
#define RYZ_PE_DIR_RESOURCE    2U
#define RYZ_PE_DIR_EXCEPTION   3U
#define RYZ_PE_DIR_CERTIFICATE 4U  /* File offset, NOT RVA! */
#define RYZ_PE_DIR_BASERELOC   5U
#define RYZ_PE_DIR_TLS         9U
#define RYZ_PE_DIR_IAT         12U
#define RYZ_PE_DIR_DELAY_IMPORT 13U
#define RYZ_PE_DIR_CLR         14U

/* Subsystem values */
#define RYZ_PE_SUBSYSTEM_GUI   2U
#define RYZ_PE_SUBSYSTEM_CUI   3U

/* Status codes */
typedef enum ryz_w14_status {
    RYZ_W14_OK = 0,
    RYZ_W14_ERR_IO = 1,
    RYZ_W14_ERR_BAD_MAGIC = 2,
    RYZ_W14_ERR_BAD_ARCH = 3,
    RYZ_W14_ERR_BAD_OPT_HEADER = 4,
    RYZ_W14_ERR_SUBSYSTEM_DENIED = 5,
    RYZ_W14_ERR_IMAGE_TOO_LARGE = 6,
    RYZ_W14_ERR_BAD_ALIGNMENT = 7,
    RYZ_W14_ERR_BAD_SECTION = 8,
    RYZ_W14_ERR_WX_SECTION = 9,
    RYZ_W14_ERR_SECTION_OVERLAP = 10,
    RYZ_W14_ERR_BAD_ENTRYPOINT = 11,
    RYZ_W14_ERR_BAD_CERT_DIR = 12,
    RYZ_W14_ERR_BAD_RELOC = 13,
    RYZ_W14_ERR_BAD_TLS = 14,
    RYZ_W14_ERR_BAD_PDATA = 15,
    RYZ_W14_ERR_BAD_IMPORT = 16,
    RYZ_W14_ERR_BAD_DELAY_IMPORT = 17,
    RYZ_W14_ERR_CLR_UNSUPPORTED = 18,
    RYZ_W14_ERR_OVERFLOW = 19,
    RYZ_W14_ERR_LIMIT = 20
} ryz_w14_status_t;

/* Admission policy (fail-closed defaults) */
typedef struct ryz_w14_policy {
    uint64_t max_virtual_image; /* 0 => RYZ_W14_DEFAULT_MAX_VIRTUAL_IMAGE */
    uint8_t  allow_gui;         /* 0 => reject GUI subsystem 2 */
    uint8_t  allow_delay_load;  /* 1 => parse delay imports as lazy stubs */
    uint8_t  allow_relocs;      /* 1 => validate base relocation directory */
    uint8_t  allow_tls;         /* 1 => validate static TLS directory */
    uint8_t  allow_pdata;       /* 1 => validate sorted .pdata SEH table */
    uint8_t  allow_cert_meta;   /* 1 => parse cert bounds (always unverified) */
    uint8_t  strict_imports;    /* 1 => fail if any normal import missing */
} ryz_w14_policy_t;

typedef struct ryz_w14_section {
    char     name[9];
    uint64_t virtual_address;
    uint64_t virtual_size;
    uint64_t raw_offset;
    uint64_t raw_size;
    uint32_t characteristics;
} ryz_w14_section_t;

typedef struct ryz_w14_report {
    ryz_w14_status_t status;
    uint64_t file_size;
    uint64_t image_base;
    uint64_t size_of_image;
    uint32_t size_of_headers;
    uint32_t section_alignment;
    uint32_t entry_rva;
    uint16_t subsystem;
    uint16_t section_count;
    uint32_t metadata_bytes_read; /* Actual bytes read from disk (streaming) */

    /* Certificate directory (metadata only — never claims trust) */
    uint8_t  has_cert_table;
    uint64_t cert_file_offset;
    uint32_t cert_size;
    uint8_t  cert_signature_verified; /* Always 0 in W14 */

    /* Relocations */
    uint8_t  has_relocs;
    uint32_t reloc_blocks;
    uint32_t reloc_entries_dir64;
    uint32_t reloc_entries_pad;

    /* Static TLS */
    uint8_t  has_tls;
    uint64_t tls_raw_size;
    uint8_t  tls_has_callbacks;

    /* Exception / .pdata SEH */
    uint8_t  has_pdata;
    uint32_t pdata_entries;
    uint8_t  pdata_sorted;

    /* Normal imports */
    uint32_t import_modules;
    uint32_t import_slots_total;
    uint32_t import_ordinals;
    uint32_t import_matched;
    uint32_t import_missing_export;
    uint32_t import_unknown_module;

    /* Delay-load imports (lazy stubs) */
    uint32_t delay_modules;
    uint32_t delay_slots_total;
    uint32_t delay_ordinals;
    uint32_t delay_lazy_stubs_planned;

    /* Fail-closed honesty flag */
    uint8_t  code_exe_qualified; /* Always 0 until real Code.exe executes */
} ryz_w14_report_t;

const char *ryz_w14_status_str(ryz_w14_status_t st);

/* Streaming PE32+ admission over an open POSIX file descriptor.
 * Never maps or reads the entire file into RAM. */
ryz_w14_status_t ryz_w14_inspect_fd(
    int fd,
    uint64_t file_size,
    const ryz_w14_policy_t *policy,
    ryz_w14_report_t *out
);

/* Case-insensitive helper checking whether a module/symbol pair exists in
 * the bounded Compact Windows W14 baseline registry. */
int ryz_w14_registry_lookup(const char *module_name, const char *export_name);

#define IMAGE_SCN_MEM_EXECUTE 0x20000000U
#define IMAGE_SCN_MEM_WRITE   0x80000000U
#define IMAGE_FILE_MACHINE_AMD64 0x8664U
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x020BU
#define IMAGE_ORDINAL_FLAG64  0x8000000000000000ULL

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p) {
    return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32);
}

static int add_u64_ovf(uint64_t a, uint64_t b, uint64_t *out) {
    if (UINT64_MAX - a < b) return 1;
    *out = a + b;
    return 0;
}

static int is_pow2_u32(uint32_t v) {
    return v != 0U && (v & (v - 1U)) == 0U;
}

static int pread_exact(
    int fd,
    uint64_t file_size,
    uint64_t offset,
    void *buf,
    size_t len,
    uint32_t *bytes_read_acc
) {
    uint64_t end = 0;
    if ((bytes_read_acc && len > (16U << 20) - *bytes_read_acc) ||
        add_u64_ovf(offset, (uint64_t)len, &end) || end > file_size) {
        return -1;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, dst + done, len - done, (off_t)(offset + done));
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    if (bytes_read_acc) {
        *bytes_read_acc += (uint32_t)done;
    }
    return 0;
}

static int rva_to_offset(
    const ryz_w14_section_t *secs,
    uint16_t sec_count,
    uint32_t size_of_headers,
    uint64_t rva,
    uint64_t len,
    uint64_t *file_off_out
) {
    uint64_t rva_end = 0;
    if (add_u64_ovf(rva, len, &rva_end)) return -1;

    if (rva < size_of_headers) {
        if (rva_end > size_of_headers) return -1;
        *file_off_out = rva;
        return 0;
    }

    for (uint16_t i = 0; i < sec_count; i++) {
        uint64_t va = secs[i].virtual_address;
        uint64_t raw_span = secs[i].raw_size;
        uint64_t sec_raw_end = 0;
        if (add_u64_ovf(va, raw_span, &sec_raw_end)) return -1;
        if (rva >= va && rva_end <= sec_raw_end) {
            uint64_t delta = rva - va;
            return add_u64_ovf(secs[i].raw_offset, delta, file_off_out) ? -1 : 0;
        }
    }
    return -1;
}

static int rva_in_virtual_image(
    const ryz_w14_section_t *secs,
    uint16_t sec_count,
    uint64_t size_of_image,
    uint64_t rva,
    uint64_t len
) {
    uint64_t end = 0;
    if (add_u64_ovf(rva, len, &end) || end > size_of_image) return 0;
    for (uint16_t i = 0; i < sec_count; i++) {
        uint64_t span = secs[i].virtual_size > secs[i].raw_size
                            ? secs[i].virtual_size
                            : secs[i].raw_size;
        uint64_t s_end = 0;
        if (add_u64_ovf(secs[i].virtual_address, span, &s_end)) return 0;
        if (rva >= secs[i].virtual_address && end <= s_end) return 1;
    }
    return 0;
}

static int import_read(void *ctx, K10Word off, unsigned char *dst, unsigned n) {
    return pread_exact(*(int *)ctx, UINT64_MAX, off, dst, n, NULL) == 0;
}

/* Bounded baseline Compact Windows registry (matches existing W1-W12 console subset).
 * Missing GUI/multi-process APIs intentionally remain unregistered until W16-W18. */
static const char *const k_kernel32_exports[] = {
    "CloseHandle", "CreateFileW", "DeleteFileW", "ExitProcess",
    "FlushFileBuffers", "GetACP", "GetCommandLineA", "GetCommandLineW",
    "GetConsoleMode", "GetConsoleOutputCP", "GetCurrentProcess",
    "GetCurrentProcessId", "GetCurrentThreadId", "GetEnvironmentStringsW",
    "GetEnvironmentVariableW", "GetFileSizeEx", "GetFileType", "GetLastError",
    "GetModuleHandleW", "GetProcessHeap", "GetStdHandle",
    "GetSystemTimeAsFileTime", "HeapAlloc", "HeapFree", "HeapReAlloc",
    "IsDebuggerPresent", "IsProcessorFeaturePresent", "MultiByteToWideChar",
    "QueryPerformanceCounter", "QueryPerformanceFrequency", "ReadConsoleW",
    "ReadFile", "SetConsoleMode", "SetFilePointerEx", "SetLastError",
    "SetStdHandle", "UnhandledExceptionFilter", "VirtualAlloc", "VirtualFree",
    "WideCharToMultiByte", "WriteConsoleW", "WriteFile"
};

static const char *const k_ucrt_exports[] = {
    "_close", "_exit", "_fdopen", "_fstat64", "_isatty",
    "_open", "_read", "_stat64", "abort", "exit", "fclose",
    "fflush", "fprintf", "free", "malloc", "realloc"
};

static const char *const k_known_modules[] = {
    "kernel32.dll", "ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
    "api-ms-win-crt-stdio-l1-1-0.dll", "api-ms-win-crt-heap-l1-1-0.dll"
};

static int str_in_list(const char *s, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (strcmp(s, list[i]) == 0) return 1;
    }
    return 0;
}

static int module_is_known(const char *mod) {
    for (size_t i = 0; i < sizeof(k_known_modules) / sizeof(k_known_modules[0]); i++) {
        if (strcasecmp(mod, k_known_modules[i]) == 0) return 1;
    }
    return 0;
}

/* Returns: 1=matched, 0=missing export in known module, -1=unknown module */
int ryz_w14_registry_lookup(const char *module_name, const char *export_name) {
    if (!module_name || !export_name) return -1;
    if (!module_is_known(module_name)) return -1;
    if (strcasecmp(module_name, "kernel32.dll") == 0) {
        return str_in_list(export_name, k_kernel32_exports,
                           sizeof(k_kernel32_exports) / sizeof(k_kernel32_exports[0]));
    }
    return str_in_list(export_name, k_ucrt_exports,
                       sizeof(k_ucrt_exports) / sizeof(k_ucrt_exports[0]));
}

const char *ryz_w14_status_str(ryz_w14_status_t st) {
    switch (st) {
        case RYZ_W14_OK: return "OK";
        case RYZ_W14_ERR_IO: return "ERR_IO";
        case RYZ_W14_ERR_BAD_MAGIC: return "ERR_BAD_MAGIC";
        case RYZ_W14_ERR_BAD_ARCH: return "ERR_BAD_ARCH";
        case RYZ_W14_ERR_BAD_OPT_HEADER: return "ERR_BAD_OPT_HEADER";
        case RYZ_W14_ERR_SUBSYSTEM_DENIED: return "ERR_SUBSYSTEM_DENIED";
        case RYZ_W14_ERR_IMAGE_TOO_LARGE: return "ERR_IMAGE_TOO_LARGE";
        case RYZ_W14_ERR_BAD_ALIGNMENT: return "ERR_BAD_ALIGNMENT";
        case RYZ_W14_ERR_BAD_SECTION: return "ERR_BAD_SECTION";
        case RYZ_W14_ERR_WX_SECTION: return "ERR_WX_SECTION";
        case RYZ_W14_ERR_SECTION_OVERLAP: return "ERR_SECTION_OVERLAP";
        case RYZ_W14_ERR_BAD_ENTRYPOINT: return "ERR_BAD_ENTRYPOINT";
        case RYZ_W14_ERR_BAD_CERT_DIR: return "ERR_BAD_CERT_DIR";
        case RYZ_W14_ERR_BAD_RELOC: return "ERR_BAD_RELOC";
        case RYZ_W14_ERR_BAD_TLS: return "ERR_BAD_TLS";
        case RYZ_W14_ERR_BAD_PDATA: return "ERR_BAD_PDATA";
        case RYZ_W14_ERR_BAD_IMPORT: return "ERR_BAD_IMPORT";
        case RYZ_W14_ERR_BAD_DELAY_IMPORT: return "ERR_BAD_DELAY_IMPORT";
        case RYZ_W14_ERR_CLR_UNSUPPORTED: return "ERR_CLR_UNSUPPORTED";
        case RYZ_W14_ERR_OVERFLOW: return "ERR_OVERFLOW";
        case RYZ_W14_ERR_LIMIT: return "ERR_LIMIT";
        default: return "ERR_UNKNOWN";
    }
}

typedef struct data_dir {
    uint32_t va;
    uint32_t size;
} data_dir_t;

ryz_w14_status_t ryz_w14_inspect_fd(
    int fd,
    uint64_t file_size,
    const ryz_w14_policy_t *policy,
    ryz_w14_report_t *out
) {
    if (!out || !policy || fd < 0) {
        return RYZ_W14_ERR_IO;
    }
    memset(out, 0, sizeof(*out));
    out->file_size = file_size;
    out->cert_signature_verified = 0;
    out->code_exe_qualified = 0;

    uint64_t max_vimg = policy->max_virtual_image
                            ? policy->max_virtual_image
                            : RYZ_W14_DEFAULT_MAX_VIRTUAL_IMAGE;

    /* 1. DOS header */
    uint8_t dos[64];
    if (pread_exact(fd, file_size, 0, dos, sizeof(dos), &out->metadata_bytes_read) != 0) {
        out->status = RYZ_W14_ERR_BAD_MAGIC;
        return out->status;
    }
    if (dos[0] != 'M' || dos[1] != 'Z') {
        out->status = RYZ_W14_ERR_BAD_MAGIC;
        return out->status;
    }
    uint32_t pe_off = rd_u32(dos + 0x3C);
    if (pe_off < 64U) {
        out->status = RYZ_W14_ERR_BAD_MAGIC;
        return out->status;
    }

    /* 2. PE signature + COFF header */
    uint8_t pe_coff[24];
    if (pread_exact(fd, file_size, pe_off, pe_coff, sizeof(pe_coff), &out->metadata_bytes_read) != 0) {
        out->status = RYZ_W14_ERR_BAD_MAGIC;
        return out->status;
    }
    if (pe_coff[0] != 'P' || pe_coff[1] != 'E' || pe_coff[2] != 0 || pe_coff[3] != 0) {
        out->status = RYZ_W14_ERR_BAD_MAGIC;
        return out->status;
    }
    uint16_t machine = rd_u16(pe_coff + 4);
    uint16_t num_sections = rd_u16(pe_coff + 6);
    uint16_t opt_size = rd_u16(pe_coff + 20);
    if (machine != IMAGE_FILE_MACHINE_AMD64) {
        out->status = RYZ_W14_ERR_BAD_ARCH;
        return out->status;
    }
    if (num_sections == 0 || num_sections > RYZ_W14_MAX_SECTIONS) {
        out->status = RYZ_W14_ERR_BAD_SECTION;
        return out->status;
    }
    if (opt_size < 112U || opt_size > 4096U) {
        out->status = RYZ_W14_ERR_BAD_OPT_HEADER;
        return out->status;
    }

    /* 3. Optional header (PE32+) */
    uint8_t opt[512];
    size_t read_opt = opt_size < sizeof(opt) ? opt_size : sizeof(opt);
    uint64_t opt_off = (uint64_t)pe_off + 24ULL;
    if (pread_exact(fd, file_size, opt_off, opt, read_opt, &out->metadata_bytes_read) != 0) {
        out->status = RYZ_W14_ERR_BAD_OPT_HEADER;
        return out->status;
    }
    if (rd_u16(opt + 0) != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        out->status = RYZ_W14_ERR_BAD_OPT_HEADER;
        return out->status;
    }

    out->entry_rva = rd_u32(opt + 16);
    out->image_base = rd_u64(opt + 24);
    out->section_alignment = rd_u32(opt + 32);
    uint32_t file_alignment = rd_u32(opt + 36);
    out->size_of_image = rd_u32(opt + 56);
    out->size_of_headers = rd_u32(opt + 60);
    out->subsystem = rd_u16(opt + 68);
    uint32_t num_dirs = rd_u32(opt + 108);

    if (out->subsystem == RYZ_PE_SUBSYSTEM_GUI) {
        if (!policy->allow_gui) {
            out->status = RYZ_W14_ERR_SUBSYSTEM_DENIED;
            return out->status;
        }
    } else if (out->subsystem != RYZ_PE_SUBSYSTEM_CUI) {
        out->status = RYZ_W14_ERR_SUBSYSTEM_DENIED;
        return out->status;
    }

    if (!is_pow2_u32(out->section_alignment) || out->section_alignment < 4096U ||
        !is_pow2_u32(file_alignment) || file_alignment < 512U ||
        out->size_of_headers == 0U ||
        (out->size_of_image % out->section_alignment) != 0U) {
        out->status = RYZ_W14_ERR_BAD_ALIGNMENT;
        return out->status;
    }
    if (out->size_of_image == 0 || out->size_of_image > max_vimg) {
        out->status = RYZ_W14_ERR_IMAGE_TOO_LARGE;
        return out->status;
    }

    if (num_dirs > 16 || 112 + num_dirs * 8 > read_opt ||
        out->size_of_headers > file_size || out->size_of_headers > out->size_of_image ||
        opt_off + opt_size + 40ULL * num_sections > out->size_of_headers)
        return out->status = RYZ_W14_ERR_BAD_OPT_HEADER;
    data_dir_t dirs[16];
    memset(dirs, 0, sizeof(dirs));
    uint32_t avail_dirs = num_dirs < 16U ? num_dirs : 16U;
    for (uint32_t i = 0; i < avail_dirs; i++) {
        size_t pos = 112U + (size_t)i * 8U;
        if (pos + 8U > read_opt) break;
        dirs[i].va = rd_u32(opt + pos);
        dirs[i].size = rd_u32(opt + pos + 4);
        if ((!dirs[i].size) != (!dirs[i].va))
            return out->status = RYZ_W14_ERR_BAD_OPT_HEADER;
    }

    if (dirs[RYZ_PE_DIR_CLR].va != 0 || dirs[RYZ_PE_DIR_CLR].size != 0) {
        out->status = RYZ_W14_ERR_CLR_UNSUPPORTED;
        return out->status;
    }

    /* 4. Section headers + W^X / overlap / bounds checks */
    ryz_w14_section_t secs[RYZ_W14_MAX_SECTIONS];
    memset(secs, 0, sizeof(secs));
    uint64_t sec_table_off = opt_off + (uint64_t)opt_size;
    uint64_t sec_table_bytes = (uint64_t)num_sections * 40ULL;
    if (sec_table_off + sec_table_bytes > out->size_of_headers) {
        out->status = RYZ_W14_ERR_BAD_SECTION;
        return out->status;
    }
    for (uint16_t i = 0; i < num_sections; i++) {
        uint8_t sh[40];
        if (pread_exact(fd, file_size, sec_table_off + (uint64_t)i * 40ULL,
                        sh, sizeof(sh), &out->metadata_bytes_read) != 0) {
            out->status = RYZ_W14_ERR_BAD_SECTION;
            return out->status;
        }
        memcpy(secs[i].name, sh, 8);
        secs[i].name[8] = '\0';
        secs[i].virtual_size = rd_u32(sh + 8);
        secs[i].virtual_address = rd_u32(sh + 12);
        secs[i].raw_size = rd_u32(sh + 16);
        secs[i].raw_offset = rd_u32(sh + 20);
        secs[i].characteristics = rd_u32(sh + 36);

        if ((secs[i].characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)) ==
            (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)) {
            out->status = RYZ_W14_ERR_WX_SECTION;
            return out->status;
        }
        if ((secs[i].virtual_address % out->section_alignment) != 0 ||
            secs[i].virtual_address < out->size_of_headers) {
            out->status = RYZ_W14_ERR_BAD_SECTION;
            return out->status;
        }
        uint64_t vspan = secs[i].virtual_size > secs[i].raw_size
                             ? secs[i].virtual_size
                             : secs[i].raw_size;
        uint64_t vend = 0;
        if (add_u64_ovf(secs[i].virtual_address, vspan, &vend) || vend > out->size_of_image) {
            out->status = RYZ_W14_ERR_BAD_SECTION;
            return out->status;
        }
        if (secs[i].raw_size > 0) {
            uint64_t rend = 0;
            if (secs[i].raw_offset < out->size_of_headers ||
                add_u64_ovf(secs[i].raw_offset, secs[i].raw_size, &rend) || rend > file_size) {
                out->status = RYZ_W14_ERR_BAD_SECTION;
                return out->status;
            }
        }
        for (uint16_t j = 0; j < i; j++) {
            if (secs[i].raw_size && secs[j].raw_size &&
                secs[i].raw_offset < secs[j].raw_offset + secs[j].raw_size &&
                secs[j].raw_offset < secs[i].raw_offset + secs[i].raw_size)
                return out->status = RYZ_W14_ERR_SECTION_OVERLAP;
            uint64_t jspan = secs[j].virtual_size > secs[j].raw_size
                                 ? secs[j].virtual_size
                                 : secs[j].raw_size;
            uint64_t jend = secs[j].virtual_address + jspan;
            if (secs[i].virtual_address < jend && secs[j].virtual_address < vend) {
                out->status = RYZ_W14_ERR_SECTION_OVERLAP;
                return out->status;
            }
        }
    }
    out->section_count = num_sections;

    /* 5. Entrypoint must fall in an executable section */
    if (out->entry_rva != 0) {
        int entry_ok = 0;
        for (uint16_t i = 0; i < num_sections; i++) {
            uint64_t span = secs[i].virtual_size > secs[i].raw_size
                                ? secs[i].virtual_size
                                : secs[i].raw_size;
            if (out->entry_rva >= secs[i].virtual_address &&
                out->entry_rva < secs[i].virtual_address + span &&
                (secs[i].characteristics & IMAGE_SCN_MEM_EXECUTE)) {
                entry_ok = 1;
                break;
            }
        }
        if (!entry_ok) {
            out->status = RYZ_W14_ERR_BAD_ENTRYPOINT;
            return out->status;
        }
    }

    /* 6. Certificate table (DataDirectory[4] is a RAW FILE OFFSET, never RVA) */
    if (dirs[RYZ_PE_DIR_CERTIFICATE].va != 0 || dirs[RYZ_PE_DIR_CERTIFICATE].size != 0) {
        uint64_t coff = dirs[RYZ_PE_DIR_CERTIFICATE].va;
        uint32_t csize = dirs[RYZ_PE_DIR_CERTIFICATE].size;
        uint64_t cend = 0;
        if (!policy->allow_cert_meta || csize < 8U ||
            add_u64_ovf(coff, csize, &cend) || cend > file_size) {
            out->status = RYZ_W14_ERR_BAD_CERT_DIR;
            return out->status;
        }
        uint8_t wh[8];
        if (pread_exact(fd, file_size, coff, wh, sizeof(wh), &out->metadata_bytes_read) != 0) {
            out->status = RYZ_W14_ERR_BAD_CERT_DIR;
            return out->status;
        }
        uint32_t dw_len = rd_u32(wh);
        if (dw_len < 8U || dw_len > csize) {
            out->status = RYZ_W14_ERR_BAD_CERT_DIR;
            return out->status;
        }
        out->has_cert_table = 1;
        out->cert_file_offset = coff;
        out->cert_size = csize;
        out->cert_signature_verified = 0; /* Never pretend signature is verified */
    }

    /* 7. Base Relocations (DataDirectory[5]) */
    if (dirs[RYZ_PE_DIR_BASERELOC].va != 0 && dirs[RYZ_PE_DIR_BASERELOC].size != 0) {
        if (!policy->allow_relocs) {
            out->status = RYZ_W14_ERR_BAD_RELOC;
            return out->status;
        }
        uint64_t rel_off = 0;
        if (rva_to_offset(secs, num_sections, out->size_of_headers,
                          dirs[RYZ_PE_DIR_BASERELOC].va,
                          dirs[RYZ_PE_DIR_BASERELOC].size, &rel_off) != 0) {
            out->status = RYZ_W14_ERR_BAD_RELOC;
            return out->status;
        }
        uint32_t pos = 0;
        while (pos < dirs[RYZ_PE_DIR_BASERELOC].size) {
            if (out->reloc_blocks >= RYZ_W14_MAX_RELOC_BLOCKS ||
                dirs[RYZ_PE_DIR_BASERELOC].size - pos < 8U) {
                out->status = RYZ_W14_ERR_BAD_RELOC;
                return out->status;
            }
            uint8_t bh[8];
            if (pread_exact(fd, file_size, rel_off + pos, bh, 8, &out->metadata_bytes_read) != 0) {
                out->status = RYZ_W14_ERR_BAD_RELOC;
                return out->status;
            }
            uint32_t page_rva = rd_u32(bh);
            uint32_t blk_size = rd_u32(bh + 4);
            if (blk_size < 8U || (blk_size & 1U) != 0U ||
                blk_size > dirs[RYZ_PE_DIR_BASERELOC].size - pos ||
                page_rva >= out->size_of_image) {
                out->status = RYZ_W14_ERR_BAD_RELOC;
                return out->status;
            }
            uint32_t entries = (blk_size - 8U) / 2U;
            for (uint32_t e = 0; e < entries; e++) {
                uint8_t ent[2];
                if (pread_exact(fd, file_size, rel_off + pos + 8U + e * 2U,
                                ent, 2, &out->metadata_bytes_read) != 0) {
                    out->status = RYZ_W14_ERR_BAD_RELOC;
                    return out->status;
                }
                uint16_t val = rd_u16(ent);
                uint16_t type = (uint16_t)(val >> 12);
                if (type == 0) out->reloc_entries_pad++;
                else if (type == 10) out->reloc_entries_dir64++;
            }
            out->reloc_blocks++;
            pos += blk_size;
        }
        out->has_relocs = 1;
    }

    /* 8. Static TLS Directory (DataDirectory[9]) */
    if (dirs[RYZ_PE_DIR_TLS].va != 0 && dirs[RYZ_PE_DIR_TLS].size != 0) {
        if (!policy->allow_tls || dirs[RYZ_PE_DIR_TLS].size < 40U) {
            out->status = RYZ_W14_ERR_BAD_TLS;
            return out->status;
        }
        uint64_t tls_off = 0;
        if (rva_to_offset(secs, num_sections, out->size_of_headers,
                          dirs[RYZ_PE_DIR_TLS].va, 40U, &tls_off) != 0) {
            out->status = RYZ_W14_ERR_BAD_TLS;
            return out->status;
        }
        uint8_t td[40];
        if (pread_exact(fd, file_size, tls_off, td, sizeof(td), &out->metadata_bytes_read) != 0) {
            out->status = RYZ_W14_ERR_BAD_TLS;
            return out->status;
        }
        uint64_t start_va = rd_u64(td + 0);
        uint64_t end_va = rd_u64(td + 8);
        uint64_t idx_va = rd_u64(td + 16);
        uint64_t cb_va = rd_u64(td + 24);
        if (start_va < out->image_base || end_va < start_va || idx_va < out->image_base) {
            out->status = RYZ_W14_ERR_BAD_TLS;
            return out->status;
        }
        uint64_t rsz = end_va - start_va;
        if (rsz > 0 && !rva_in_virtual_image(secs, num_sections, out->size_of_image,
                                             start_va - out->image_base, rsz)) {
            out->status = RYZ_W14_ERR_BAD_TLS;
            return out->status;
        }
        if (!rva_in_virtual_image(secs, num_sections, out->size_of_image,
                                  idx_va - out->image_base, 4)) {
            out->status = RYZ_W14_ERR_BAD_TLS;
            return out->status;
        }
        if (cb_va != 0) {
            if (cb_va < out->image_base ||
                !rva_in_virtual_image(secs, num_sections, out->size_of_image,
                                      cb_va - out->image_base, 8)) {
                out->status = RYZ_W14_ERR_BAD_TLS;
                return out->status;
            }
            out->tls_has_callbacks = 1;
        }
        out->has_tls = 1;
        out->tls_raw_size = rsz;
    }

    /* 9. Exception / .pdata SEH Table (DataDirectory[3]) */
    if (dirs[RYZ_PE_DIR_EXCEPTION].va != 0 && dirs[RYZ_PE_DIR_EXCEPTION].size != 0) {
        if (!policy->allow_pdata || (dirs[RYZ_PE_DIR_EXCEPTION].size % 12U) != 0U) {
            out->status = RYZ_W14_ERR_BAD_PDATA;
            return out->status;
        }
        uint32_t count = dirs[RYZ_PE_DIR_EXCEPTION].size / 12U;
        if (count > RYZ_W14_MAX_PDATA_ENTRIES) {
            out->status = RYZ_W14_ERR_LIMIT;
            return out->status;
        }
        uint64_t pd_off = 0;
        if (rva_to_offset(secs, num_sections, out->size_of_headers,
                          dirs[RYZ_PE_DIR_EXCEPTION].va,
                          dirs[RYZ_PE_DIR_EXCEPTION].size, &pd_off) != 0) {
            out->status = RYZ_W14_ERR_BAD_PDATA;
            return out->status;
        }
        uint32_t prev_begin = 0;
        uint8_t sorted = 1;
        for (uint32_t i = 0; i < count; i++) {
            uint8_t rf[12];
            if (pread_exact(fd, file_size, pd_off + (uint64_t)i * 12ULL,
                            rf, 12, &out->metadata_bytes_read) != 0) {
                out->status = RYZ_W14_ERR_BAD_PDATA;
                return out->status;
            }
            uint32_t beg = rd_u32(rf);
            uint32_t end = rd_u32(rf + 4);
            uint32_t unwind = rd_u32(rf + 8);
            if (beg >= end || end > out->size_of_image || unwind >= out->size_of_image) {
                out->status = RYZ_W14_ERR_BAD_PDATA;
                return out->status;
            }
            if (i > 0 && beg < prev_begin) {
                sorted = 0;
            }
            prev_begin = beg;
        }
        if (!sorted) {
            out->status = RYZ_W14_ERR_BAD_PDATA;
            return out->status;
        }
        out->has_pdata = 1;
        out->pdata_entries = count;
        out->pdata_sorted = sorted;
    }

    /* 10. Normal Import Table (DataDirectory[1]) — breaks W13 256-slot limit */
    K10Section sections[K10Sections];
    K10Input in = {&fd, import_read, file_size, 0};
    K10Table normal, delay;
    for (unsigned i = 0; i < num_sections; i++) {
        sections[i].va = secs[i].virtual_address;
        sections[i].raw = secs[i].raw_offset;
        sections[i].bytes = secs[i].raw_size;
    }
    if (!k10imports(&in, sections, num_sections, dirs[1].va, dirs[1].size, 0,
                    policy->strict_imports, ryz_w14_registry_lookup, &normal))
        return out->status = RYZ_W14_ERR_BAD_IMPORT;
    if ((!policy->allow_delay_load && dirs[13].va) ||
        !k10imports(&in, sections, num_sections, dirs[13].va, dirs[13].size, 1,
                    0, NULL, &delay))
        return out->status = RYZ_W14_ERR_BAD_DELAY_IMPORT;
    out->metadata_bytes_read += in.bytes;
    out->import_modules = normal.modules;
    out->import_slots_total = normal.slots;
    out->import_ordinals = normal.ordinals;
    out->import_matched = normal.matched;
    out->import_missing_export = normal.missing;
    out->import_unknown_module = normal.unknown;
    out->delay_modules = delay.modules;
    out->delay_slots_total = delay.slots;
    out->delay_ordinals = delay.ordinals;
    out->delay_lazy_stubs_planned = delay.slots;
    return out->status = RYZ_W14_OK;
}

/* W15 */

#define RYZ_W15_PAGE_SIZE 4096U
#define RYZ_W15_PAGE_SHIFT 12U

/* K8-compatible 24-byte sparse dirty-page record (8B window) */
typedef struct ryz_w15_sparse_rec {
    uint64_t vpn_and_off; /* upper 52 bits = vpn, low 12 bits = byte offset [0..4088] */
    struct ryz_w15_sparse_rec *next;
    uint8_t  bytes[8];
} ryz_w15_sparse_rec_t;



typedef enum ryz_w15_status {
    RYZ_W15_OK = 0,
    RYZ_W15_ERR_ARG = 1,
    RYZ_W15_ERR_OOB = 2,
    RYZ_W15_ERR_OOM = 3,
    RYZ_W15_ERR_IO = 4,
    RYZ_W15_ERR_SWAP_QUOTA = 5,
    RYZ_W15_ERR_CORRUPT_SWAP = 6
} ryz_w15_status_t;

typedef struct ryz_w15_stats {
    uint64_t faults;
    uint64_t clean_loads;
    uint64_t clean_evictions;
    uint64_t sparse_packs;
    uint64_t sparse_restores;
    uint64_t swap_spills;
    uint64_t swap_restores;
    uint64_t swap_raw_bytes;
    uint64_t swap_stored_bytes;
    uint64_t swap_peak_bytes;
    uint64_t peak_frames;
    uint64_t live_frames;
    uint64_t live_sparse;
    uint64_t live_swap;
} ryz_w15_stats_t;

typedef struct ryz_w15_pager ryz_w15_pager_t;

/* Creates a 64-bit demand pager spanning [0, virtual_limit_bytes).
 * backing_fd: optional read-only image file (-1 for anonymous zero space).
 * swap_fd: optional read-write swap backing file (-1 disables Tier B swap).
 * max_frames: resident 4 KiB frame cap (enforces tight RAM budget).
 * swap_quota_bytes: maximum bytes written to swap_fd (0 => unlimited). */
ryz_w15_pager_t *ryz_w15_create(
    uint64_t virtual_limit_bytes,
    uint32_t max_frames,
    int backing_fd,
    uint64_t backing_size,
    int swap_fd,
    uint64_t swap_quota_bytes
);

void ryz_w15_destroy(ryz_w15_pager_t *p);

ryz_w15_status_t ryz_w15_write_page(ryz_w15_pager_t *p, uint64_t vaddr, const uint8_t data[RYZ_W15_PAGE_SIZE]);
ryz_w15_status_t ryz_w15_read_page(ryz_w15_pager_t *p, uint64_t vaddr, uint8_t out[RYZ_W15_PAGE_SIZE]);
ryz_w15_stats_t  ryz_w15_get_stats(const ryz_w15_pager_t *p);

#define HASH_BUCKETS 1024U
#define SWAP_MAGIC   0x52595A35U /* "RYZ5" */

typedef struct ryz_w15_frame {
    uint64_t vpn;
    uint8_t  dirty;
    uint8_t *data;
    struct ryz_w15_frame *hnext;
    struct ryz_w15_frame *lru_prev;
    struct ryz_w15_frame *lru_next;
} ryz_w15_frame_t;

typedef struct ryz_w15_swap_rec {
    uint64_t vpn;
    uint64_t file_off;
    uint64_t checksum;
    uint32_t stored_len; /* bytes of payload after 4B magic */
    struct ryz_w15_swap_rec *next;
} ryz_w15_swap_rec_t;

struct ryz_w15_pager {
    uint64_t virtual_limit;
    uint64_t max_vpn;
    uint32_t max_frames;
    int      backing_fd;
    uint64_t backing_size;
    int      swap_fd;
    uint64_t swap_quota_bytes;
    uint64_t swap_cursor;

    ryz_w15_frame_t    *frames[HASH_BUCKETS];
    ryz_w15_frame_t    *lru_head; /* MRU */
    ryz_w15_frame_t    *lru_tail; /* LRU */
    ryz_w15_sparse_rec_t *sparse[HASH_BUCKETS];
    ryz_w15_swap_rec_t *swap[HASH_BUCKETS];

    ryz_w15_stats_t stats;
};

static uint32_t hash_vpn(uint64_t vpn) {
    vpn ^= vpn >> 30;
    vpn *= 0xbf58476d1ce4e5b9ULL;
    vpn ^= vpn >> 27;
    vpn *= 0x94d049bb133111ebULL;
    vpn ^= vpn >> 31;
    return (uint32_t)(vpn & (HASH_BUCKETS - 1U));
}

static uint64_t fnv1a_64(const uint8_t *buf, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int pread_full(int fd, off_t off, void *buf, size_t len) {
    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, dst + done, len - done, off + (off_t)done);
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int pwrite_full(int fd, off_t off, const void *buf, size_t len) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, src + done, len - done, off + (off_t)done);
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

/* Simple bounded PackBits-style RLE codec for swap extents (deterministic, zero deps).
 * Encodes runs >= 3 bytes as [0x80 | (count-1), val]; literals as [count-1, bytes...]. */
static size_t rle_compress(const uint8_t *in, size_t len, uint8_t *out, size_t out_cap) {
    size_t i = 0, o = 0;
    while (i < len) {
        size_t run = 1;
        while (i + run < len && run < 128 && in[i + run] == in[i]) run++;
        if (run >= 3) {
            if (o + 2 > out_cap) return 0;
            out[o++] = (uint8_t)(0x80U | (run - 1U));
            out[o++] = in[i];
            i += run;
        } else {
            size_t lit = 0;
            while (i + lit < len && lit < 128) {
                size_t ahead = 1;
                while (i + lit + ahead < len && ahead < 3 && in[i + lit + ahead] == in[i + lit]) ahead++;
                if (ahead >= 3) break;
                lit++;
            }
            if (lit == 0) lit = 1;
            if (o + 1 + lit > out_cap) return 0;
            out[o++] = (uint8_t)(lit - 1U);
            memcpy(out + o, in + i, lit);
            o += lit;
            i += lit;
        }
    }
    return o;
}

static int rle_decompress(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    size_t i = 0, o = 0;
    while (i < in_len) {
        uint8_t hdr = in[i++];
        if (hdr & 0x80U) {
            size_t cnt = (size_t)(hdr & 0x7FU) + 1U;
            if (i >= in_len || o + cnt > out_len) return -1;
            uint8_t v = in[i++];
            memset(out + o, v, cnt);
            o += cnt;
        } else {
            size_t cnt = (size_t)hdr + 1U;
            if (i + cnt > in_len || o + cnt > out_len) return -1;
            memcpy(out + o, in + i, cnt);
            i += cnt;
            o += cnt;
        }
    }
    return (o == out_len) ? 0 : -1;
}

/* Returns 1 if all nonzero bytes fit in a single 8-byte window (K8 rule). */
static int try_sparse_window(const uint8_t page[RYZ_W15_PAGE_SIZE], uint16_t *off_out, uint8_t bytes_out[8]) {
    size_t first = RYZ_W15_PAGE_SIZE;
    for (size_t i = 0; i < RYZ_W15_PAGE_SIZE; i++) {
        if (page[i] != 0) {
            first = i;
            break;
        }
    }
    if (first == RYZ_W15_PAGE_SIZE) {
        /* All-zero dirty page still needs a record to mask nonzero backing file bytes */
        *off_out = 0;
        memset(bytes_out, 0, 8);
        return 1;
    }
    if (first > RYZ_W15_PAGE_SIZE - 8U) {
        first = RYZ_W15_PAGE_SIZE - 8U;
    }
    for (size_t i = first + 8U; i < RYZ_W15_PAGE_SIZE; i++) {
        if (page[i] != 0) return 0;
    }
    *off_out = (uint16_t)first;
    memcpy(bytes_out, page + first, 8);
    return 1;
}

static void lru_remove(ryz_w15_pager_t *p, ryz_w15_frame_t *f) {
    if (f->lru_prev) f->lru_prev->lru_next = f->lru_next;
    else p->lru_head = f->lru_next;
    if (f->lru_next) f->lru_next->lru_prev = f->lru_prev;
    else p->lru_tail = f->lru_prev;
    f->lru_prev = NULL;
    f->lru_next = NULL;
}

static void lru_push_front(ryz_w15_pager_t *p, ryz_w15_frame_t *f) {
    f->lru_prev = NULL;
    f->lru_next = p->lru_head;
    if (p->lru_head) p->lru_head->lru_prev = f;
    else p->lru_tail = f;
    p->lru_head = f;
}

static ryz_w15_frame_t *find_frame(ryz_w15_pager_t *p, uint64_t vpn) {
    uint32_t b = hash_vpn(vpn);
    for (ryz_w15_frame_t *f = p->frames[b]; f; f = f->hnext) {
        if (f->vpn == vpn) return f;
    }
    return NULL;
}

static void remove_frame_hash(ryz_w15_pager_t *p, ryz_w15_frame_t *target) {
    uint32_t b = hash_vpn(target->vpn);
    ryz_w15_frame_t **pp = &p->frames[b];
    while (*pp) {
        if (*pp == target) {
            *pp = target->hnext;
            return;
        }
        pp = &(*pp)->hnext;
    }
}

static ryz_w15_sparse_rec_t *pop_sparse(ryz_w15_pager_t *p, uint64_t vpn) {
    uint32_t b = hash_vpn(vpn);
    ryz_w15_sparse_rec_t **pp = &p->sparse[b];
    while (*pp) {
        if (((*pp)->vpn_and_off >> RYZ_W15_PAGE_SHIFT) == vpn) {
            ryz_w15_sparse_rec_t *r = *pp;
            *pp = r->next;
            p->stats.live_sparse--;
            return r;
        }
        pp = &(*pp)->next;
    }
    return NULL;
}

static ryz_w15_swap_rec_t *pop_swap(ryz_w15_pager_t *p, uint64_t vpn) {
    uint32_t b = hash_vpn(vpn);
    ryz_w15_swap_rec_t **pp = &p->swap[b];
    while (*pp) {
        if ((*pp)->vpn == vpn) {
            ryz_w15_swap_rec_t *r = *pp;
            *pp = r->next;
            p->stats.live_swap--;
            return r;
        }
        pp = &(*pp)->next;
    }
    return NULL;
}

static ryz_w15_status_t evict_one(ryz_w15_pager_t *p) {
    ryz_w15_frame_t *v = p->lru_tail;
    if (!v) return RYZ_W15_ERR_OOM;

    if (!v->dirty) {
        p->stats.clean_evictions++;
    } else {
        uint16_t off = 0;
        uint8_t win[8];
        if (try_sparse_window(v->data, &off, win)) {
            ryz_w15_sparse_rec_t *old = pop_sparse(p, v->vpn);
            free(old);
            ryz_w15_sparse_rec_t *r = (ryz_w15_sparse_rec_t *)malloc(sizeof(*r));
            if (!r) return RYZ_W15_ERR_OOM;
            r->vpn_and_off = (v->vpn << RYZ_W15_PAGE_SHIFT) | (uint64_t)(off & 0xFFFU);
            memcpy(r->bytes, win, 8);
            uint32_t b = hash_vpn(v->vpn);
            r->next = p->sparse[b];
            p->sparse[b] = r;
            p->stats.sparse_packs++;
            p->stats.live_sparse++;
        } else {
            if (p->swap_fd < 0) return RYZ_W15_ERR_OOM;
            uint8_t cbuf[RYZ_W15_PAGE_SIZE + 128];
            size_t clen = rle_compress(v->data, RYZ_W15_PAGE_SIZE, cbuf, sizeof(cbuf));
            uint8_t raw_mode = 0;
            const uint8_t *payload = cbuf;
            uint32_t store_len = (uint32_t)clen;
            if (clen == 0 || clen >= RYZ_W15_PAGE_SIZE) {
                raw_mode = 1;
                payload = v->data;
                store_len = RYZ_W15_PAGE_SIZE;
            }
            uint64_t rec_bytes = 5ULL + (uint64_t)store_len; /* 4B magic + 1B mode + payload */
            if (p->swap_quota_bytes > 0 && p->swap_cursor + rec_bytes > p->swap_quota_bytes) {
                return RYZ_W15_ERR_SWAP_QUOTA;
            }
            uint8_t hdr[5];
            uint32_t magic = SWAP_MAGIC;
            memcpy(hdr, &magic, 4);
            hdr[4] = raw_mode;
            uint64_t off_file = p->swap_cursor;
            if (pwrite_full(p->swap_fd, (off_t)off_file, hdr, 5) != 0 ||
                pwrite_full(p->swap_fd, (off_t)(off_file + 5ULL), payload, store_len) != 0) {
                return RYZ_W15_ERR_IO;
            }
            p->swap_cursor += rec_bytes;

            ryz_w15_swap_rec_t *old = pop_swap(p, v->vpn);
            free(old);
            ryz_w15_swap_rec_t *sr = (ryz_w15_swap_rec_t *)malloc(sizeof(*sr));
            if (!sr) return RYZ_W15_ERR_OOM;
            sr->vpn = v->vpn;
            sr->file_off = off_file;
            sr->checksum = fnv1a_64(v->data, RYZ_W15_PAGE_SIZE);
            sr->stored_len = store_len;
            uint32_t b = hash_vpn(v->vpn);
            sr->next = p->swap[b];
            p->swap[b] = sr;

            p->stats.swap_spills++;
            p->stats.swap_raw_bytes += RYZ_W15_PAGE_SIZE;
            p->stats.swap_stored_bytes += rec_bytes;
            if (p->swap_cursor > p->stats.swap_peak_bytes) {
                p->stats.swap_peak_bytes = p->swap_cursor;
            }
            p->stats.live_swap++;
        }
    }

    lru_remove(p, v);
    remove_frame_hash(p, v);
    free(v->data);
    free(v);
    p->stats.live_frames--;
    return RYZ_W15_OK;
}

static ryz_w15_status_t fault_in(ryz_w15_pager_t *p, uint64_t vpn, ryz_w15_frame_t **out_f) {
    ryz_w15_frame_t *existing = find_frame(p, vpn);
    if (existing) {
        lru_remove(p, existing);
        lru_push_front(p, existing);
        *out_f = existing;
        return RYZ_W15_OK;
    }

    p->stats.faults++;
    if (p->stats.live_frames >= p->max_frames) {
        ryz_w15_status_t ev = evict_one(p);
        if (ev != RYZ_W15_OK) return ev;
    }

    uint8_t *page = (uint8_t *)calloc(1, RYZ_W15_PAGE_SIZE);
    if (!page) return RYZ_W15_ERR_OOM;
    uint8_t dirty = 0;

    ryz_w15_sparse_rec_t *sp = pop_sparse(p, vpn);
    if (sp) {
        uint16_t off = (uint16_t)(sp->vpn_and_off & 0xFFFU);
        if (off > RYZ_W15_PAGE_SIZE - 8U) {
            free(sp);
            free(page);
            return RYZ_W15_ERR_CORRUPT_SWAP;
        }
        memcpy(page + off, sp->bytes, 8);
        free(sp);
        dirty = 1;
        p->stats.sparse_restores++;
    } else {
        ryz_w15_swap_rec_t *sr = pop_swap(p, vpn);
        if (sr) {
            uint8_t hdr[5];
            if (pread_full(p->swap_fd, (off_t)sr->file_off, hdr, 5) != 0) {
                free(sr);
                free(page);
                return RYZ_W15_ERR_IO;
            }
            uint32_t magic = 0;
            memcpy(&magic, hdr, 4);
            if (magic != SWAP_MAGIC || sr->stored_len > RYZ_W15_PAGE_SIZE + 128U) {
                free(sr);
                free(page);
                return RYZ_W15_ERR_CORRUPT_SWAP;
            }
            uint8_t tmp[RYZ_W15_PAGE_SIZE + 128];
            if (pread_full(p->swap_fd, (off_t)(sr->file_off + 5ULL), tmp, sr->stored_len) != 0) {
                free(sr);
                free(page);
                return RYZ_W15_ERR_IO;
            }
            if (hdr[4] == 1) {
                if (sr->stored_len != RYZ_W15_PAGE_SIZE) {
                    free(sr);
                    free(page);
                    return RYZ_W15_ERR_CORRUPT_SWAP;
                }
                memcpy(page, tmp, RYZ_W15_PAGE_SIZE);
            } else {
                if (rle_decompress(tmp, sr->stored_len, page, RYZ_W15_PAGE_SIZE) != 0) {
                    free(sr);
                    free(page);
                    return RYZ_W15_ERR_CORRUPT_SWAP;
                }
            }
            if (fnv1a_64(page, RYZ_W15_PAGE_SIZE) != sr->checksum) {
                free(sr);
                free(page);
                return RYZ_W15_ERR_CORRUPT_SWAP;
            }
            free(sr);
            dirty = 1;
            p->stats.swap_restores++;
        } else {
            /* Clean load from optional backing image file */
            uint64_t foff = vpn << RYZ_W15_PAGE_SHIFT;
            if (p->backing_fd >= 0 && foff < p->backing_size) {
                uint64_t avail = p->backing_size - foff;
                size_t to_read = avail < RYZ_W15_PAGE_SIZE ? (size_t)avail : RYZ_W15_PAGE_SIZE;
                if (pread_full(p->backing_fd, (off_t)foff, page, to_read) != 0) {
                    free(page);
                    return RYZ_W15_ERR_IO;
                }
            }
            p->stats.clean_loads++;
        }
    }

    ryz_w15_frame_t *f = (ryz_w15_frame_t *)malloc(sizeof(*f));
    if (!f) {
        free(page);
        return RYZ_W15_ERR_OOM;
    }
    f->vpn = vpn;
    f->dirty = dirty;
    f->data = page;
    uint32_t b = hash_vpn(vpn);
    f->hnext = p->frames[b];
    p->frames[b] = f;
    f->lru_prev = NULL;
    f->lru_next = NULL;
    lru_push_front(p, f);

    p->stats.live_frames++;
    if (p->stats.live_frames > p->stats.peak_frames) {
        p->stats.peak_frames = p->stats.live_frames;
    }
    *out_f = f;
    return RYZ_W15_OK;
}

ryz_w15_pager_t *ryz_w15_create(
    uint64_t virtual_limit_bytes,
    uint32_t max_frames,
    int backing_fd,
    uint64_t backing_size,
    int swap_fd,
    uint64_t swap_quota_bytes
) {
    if (virtual_limit_bytes == 0 || (virtual_limit_bytes & (RYZ_W15_PAGE_SIZE - 1U)) != 0 || max_frames == 0) {
        return NULL;
    }
    ryz_w15_pager_t *p = (ryz_w15_pager_t *)calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->virtual_limit = virtual_limit_bytes;
    p->max_vpn = virtual_limit_bytes >> RYZ_W15_PAGE_SHIFT;
    p->max_frames = max_frames;
    p->backing_fd = backing_fd;
    p->backing_size = backing_size;
    p->swap_fd = swap_fd;
    p->swap_quota_bytes = swap_quota_bytes;
    return p;
}

void ryz_w15_destroy(ryz_w15_pager_t *p) {
    if (!p) return;
    for (uint32_t i = 0; i < HASH_BUCKETS; i++) {
        ryz_w15_frame_t *f = p->frames[i];
        while (f) {
            ryz_w15_frame_t *nx = f->hnext;
            free(f->data);
            free(f);
            f = nx;
        }
        ryz_w15_sparse_rec_t *sp = p->sparse[i];
        while (sp) {
            ryz_w15_sparse_rec_t *nx = sp->next;
            free(sp);
            sp = nx;
        }
        ryz_w15_swap_rec_t *sr = p->swap[i];
        while (sr) {
            ryz_w15_swap_rec_t *nx = sr->next;
            free(sr);
            sr = nx;
        }
    }
    free(p);
}

ryz_w15_status_t ryz_w15_write_page(ryz_w15_pager_t *p, uint64_t vaddr, const uint8_t data[RYZ_W15_PAGE_SIZE]) {
    if (!p || !data) return RYZ_W15_ERR_ARG;
    if ((vaddr & (RYZ_W15_PAGE_SIZE - 1U)) != 0) return RYZ_W15_ERR_ARG;
    uint64_t vpn = vaddr >> RYZ_W15_PAGE_SHIFT;
    if (vpn >= p->max_vpn) return RYZ_W15_ERR_OOB;

    ryz_w15_frame_t *f = NULL;
    ryz_w15_status_t st = fault_in(p, vpn, &f);
    if (st != RYZ_W15_OK) return st;
    memcpy(f->data, data, RYZ_W15_PAGE_SIZE);
    f->dirty = 1;
    return RYZ_W15_OK;
}

ryz_w15_status_t ryz_w15_read_page(ryz_w15_pager_t *p, uint64_t vaddr, uint8_t out[RYZ_W15_PAGE_SIZE]) {
    if (!p || !out) return RYZ_W15_ERR_ARG;
    if ((vaddr & (RYZ_W15_PAGE_SIZE - 1U)) != 0) return RYZ_W15_ERR_ARG;
    uint64_t vpn = vaddr >> RYZ_W15_PAGE_SHIFT;
    if (vpn >= p->max_vpn) return RYZ_W15_ERR_OOB;

    ryz_w15_frame_t *f = NULL;
    ryz_w15_status_t st = fault_in(p, vpn, &f);
    if (st != RYZ_W15_OK) return st;
    memcpy(out, f->data, RYZ_W15_PAGE_SIZE);
    return RYZ_W15_OK;
}

ryz_w15_stats_t ryz_w15_get_stats(const ryz_w15_pager_t *p) {
    ryz_w15_stats_t z;
    memset(&z, 0, sizeof(z));
    return p ? p->stats : z;
}

/* W16 */

#define RYZ_W16_TLS_SLOTS      64U
#define RYZ_W16_MAX_MODULES    32U
#define RYZ_W16_ERR_SUCCESS    0U
#define RYZ_W16_ERR_NOT_FOUND  126U /* ERROR_MOD_NOT_FOUND */
#define RYZ_W16_ERR_PROC_MISS  127U /* ERROR_PROC_NOT_FOUND */
#define RYZ_W16_ERR_ACCESS     5U   /* ERROR_ACCESS_DENIED */
#define RYZ_W16_ERR_INVALID    87U  /* ERROR_INVALID_PARAMETER */
#define RYZ_W16_TLS_OUT_OF_IDX 0xFFFFFFFFU

/* Simplified Windows x64 PEB/TEB layout matching canonical offsets */
typedef struct ryz_w16_peb {
    uint8_t  reserved0[2];
    uint8_t  being_debugged;     /* +0x02 */
    uint8_t  reserved1[13];
    uint64_t image_base_address; /* +0x10 */
    uint64_t process_heap;       /* +0x18 (logical) */
    uint32_t os_major_version;
    uint32_t os_minor_version;
} ryz_w16_peb_t;

typedef struct ryz_w16_teb {
    uint64_t seh_head;           /* +0x00 */
    uint64_t stack_base;         /* +0x08 */
    uint64_t stack_limit;        /* +0x10 */
    uint64_t reserved0[3];
    uint64_t self_ptr;           /* +0x30 (gs:[0x30]) */
    uint64_t reserved1;
    uint32_t process_id;         /* +0x40 */
    uint32_t thread_id;          /* +0x44 */
    uint64_t reserved2[3];
    uint64_t peb_ptr;            /* +0x60 (gs:[0x60]) */
    uint32_t last_error;         /* +0x68 */
    uint32_t tls_bitmap_lo;
    uint32_t tls_bitmap_hi;
    uint32_t pad0;
    uint64_t tls_slots[RYZ_W16_TLS_SLOTS];
} ryz_w16_teb_t;





typedef uint64_t (*ryz_w16_fn_t)(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);

typedef struct ryz_w16_env ryz_w16_env_t;

typedef struct loaded_mod {
    uint64_t handle;
    char     name[64];
    uint32_t refcount;
    uint8_t  in_use;
} loaded_mod_t;

struct ryz_w16_env {
    ryz_w16_peb_t peb;
    ryz_w16_teb_t teb;
    uint32_t      cap_mask;
    uint64_t      tls_used; /* 64-bit bitmap */
    loaded_mod_t  mods[RYZ_W16_MAX_MODULES];
    uint64_t      next_handle;
};
uint32_t ryz_w16_tls_alloc(ryz_w16_env_t *env) {
    if (!env) return RYZ_W16_TLS_OUT_OF_IDX;
    for (uint32_t i = 0; i < RYZ_W16_TLS_SLOTS; i++) {
        uint64_t bit = 1ULL << i;
        if (!(env->tls_used & bit)) {
            env->tls_used |= bit;
            env->teb.tls_slots[i] = 0;
            env->teb.last_error = RYZ_W16_ERR_SUCCESS;
            return i;
        }
    }
    env->teb.last_error = RYZ_W16_ERR_INVALID;
    return RYZ_W16_TLS_OUT_OF_IDX;
}

int ryz_w16_tls_set(ryz_w16_env_t *env, uint32_t idx, uint64_t val) {
    if (!env || idx >= RYZ_W16_TLS_SLOTS || !(env->tls_used & (1ULL << idx))) {
        if (env) env->teb.last_error = RYZ_W16_ERR_INVALID;
        return 0;
    }
    env->teb.tls_slots[idx] = val;
    env->teb.last_error = RYZ_W16_ERR_SUCCESS;
    return 1;
}

uint64_t ryz_w16_tls_get(ryz_w16_env_t *env, uint32_t idx) {
    if (!env || idx >= RYZ_W16_TLS_SLOTS || !(env->tls_used & (1ULL << idx))) {
        if (env) env->teb.last_error = RYZ_W16_ERR_INVALID;
        return 0;
    }
    env->teb.last_error = RYZ_W16_ERR_SUCCESS;
    return env->teb.tls_slots[idx];
}

int ryz_w16_tls_free(ryz_w16_env_t *env, uint32_t idx) {
    if (!env || idx >= RYZ_W16_TLS_SLOTS || !(env->tls_used & (1ULL << idx))) {
        if (env) env->teb.last_error = RYZ_W16_ERR_INVALID;
        return 0;
    }
    env->tls_used &= ~(1ULL << idx);
    env->teb.tls_slots[idx] = 0;
    return 1;
}

/* W17 */

#define RYZ_W17_MAX_HANDLES   64U
#define RYZ_W17_WAIT_OBJECT_0 0U
#define RYZ_W17_WAIT_TIMEOUT  258U
#define RYZ_W17_WAIT_FAILED   0xFFFFFFFFU

/* Handle access rights (default-deny, monotonically attenuable) */
#define RYZ_W17_RIGHT_READ   (1U << 0)
#define RYZ_W17_RIGHT_WRITE  (1U << 1)
#define RYZ_W17_RIGHT_WAIT   (1U << 2)
#define RYZ_W17_RIGHT_MAP_RO (1U << 3)
#define RYZ_W17_RIGHT_MAP_RW (1U << 4)

typedef enum ryz_w17_hkind {
    RYZ_W17_HKIND_NONE = 0,
    RYZ_W17_HKIND_PIPE_R = 1,
    RYZ_W17_HKIND_PIPE_W = 2,
    RYZ_W17_HKIND_EVENT = 3,
    RYZ_W17_HKIND_SHM = 4
} ryz_w17_hkind_t;

typedef struct ryz_w17_handle {
    uint32_t        id;
    uint32_t        owner_pid;
    uint32_t        rights;
    ryz_w17_hkind_t kind;
    int             fd;
    void           *shm_ptr;
    size_t          shm_size;
    void           *ev_ptr;
    uint8_t         in_use;
} ryz_w17_handle_t;

typedef struct ryz_w17_table {
    uint32_t         owner_pid;
    uint32_t         next_id;
    ryz_w17_handle_t slots[RYZ_W17_MAX_HANDLES];
} ryz_w17_table_t;
int ryz_w17_close_handle(ryz_w17_table_t *, uint32_t);

static ryz_w17_handle_t *lookup(ryz_w17_table_t *t, uint32_t h) {
    if (!t || h == 0) return NULL;
    for (uint32_t i = 0; i < RYZ_W17_MAX_HANDLES; i++) {
        if (t->slots[i].in_use &&
            t->slots[i].id == h &&
            t->slots[i].owner_pid == t->owner_pid) {
            return &t->slots[i];
        }
    }
    return NULL;
}

static ryz_w17_handle_t *alloc_slot(ryz_w17_table_t *t) {
    for (uint32_t i = 0; i < RYZ_W17_MAX_HANDLES; i++) {
        if (!t->slots[i].in_use) {
            memset(&t->slots[i], 0, sizeof(t->slots[i]));
            t->slots[i].in_use = 1;
            t->slots[i].id = t->next_id++;
            if (t->next_id == 0) t->next_id = 1;
            t->slots[i].owner_pid = t->owner_pid;
            t->slots[i].fd = -1;
            return &t->slots[i];
        }
    }
    return NULL;
}

void ryz_w17_table_init(ryz_w17_table_t *t, uint32_t owner_pid) {
    memset(t, 0, sizeof(*t));
    t->owner_pid = owner_pid;
    t->next_id = 100U;
    for (uint32_t i = 0; i < RYZ_W17_MAX_HANDLES; i++) {
        t->slots[i].fd = -1;
    }
}

void ryz_w17_table_destroy(ryz_w17_table_t *t) {
    if (!t) return;
    for (uint32_t i = 0; i < RYZ_W17_MAX_HANDLES; i++) {
        if (t->slots[i].in_use) {
            ryz_w17_close_handle(t, t->slots[i].id);
        }
    }
}

int ryz_w17_create_pipe(ryz_w17_table_t *t, uint32_t *h_read, uint32_t *h_write) {
    if (!t || !h_read || !h_write) return -1;
    int fds[2] = { -1, -1 };
    if (pipe(fds) != 0) return -1;
    ryz_w17_handle_t *sr = alloc_slot(t);
    ryz_w17_handle_t *sw = alloc_slot(t);
    if (!sr || !sw) {
        if (sr) sr->in_use = 0;
        if (sw) sw->in_use = 0;
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    sr->kind = RYZ_W17_HKIND_PIPE_R;
    sr->fd = fds[0];
    sr->rights = RYZ_W17_RIGHT_READ;

    sw->kind = RYZ_W17_HKIND_PIPE_W;
    sw->fd = fds[1];
    sw->rights = RYZ_W17_RIGHT_WRITE;

    *h_read = sr->id;
    *h_write = sw->id;
    return 0;
}

ssize_t ryz_w17_write_pipe(ryz_w17_table_t *t, uint32_t h, const void *buf, size_t len) {
    ryz_w17_handle_t *s = lookup(t, h);
    if (!s || s->kind != RYZ_W17_HKIND_PIPE_W || !(s->rights & RYZ_W17_RIGHT_WRITE)) {
        return -1;
    }
    return write(s->fd, buf, len);
}

ssize_t ryz_w17_read_pipe(ryz_w17_table_t *t, uint32_t h, void *buf, size_t len) {
    ryz_w17_handle_t *s = lookup(t, h);
    if (!s || s->kind != RYZ_W17_HKIND_PIPE_R || !(s->rights & RYZ_W17_RIGHT_READ)) {
        return -1;
    }
    return read(s->fd, buf, len);
}
int ryz_w17_close_handle(ryz_w17_table_t *t, uint32_t h) {
    ryz_w17_handle_t *s = lookup(t, h);
    if (!s) return -1;
    if (s->fd >= 0) close(s->fd);
memset(s, 0, sizeof(*s));
    s->fd = -1;
    return 0;
}

/* W18 */

#define RYZ_W18_CAP_DISPLAY  (1U << 0)
#define RYZ_W18_MAX_DIM      4096U
#define RYZ_W18_MAX_WINDOWS  16U
#define RYZ_W18_QUEUE_CAP    64U

/* Subset of canonical Win32 window messages */
#define RYZ_WM_CREATE    0x0001U
#define RYZ_WM_DESTROY   0x0002U
#define RYZ_WM_PAINT     0x000FU
#define RYZ_WM_CLOSE     0x0010U
#define RYZ_WM_QUIT      0x0012U
#define RYZ_WM_KEYDOWN   0x0100U
#define RYZ_WM_CHAR      0x0102U
#define RYZ_WM_MOUSEMOVE 0x0200U

typedef struct ryz_w18_rect {
    uint32_t x, y, w, h;
} ryz_w18_rect_t;

typedef struct ryz_w18_msg {
    uint32_t hwnd;
    uint32_t message;
    uint64_t wparam;
    uint64_t lparam;
} ryz_w18_msg_t;

typedef void (*ryz_w18_wndproc_t)(const ryz_w18_msg_t *msg, void *ctx);

typedef struct ryz_w18_surface {
    uint32_t  width;
    uint32_t  height;
    uint32_t *pixels; /* BGRA32 */
} ryz_w18_surface_t;

typedef struct ryz_w18_compositor ryz_w18_compositor_t;

ryz_w18_compositor_t *ryz_w18_create(uint32_t width, uint32_t height, uint32_t cap_mask);
void                  ryz_w18_destroy(ryz_w18_compositor_t *c);

uint32_t ryz_w18_create_window(
    ryz_w18_compositor_t *c,
    uint32_t x, uint32_t y,
    uint32_t width, uint32_t height,
    ryz_w18_wndproc_t proc,
    void *ctx
);
int ryz_w18_destroy_window(ryz_w18_compositor_t *c, uint32_t hwnd);

int ryz_w18_fill_rect(
    ryz_w18_compositor_t *c,
    uint32_t hwnd,
    ryz_w18_rect_t rect,
    uint32_t bgra
);

/* Composites window surface (clipped to dirty rect) onto root desktop buffer.
 * Returns bytes copied, or 0 on error. */
size_t ryz_w18_present_damage(ryz_w18_compositor_t *c, uint32_t hwnd, ryz_w18_rect_t damage);

int ryz_w18_post_msg(ryz_w18_compositor_t *c, uint32_t hwnd, uint32_t msg, uint64_t wp, uint64_t lp);
int ryz_w18_get_msg(ryz_w18_compositor_t *c, ryz_w18_msg_t *out); /* returns 0 on WM_QUIT, 1 on msg, -1 empty */
int ryz_w18_dispatch_msg(ryz_w18_compositor_t *c, const ryz_w18_msg_t *msg);

uint64_t ryz_w18_fb_checksum(const ryz_w18_compositor_t *c);
uint32_t ryz_w18_fb_pixel(const ryz_w18_compositor_t *c, uint32_t x, uint32_t y);
size_t   ryz_w18_fb_bytes(const ryz_w18_compositor_t *c);

typedef struct ryz_w18_win {
    uint32_t          hwnd;
    uint32_t          x, y;
    ryz_w18_surface_t surf;
    ryz_w18_wndproc_t proc;
    void             *ctx;
    uint8_t           in_use;
} ryz_w18_win_t;

struct ryz_w18_compositor {
    uint32_t          cap_mask;
    ryz_w18_surface_t root;
    uint32_t          next_hwnd;
    ryz_w18_win_t     wins[RYZ_W18_MAX_WINDOWS];
    ryz_w18_msg_t     queue[RYZ_W18_QUEUE_CAP];
    uint32_t          q_head;
    uint32_t          q_tail;
    uint32_t          q_count;
};

static int dims_ok(uint32_t w, uint32_t h) {
    return w > 0 && h > 0 && w <= RYZ_W18_MAX_DIM && h <= RYZ_W18_MAX_DIM;
}

static ryz_w18_win_t *find_win(ryz_w18_compositor_t *c, uint32_t hwnd) {
    if (!c || hwnd == 0) return NULL;
    for (uint32_t i = 0; i < RYZ_W18_MAX_WINDOWS; i++) {
        if (c->wins[i].in_use && c->wins[i].hwnd == hwnd) return &c->wins[i];
    }
    return NULL;
}

ryz_w18_compositor_t *ryz_w18_create(uint32_t width, uint32_t height, uint32_t cap_mask) {
    if (!dims_ok(width, height)) return NULL;
    ryz_w18_compositor_t *c = (ryz_w18_compositor_t *)calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->cap_mask = cap_mask;
    c->next_hwnd = 1001U;
    c->root.width = width;
    c->root.height = height;
    size_t px = (size_t)width * (size_t)height;
    c->root.pixels = (uint32_t *)calloc(px, sizeof(uint32_t));
    if (!c->root.pixels) {
        free(c);
        return NULL;
    }
    return c;
}

void ryz_w18_destroy(ryz_w18_compositor_t *c) {
    if (!c) return;
    for (uint32_t i = 0; i < RYZ_W18_MAX_WINDOWS; i++) {
        if (c->wins[i].in_use) {
            free(c->wins[i].surf.pixels);
            c->wins[i].surf.pixels = NULL;
            c->wins[i].in_use = 0;
        }
    }
    free(c->root.pixels);
    free(c);
}

uint32_t ryz_w18_create_window(
    ryz_w18_compositor_t *c,
    uint32_t x, uint32_t y,
    uint32_t width, uint32_t height,
    ryz_w18_wndproc_t proc,
    void *ctx
) {
    if (!c || !(c->cap_mask & RYZ_W18_CAP_DISPLAY)) return 0; /* default-deny */
    if (!dims_ok(width, height)) return 0;
    for (uint32_t i = 0; i < RYZ_W18_MAX_WINDOWS; i++) {
        if (!c->wins[i].in_use) {
            size_t px = (size_t)width * (size_t)height;
            uint32_t *buf = (uint32_t *)calloc(px, sizeof(uint32_t));
            if (!buf) return 0;
            c->wins[i].in_use = 1;
            c->wins[i].hwnd = c->next_hwnd++;
            c->wins[i].x = x;
            c->wins[i].y = y;
            c->wins[i].surf.width = width;
            c->wins[i].surf.height = height;
            c->wins[i].surf.pixels = buf;
            c->wins[i].proc = proc;
            c->wins[i].ctx = ctx;
            (void)ryz_w18_post_msg(c, c->wins[i].hwnd, RYZ_WM_CREATE, 0, 0);
            return c->wins[i].hwnd;
        }
    }
    return 0;
}

int ryz_w18_destroy_window(ryz_w18_compositor_t *c, uint32_t hwnd) {
    ryz_w18_win_t *w = find_win(c, hwnd);
    if (!w) return -1;
    free(w->surf.pixels);
    memset(w, 0, sizeof(*w));
    return 0;
}

int ryz_w18_fill_rect(
    ryz_w18_compositor_t *c,
    uint32_t hwnd,
    ryz_w18_rect_t rect,
    uint32_t bgra
) {
    ryz_w18_win_t *w = find_win(c, hwnd);
    if (!w) return -1;
    uint32_t x0 = rect.x < w->surf.width ? rect.x : w->surf.width;
    uint32_t y0 = rect.y < w->surf.height ? rect.y : w->surf.height;
    uint64_t x1 = (uint64_t)x0 + rect.w;
    uint64_t y1 = (uint64_t)y0 + rect.h;
    if (x1 > w->surf.width) x1 = w->surf.width;
    if (y1 > w->surf.height) y1 = w->surf.height;
    for (uint32_t y = y0; y < (uint32_t)y1; y++) {
        uint32_t *row = w->surf.pixels + (size_t)y * w->surf.width;
        for (uint32_t x = x0; x < (uint32_t)x1; x++) {
            row[x] = bgra;
        }
    }
    return 0;
}

size_t ryz_w18_present_damage(ryz_w18_compositor_t *c, uint32_t hwnd, ryz_w18_rect_t damage) {
    ryz_w18_win_t *w = find_win(c, hwnd);
    if (!w) return 0;
    uint32_t sx0 = damage.x < w->surf.width ? damage.x : w->surf.width;
    uint32_t sy0 = damage.y < w->surf.height ? damage.y : w->surf.height;
    uint64_t sx1 = (uint64_t)sx0 + damage.w;
    uint64_t sy1 = (uint64_t)sy0 + damage.h;
    if (sx1 > w->surf.width) sx1 = w->surf.width;
    if (sy1 > w->surf.height) sy1 = w->surf.height;

    size_t copied = 0;
    for (uint32_t sy = sy0; sy < (uint32_t)sy1; sy++) {
        uint64_t dy = (uint64_t)w->y + sy;
        if (dy >= c->root.height) break;
        uint32_t *dst_row = c->root.pixels + (size_t)dy * c->root.width;
        const uint32_t *src_row = w->surf.pixels + (size_t)sy * w->surf.width;
        uint32_t span = (uint32_t)(sx1 - sx0);
        uint64_t dx0 = (uint64_t)w->x + sx0;
        if (dx0 >= c->root.width) continue;
        if (dx0 + span > c->root.width) span = (uint32_t)(c->root.width - dx0);
        memcpy(dst_row + dx0, src_row + sx0, (size_t)span * sizeof(uint32_t));
        copied += (size_t)span * sizeof(uint32_t);
    }
    return copied;
}

int ryz_w18_post_msg(ryz_w18_compositor_t *c, uint32_t hwnd, uint32_t msg, uint64_t wp, uint64_t lp) {
    if (!c || c->q_count >= RYZ_W18_QUEUE_CAP) return -1;
    ryz_w18_msg_t *slot = &c->queue[c->q_tail];
    slot->hwnd = hwnd;
    slot->message = msg;
    slot->wparam = wp;
    slot->lparam = lp;
    c->q_tail = (c->q_tail + 1U) % RYZ_W18_QUEUE_CAP;
    c->q_count++;
    return 0;
}

int ryz_w18_get_msg(ryz_w18_compositor_t *c, ryz_w18_msg_t *out) {
    if (!c || !out || c->q_count == 0) return -1;
    *out = c->queue[c->q_head];
    c->q_head = (c->q_head + 1U) % RYZ_W18_QUEUE_CAP;
    c->q_count--;
    return (out->message == RYZ_WM_QUIT) ? 0 : 1;
}

int ryz_w18_dispatch_msg(ryz_w18_compositor_t *c, const ryz_w18_msg_t *msg) {
    if (!c || !msg) return -1;
    ryz_w18_win_t *w = find_win(c, msg->hwnd);
    if (!w || !w->proc) return -1;
    w->proc(msg, w->ctx);
    return 0;
}

uint64_t ryz_w18_fb_checksum(const ryz_w18_compositor_t *c) {
    if (!c) return 0;
    const uint8_t *p = (const uint8_t *)c->root.pixels;
    size_t len = ryz_w18_fb_bytes(c);
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

uint32_t ryz_w18_fb_pixel(const ryz_w18_compositor_t *c, uint32_t x, uint32_t y) {
    if (!c || x >= c->root.width || y >= c->root.height) return 0;
    return c->root.pixels[(size_t)y * c->root.width + x];
}

size_t ryz_w18_fb_bytes(const ryz_w18_compositor_t *c) {
    if (!c) return 0;
    return (size_t)c->root.width * (size_t)c->root.height * sizeof(uint32_t);
}
