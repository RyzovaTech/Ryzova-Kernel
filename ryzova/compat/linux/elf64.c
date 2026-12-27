/* SPDX-License-Identifier: GPL-3.0-only */
/* No host syscalls or Linux kernel code. Parsing must not execute images. */
#include "elf64.h"

#define PT_LOAD 1U
#define PT_DYNAMIC 2U
#define PT_INTERP 3U
#define PT_TLS 7U
#define PT_GNU_STACK UINT32_C(0x6474e551)
#define PF_X 1U
#define PF_W 2U
#define USER_MIN UINT64_C(0x10000)
#define USER_LIMIT UINT64_C(0x0000800000000000)

static uint16_t le16(const unsigned char *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t le64(const unsigned char *p)
{
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}
static int span(uint64_t total, uint64_t offset, uint64_t count)
{
    uint64_t n = (uint64_t)total;
    return offset <= n && count <= n - offset;
}
static int power2(uint64_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

static int plan_image(const unsigned char *image,size_t length,uint64_t file_length,
                      uint64_t bias,int dynamic,int static_tls,uint64_t ceiling,RyzElf64Plan *out)
{
    RyzElf64Plan plan;
    RyzMemSpace space;
    uint64_t phoff, entry;
    unsigned int phnum, i;
    int has_entry = 0;
    const unsigned char *tls=NULL;

    if (out != NULL)
        memset(out, 0, sizeof(*out));
    if (image == NULL || out == NULL)
        return RYZ_ELF_BAD_ARG;
    if (length < 64 || length > file_length)
        return RYZ_ELF_BAD_HEADER;

    /* ELF64, little endian, current version, System V or GNU/Linux ABI. */
    if (image[0] != 0x7f || image[1] != 'E' || image[2] != 'L' ||
        image[3] != 'F' || image[4] != 2 || image[5] != 1 ||
        image[6] != 1 || (image[7] != 0 && image[7] != 3) ||
        image[8] != 0)
        return RYZ_ELF_BAD_HEADER;

    /* ET_EXEC only: PIE / dynamic linker and relocation deferred to Phase 5.2+. */
    if ((le16(image + 16)!=2 && !(dynamic && le16(image+16)==3)) || (le16(image+16)==2 && bias!=0) || (bias & 4095) || le16(image + 18) != 62 ||
        le32(image + 20) != 1)
        return RYZ_ELF_UNSUPPORTED;
    if (le16(image + 52) != 64 || le16(image + 54) != 56)
        return RYZ_ELF_BAD_HEADER;
    phoff = le64(image + 32);
    phnum = le16(image + 56);
    if (phnum == 0 || phnum > RYZ_ELF64_MAX_PHDR ||
        !span(length, phoff, (uint64_t)phnum * 56U))
        return RYZ_ELF_BOUNDS;

    entry = le64(image + 24);
    if(entry>USER_LIMIT || bias>USER_LIMIT-entry)return RYZ_ELF_BOUNDS;
    entry+=bias;
    if (entry < USER_MIN || entry >= USER_LIMIT)
        return RYZ_ELF_POLICY;

    memset(&plan, 0, sizeof(plan));
    ryzmem_space(&space, ceiling);
    plan.entry = entry;
    for (i = 0; i < phnum; ++i) {
        const unsigned char *p = image + (size_t)(phoff + (uint64_t)i * 56U);
        uint32_t type = le32(p);
        uint32_t flags = le32(p + 4);
        uint64_t offset = le64(p + 8);
        uint64_t vaddr = le64(p + 16);
        uint64_t file_size = le64(p + 32);
        uint64_t memory_size = le64(p + 40);
        uint64_t alignment = le64(p + 48);
        uint64_t end, start, map_end;
        RyzElf64Segment *seg;

        /* Static libc builds its own thread pointer from AT_PHDR.
         * The template is data inside an existing load, not a new map. */
        if(static_tls && type==PT_TLS){
            if(tls || flags!=4 || !memory_size || memory_size>1048576 ||
               file_size>memory_size || !span(file_length,offset,file_size) ||
               alignment>4096 || (alignment>1 && (!power2(alignment) ||
               vaddr%alignment!=offset%alignment)))return RYZ_ELF_POLICY;
            tls=p;
            continue;
        }
        if(type==PT_DYNAMIC || type==PT_INTERP || type==PT_TLS){
            if(!dynamic)return RYZ_ELF_UNSUPPORTED;
            if(!span(type==PT_INTERP?length:file_length,offset,file_size) || file_size>memory_size || memory_size>RYZ_ELF64_MAX_MAPPED)return RYZ_ELF_BOUNDS;
            if(type==PT_INTERP && (file_size<2 || file_size>256 || image[(size_t)(offset+file_size-1)]!=0 || image[(size_t)offset]!='/' ||
               memchr(image+(size_t)offset,0,(size_t)file_size-1)))return RYZ_ELF_POLICY;
            if(type==PT_TLS && alignment>1 && !power2(alignment))return RYZ_ELF_POLICY;
        }
        if (type == PT_GNU_STACK && (flags & PF_X))
            return RYZ_ELF_POLICY;
        if (type != PT_LOAD)
            continue;
        if (plan.load_count == RYZ_ELF64_MAX_LOAD || memory_size == 0 ||
            file_size > memory_size || (flags & ~(PF_X | PF_W | 4U)) != 0)
            return RYZ_ELF_POLICY;
        if ((flags & (PF_W | PF_X)) == (PF_W | PF_X))
            return RYZ_ELF_POLICY;
        if (alignment > 1 && (!power2(alignment) ||
                               vaddr % alignment != offset % alignment))
            return RYZ_ELF_POLICY;
        if (vaddr % RYZ_ELF64_PAGE_SIZE != offset % RYZ_ELF64_PAGE_SIZE)
            return RYZ_ELF_POLICY;
        if (!span(file_length, offset, file_size))
            return RYZ_ELF_BOUNDS;
        if(vaddr>USER_LIMIT || bias>USER_LIMIT-vaddr)return RYZ_ELF_BOUNDS;
        vaddr+=bias;
        if (vaddr < USER_MIN || vaddr >= USER_LIMIT ||
            memory_size > USER_LIMIT - vaddr)
            return RYZ_ELF_BOUNDS;
        end = vaddr + memory_size;
        if (end > USER_LIMIT || end > UINT64_MAX - (RYZ_ELF64_PAGE_SIZE - 1))
            return RYZ_ELF_BOUNDS;
        start = vaddr & ~(RYZ_ELF64_PAGE_SIZE - 1);
        map_end = (end + RYZ_ELF64_PAGE_SIZE - 1) &
                  ~(RYZ_ELF64_PAGE_SIZE - 1);
        /* ELF encodes X/W/R as 1/2/4. The common map uses R/W/X. */
        if (start < USER_MIN || map_end > USER_LIMIT || start >= map_end ||
            !ryzmem_map(&space, start, map_end-start,
                        ((flags & 4U) ? RyzMemRead : 0) |
                        ((flags & PF_W) ? RyzMemWrite : 0) |
                        ((flags & PF_X) ? RyzMemExec : 0)))
            return RYZ_ELF_POLICY;

        seg = &plan.loads[plan.load_count++];
        seg->file_offset = offset;
        seg->file_bytes = file_size;
        seg->address = vaddr;
        seg->memory_bytes = memory_size;
        seg->map_start = start;
        seg->map_end = map_end;
        seg->flags = flags;

        /* Entrypoint must be executable bytes in the input, not zero-fill. */
        if ((flags & PF_X) && entry >= vaddr &&
            entry - vaddr < file_size)
            has_entry = 1;
    }

    if (!has_entry || !ryzmem_access(&space, entry, 1, RyzMemExec))
        return RYZ_ELF_NO_ENTRY;
    if(tls){
        uint64_t addr=le64(tls+16),off=le64(tls+8),bytes=le64(tls+32),delta;
        if(addr>USER_LIMIT || bias>USER_LIMIT-addr)return RYZ_ELF_BOUNDS;
        addr+=bias;
        for(i=0;i<plan.load_count;i++){
            RyzElf64Segment *s=&plan.loads[i];
            if(!(s->flags&4) || addr<s->address || off<s->file_offset)continue;
            delta=addr-s->address;
            if(delta==off-s->file_offset && delta<=s->file_bytes &&
               bytes<=s->file_bytes-delta && le64(tls+40)<=s->memory_bytes-delta)break;
        }
        if(i==plan.load_count)return RYZ_ELF_POLICY;
    }
    plan.mapped_bytes = space.mapped.used;
    *out = plan;
    return RYZ_ELF_OK;
}

/* PT_INTERP must be wholly in the validated header window. The guest
 * linker reads PT_DYNAMIC and PT_TLS from the faulted load segments. */
int ryz_elf64_plan_app(const unsigned char *image,size_t length,uint64_t file_length,
                       uint64_t bias,RyzElf64Plan *out)
{
    return plan_image(image,length,file_length,bias,1,1,UINT64_C(1024)*1024*1024,out);
}

int ryz_elf64_plan_paged(const unsigned char *image,size_t length,uint64_t file_length,RyzElf64Plan *out)
{
    if(length>4096)return RYZ_ELF_BAD_ARG;
    return plan_image(image,length,file_length,0,0,0,UINT64_C(4112)*1024*1024,out);
}

int ryz_elf64_plan_window(const unsigned char *image,size_t length,uint64_t file_length,RyzElf64Plan *out)
{
    /* File-backed jobs can inspect static TLS in the first-page table. */
    if(length>4096)return RYZ_ELF_BAD_ARG;
    return plan_image(image,length,file_length,0,0,1,RYZ_ELF64_MAX_MAPPED,out);
}

int ryz_elf64_plan_relocated(const unsigned char *image,size_t length,uint64_t bias,int dynamic,RyzElf64Plan *out)
{
    return plan_image(image,length,length,bias,dynamic,0,RYZ_ELF64_MAX_MAPPED,out);
}

int ryz_elf64_plan(const unsigned char *image,size_t length,RyzElf64Plan *out)
{
    return ryz_elf64_plan_relocated(image,length,0,0,out);
}

int ryz_elf64_materialize(const unsigned char *image, size_t image_length,
                          const RyzElf64Segment *segment,
                          unsigned char *destination, size_t capacity)
{
    if (image == NULL || segment == NULL || destination == NULL)
        return RYZ_ELF_BAD_ARG;
    if (segment->file_bytes > segment->memory_bytes ||
        segment->memory_bytes > RYZ_ELF64_MAX_MAPPED ||
        segment->memory_bytes > (uint64_t)capacity ||
        segment->memory_bytes > SIZE_MAX ||
        segment->file_bytes > SIZE_MAX ||
        !span(image_length, segment->file_offset, segment->file_bytes))
        return RYZ_ELF_BOUNDS;
    memset(destination, 0, (size_t)segment->memory_bytes);
    memcpy(destination, image + (size_t)segment->file_offset,
           (size_t)segment->file_bytes);
    return RYZ_ELF_OK;
}
const char *ryz_elf64_error(int error)
{
    switch (error) {
    case RYZ_ELF_OK: return "ok";
    case RYZ_ELF_BAD_ARG: return "invalid-argument";
    case RYZ_ELF_BAD_HEADER: return "invalid-elf-header";
    case RYZ_ELF_UNSUPPORTED: return "unsupported-elf-feature";
    case RYZ_ELF_BOUNDS: return "out-of-bounds";
    case RYZ_ELF_POLICY: return "unsafe-memory-layout";
    case RYZ_ELF_NO_ENTRY: return "missing-executable-entry";
    default: return "unknown-error";
    }
}
