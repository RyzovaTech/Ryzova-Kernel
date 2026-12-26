/* SPDX-License-Identifier: GPL-3.0-only */
#include "api.h"
#ifdef CW_PLAN9
#include <ryzmem.h>
#else
#include "../../../sys/include/ryzmem.h"
#endif
#ifndef CW_PLAN9
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif
static uint16_t u16(const unsigned char *p) { return (uint16_t)(p[0]|(uint16_t)p[1]<<8); }
static uint32_t u32(const unsigned char *p) { return (uint32_t)u16(p)|(uint32_t)u16(p+2)<<16; }
static uint64_t u64(const unsigned char *p) { return (uint64_t)u32(p)|(uint64_t)u32(p+4)<<32; }
static int span(uint64_t size,uint64_t off,uint64_t len) { return off<=size && len<=size-off; }

/* Both callers have checked that the complete 24-byte PE/COFF header is present. */
static int coff_header(const unsigned char *h,int dll) {
    uint16_t count=u16(h+6),flags=u16(h+22);
    if(memcmp(h,"PE\0\0",4))return CW_HEADER;
    if(u16(h+4)!=0x8664 || !count || count>CW_MAX_SECTIONS ||
       !(flags&2) || !!(flags&0x2000)!=dll || u16(h+20)<240)return CW_UNSUPPORTED;
    return CW_OK;
}

/* The caller reserves the destination before reading. */
static int fill_input(int fd,CwInput *in,size_t end) {
    long n;
    while(in->size<end){
        n=read(fd,in->bytes+in->size,end-in->size);
#ifndef CW_PLAN9
        if(n<0 && errno==EINTR)continue;
#endif
        if(n<=0){in->error="short executable read";return -1;}
        in->size+=(size_t)n;
    }
    return CW_OK;
}

static int reserve_input(CwInput *in,size_t end) {
    unsigned char *p;
    if(end<=in->size)return CW_OK;
    p=realloc(in->bytes,end);
    if(!p){in->error="input buffer";return CW_MEMORY;}
    in->bytes=p;
    return CW_OK;
}

static int read_through(int fd,CwInput *in,uint64_t length,uint64_t end) {
    int status;
    if(end>length){in->error="truncated PE input";return CW_HEADER;}
    if(end>CW_MAX_FILE){in->error="required PE data exceeds 4 MiB prefix";return CW_BOUNDS;}
    status=reserve_input(in,(size_t)end);
    if(status)return status;
    return fill_input(fd,in,(size_t)end);
}

/* Compare original PE file offsets before translating any buffer offsets. */
static int raw_overlap(const unsigned char *table,uint32_t i,uint32_t raw,uint32_t bytes) {
    uint32_t j,other,n;
    if(!bytes)return 0;
    for(j=0;j<i;j++){
        other=u32(table+40*j+20);n=u32(table+40*j+16);
        if(n && (uint64_t)raw<(uint64_t)other+n && (uint64_t)other<(uint64_t)raw+bytes)return 1;
    }
    return 0;
}

static int seek_input(int fd,uint32_t raw,CwInput *in) {
    int64_t at;
#ifdef CW_PLAN9
    at=seek(fd,(int64_t)raw,0);
#else
    if((uint64_t)(off_t)raw!=raw){
        in->error="PE offset not representable";return CW_BOUNDS;
    }
    do{at=lseek(fd,(off_t)raw,SEEK_SET);}while(at<0 && errno==EINTR);
#endif
    if(at!=(int64_t)raw){in->error="PE section seek failed";return -1;}
    return CW_OK;
}

/* Exactly one aligned WIN_CERTIFICATE at EOF. Inspect framing only.
   The payload is opaque and conveys no trust or extra privileges. */
static int cert_range(uint64_t length,uint32_t headers,uint32_t at,uint32_t n) {
    return at>=headers && !(at&7) && n>8 && n<=65536 && !(n&7) && (uint64_t)at+n==length;
}
static int cert_record(const unsigned char *c,uint32_t n) {
    return u32(c)==n && u16(c+4)==0x200 && u16(c+6)==2;
}

/* Keep the original headers, including padding and raw pointers. Append only
   nonempty section payloads, using the same descriptor as the length check. */
static int read_sections(int fd,CwInput *in,uint64_t length,uint32_t table,
                         uint32_t count,uint32_t headers,uint64_t total) {
    uint64_t position=headers;
    uint32_t i,raw,bytes;
    int status;
    if(total>CW_MAX_FILE){in->error="PE headers and sections exceed 4 MiB";return CW_BOUNDS;}
    status=reserve_input(in,(size_t)total);
    if(status)return status;
    status=fill_input(fd,in,headers);
    if(status)return status;
    for(i=0;i<count;i++){
        bytes=u32(in->bytes+table+i*40+16);
        if(!bytes)continue;
        raw=u32(in->bytes+table+i*40+20);
        if(position!=raw){
            status=seek_input(fd,raw,in);
            if(status)return status;
        }
        status=fill_input(fd,in,in->size+bytes);
        if(status)return status;
        position=(uint64_t)raw+bytes;
    }
    in->section_file_size=length;
    return CW_OK;
}

/* Inspect the record before the aggregate size check, even on oversized
   images. Keep it after the packed sections for independent revalidation. */
static int read_certified_input(int fd,CwInput *in,uint64_t length,uint32_t table,
                                uint32_t count,uint32_t headers,uint64_t total,uint32_t at,uint32_t n) {
    CwInput cert;
    int status;
    memset(&cert,0,sizeof(cert));
    status=seek_input(fd,at,in);
    if(status)return status;
    status=read_through(fd,&cert,n,n);
    if(status)in->error=cert.error;
    else if(!cert_record(cert.bytes,n)){
        in->error="unsupported WIN_CERTIFICATE record";status=CW_UNSUPPORTED;
    }else if(total+n>CW_MAX_FILE){
        in->error="PE headers, sections and certificate exceed 4 MiB";status=CW_BOUNDS;
    }
    if(!status)status=seek_input(fd,(uint32_t)in->size,in);
    if(!status)status=read_sections(fd,in,length,table,count,headers,total+n);
    if(!status){
        memcpy(in->bytes+in->size,cert.bytes,n);
        in->size+=n;
    }
    free(cert.bytes);
    return status;
}

/* The ordinary planner validates all RVA directories and debug backing. */
static int read_large(int fd,CwInput *in,uint64_t length,int mode) {
    int sections=mode!=CW_INPUT_PREFIX;
    uint32_t cert,cert_bytes;
    uint32_t pe,opt,table,headers,i;
    uint16_t count;
    uint64_t end;
    const unsigned char *s;
    int status;

    status=read_through(fd,in,length,64);
    if(status)return status;
    pe=u32(in->bytes+60);
    if(memcmp(in->bytes,"MZ",2) || pe<64){
        in->error="invalid DOS header";return CW_HEADER;
    }
    status=read_through(fd,in,length,(uint64_t)pe+24);
    if(status)return status;
    status=coff_header(in->bytes+pe,0);
    if(status){in->error="expected AMD64 PE executable";return status;}
    if(u32(in->bytes+pe+12) || u32(in->bytes+pe+16)){
        in->error="unsupported COFF symbol table";return CW_UNSUPPORTED;
    }
    count=u16(in->bytes+pe+6);
    /* pe+24 is now within CW_MAX_FILE, optional size is 16-bit. */
    opt=pe+24;
    table=opt+u16(in->bytes+pe+20);
    end=table+(uint64_t)count*40;
    status=read_through(fd,in,length,end);
    if(status)return status;
    if(u16(in->bytes+opt)!=0x20b){in->error="expected PE32+";return CW_HEADER;}
    headers=u32(in->bytes+opt+60);
    if(headers<end){in->error="section table outside PE headers";return CW_MAPPING;}
    /* The security directory is a file offset even for an unmapped certificate.
       An incomplete pair or a hidden nonzero slot is also outside this profile. */
    cert=u32(in->bytes+opt+144);cert_bytes=u32(in->bytes+opt+148);
    if(mode==CW_INPUT_CERTIFICATE){
        if(u32(in->bytes+opt+108)<=4 || !cert_range(length,headers,cert,cert_bytes)){
            in->error="invalid PE certificate range";return CW_HEADER;
        }
    }else if(cert || cert_bytes){
        in->error="unsupported PE certificate directory";return CW_UNSUPPORTED;
    }
    /* Do not treat undeclared directory slots as spare file pointers. */
    for(i=u32(in->bytes+opt+108);i<16;i++){
        if(u64(in->bytes+opt+112+i*8)){
            in->error="undeclared PE directory";return CW_HEADER;
        }
    }
    end=headers;
    for(i=0;i<count;i++){
        uint32_t raw,bytes;
        s=in->bytes+table+i*40;
        if(u32(s+24) || u32(s+28) || u16(s+32) || u16(s+34)){
            in->error="unsupported COFF relocations or line numbers";return CW_UNSUPPORTED;
        }
        raw=u32(s+20);bytes=u32(s+16);
        if((bytes && raw<headers) || !span(length,raw,bytes)){
            in->error="invalid or truncated PE section";return CW_MAPPING;
        }
        if(cert && bytes && !span(cert,raw,bytes)){
            in->error="PE section overlaps certificate";return CW_MAPPING;
        }
        if(sections){
            if(raw_overlap(in->bytes+table,i,raw,bytes)){
                in->error="overlapping PE sections";return CW_MAPPING;
            }
            end+=bytes; /* At most CW_MAX_SECTIONS 32-bit sizes plus headers. */
        }else if(bytes && (uint64_t)raw+bytes>end)end=(uint64_t)raw+bytes;
    }
    if(cert)return read_certified_input(fd,in,length,table,count,headers,end,cert,cert_bytes);
    if(sections)return read_sections(fd,in,length,table,count,headers,end);
    return read_through(fd,in,length,end);
}

int cw_read_image(int fd,int mode,CwInput *in) {
    uint64_t length;
    int status;
#ifdef CW_PLAN9
    Dir *d;
#else
    struct stat st;
#endif
    if(!in)return CW_HEADER;
    memset(in,0,sizeof(*in));
#ifdef CW_PLAN9
    d=dirfstat(fd);
    if(!d || (d->mode&DMDIR) || d->length<=0){
        free(d);in->error="invalid image size";return CW_HEADER;
    }
    length=d->length;
    free(d);
#else
    if(fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size<0){
        in->error="expected regular executable file";return -1;
    }
    length=(uint64_t)st.st_size;
#endif
    if(mode==CW_INPUT_CERTIFICATE)status=read_large(fd,in,length,mode);
    else if(length<=CW_MAX_FILE)status=read_through(fd,in,length,length);
    else if(mode==CW_INPUT_PREFIX || mode==CW_INPUT_SECTIONS)
        status=read_large(fd,in,length,mode);
    else {in->error="image exceeds 4 MiB";status=CW_HEADER;}
    if(status){
        free(in->bytes);
        in->bytes=NULL;
        in->size=0;
    }
    return status;
}

static uint32_t page(uint32_t n) { return (n+4095U)&~4095U; }
static int address_base(uint64_t base,uint32_t size) {
    return base>=65536 && !(base&65535) && base<UINT64_C(0x00007fff00000000) &&
        size<=UINT64_C(0x00007fff00000000)-base;
}
static int section_at(const CwPlan *p,uint32_t off,uint32_t size,int backed) {
    uint32_t i;
    for(i=0;i<p->count;i++) {
        const CwSection *s=&p->sections[i];
        if(off>=s->rva && span(backed?s->bytes:s->size,off-s->rva,size))return (int)i;
    }
    return -1;
}
/* TLS VAs belong to this image; no host pointer is ever followed. */
static int tls_address(const CwPlan *p,uint64_t va,uint32_t bytes,uint32_t *rva) {
    if(va<p->preferred_base || !span(p->image_bytes,va-p->preferred_base,bytes))return 0;
    *rva=(uint32_t)(va-p->preferred_base);return 1;
}
static int tls_location(const unsigned char *f,const CwPlan *p,uint32_t table,
                         uint32_t rva,uint32_t bytes,unsigned int rights,int backed) {
    int index=section_at(p,rva,bytes,backed);
    if(index<0 || p->sections[index].permissions!=rights ||
       !span(u32(f+table+(uint32_t)index*40+8),rva-p->sections[index].rva,bytes))return -1;
    return index;
}
static int tls_metadata(const unsigned char *f,CwPlan *p,uint32_t table,uint32_t rva,uint32_t bytes) {
    const unsigned char *d;uint64_t start,end,callbacks;uint32_t at,flags,i;int index;
    if(!bytes)return CW_OK;
    if(bytes!=40 || (rva&7))return CW_HEADER;
    index=tls_location(f,p,table,rva,40,CW_R,1);
    if(index<0)return CW_MAPPING;
    d=f+p->sections[index].raw+rva-p->sections[index].rva;
    start=u64(d);end=u64(d+8);callbacks=u64(d+24);flags=u32(d+36);
    if((flags&~0x00f00000U) || ((flags>>20)&15)>13)return CW_UNSUPPORTED;
    if(end<start || end-start>CW_TLS_LIMIT || u32(d+32)>CW_TLS_LIMIT-(end-start))return CW_BOUNDS;
    p->tls_bytes=(uint32_t)(end-start);p->tls_zero=u32(d+32);
    if(p->tls_bytes){
        if(!tls_address(p,start,p->tls_bytes,&p->tls_rva))return CW_MAPPING;
        index=section_at(p,p->tls_rva,p->tls_bytes,1);
        if(index<0 || !(p->sections[index].permissions&CW_R) || (p->sections[index].permissions&CW_X) ||
           !span(u32(f+table+(uint32_t)index*40+8),p->tls_rva-p->sections[index].rva,p->tls_bytes))return CW_MAPPING;
    }else if(start && !tls_address(p,start,0,&at))return CW_MAPPING;
    if(!tls_address(p,u64(d+16),4,&p->tls_index) || (p->tls_index&3) ||
       tls_location(f,p,table,p->tls_index,4,CW_R|CW_W,0)<0)return CW_MAPPING;
    if(p->iat_bytes && (uint64_t)p->tls_index<(uint64_t)p->iat_rva+p->iat_bytes &&
       (uint64_t)p->iat_rva<(uint64_t)p->tls_index+4)return CW_MAPPING;
    if(callbacks){
        if(!tls_address(p,callbacks,8,&at) || (at&7))return CW_MAPPING;
        for(i=0;i<=CW_TLS_CALLBACKS;i++){
            uint64_t callback;uint32_t target;
            index=tls_location(f,p,table,at+8*i,8,CW_R,1);
            if(index<0)return CW_MAPPING;
            callback=u64(f+p->sections[index].raw+at+8*i-p->sections[index].rva);
            if(!callback)break;
            if(i==CW_TLS_CALLBACKS)return CW_BOUNDS;
            if(!tls_address(p,callback,1,&target) || tls_location(f,p,table,target,1,CW_R|CW_X,1)<0)return CW_MAPPING;
            p->tls_callbacks[p->tls_count++]=target;
        }
    }
    p->tls_present=1;return CW_OK;
}
/* Validate relocations using immutable file bytes, before touching the arena.
   Strict ordered DIR64 targets prevent duplicate patches and table self-mutation. */
static int relocations(const unsigned char *f,const CwPlan *p,unsigned char *image) {
    uint32_t pos=0,previous=0; int have=0,index;
    const unsigned char *table;
    if(!p->reloc_bytes)return p->base==p->preferred_base?CW_OK:CW_RELOCATION;
    index=section_at(p,p->reloc_rva,p->reloc_bytes,1);
    if(index<0)return CW_RELOCATION;
    table=f+p->sections[index].raw+(p->reloc_rva-p->sections[index].rva);
    while(pos<p->reloc_bytes) {
        uint32_t rva,bytes,k;
        if(!span(p->reloc_bytes,pos,8))return CW_RELOCATION;
        rva=u32(table+pos);bytes=u32(table+pos+4);
        if((rva&4095) || bytes<8 || (bytes&3) || !span(p->reloc_bytes,pos,bytes))return CW_RELOCATION;
        for(k=8;k<bytes;k+=2) {
            uint16_t entry=u16(table+pos+k);uint32_t target;
            if(!(entry>>12))continue;
            if((entry>>12)!=10)return CW_RELOCATION;
            if(rva>UINT32_MAX-(entry&4095U))return CW_RELOCATION;
            target=rva+(entry&4095U);
            if(section_at(p,target,8,1)<0 || (have && target<previous+8U) ||
               ((uint64_t)target<(uint64_t)p->reloc_rva+p->reloc_bytes &&
                (uint64_t)p->reloc_rva<(uint64_t)target+8))return CW_RELOCATION;
            if(p->iat_bytes && (uint64_t)target<(uint64_t)p->iat_rva+p->iat_bytes &&
               (uint64_t)p->iat_rva<(uint64_t)target+8)return CW_RELOCATION;
            previous=target;have=1;
            if(image) {
                uint64_t v=u64(image+target);unsigned int n;
                /* Address arithmetic follows 64-bit PE DIR64 addition. */
                v+=p->base-p->preferred_base;
                for(n=0;n<8;n++)image[target+n]=(unsigned char)(v>>(8*n));
            }
        }
        pos+=bytes;
    }
    return CW_OK;
}
/* Debug records are inert bytes: never load a PDB, follow a path or run code.
   Both RVA and raw file location must agree on a bounded backed payload. */
static int debug_metadata(const unsigned char *f,const CwPlan *p,uint32_t sections,uint32_t rva,uint32_t bytes) {
    uint32_t i;int index;const unsigned char *table;
    if(!bytes)return CW_OK;
    if(bytes%28 || bytes>28U*32U)return CW_HEADER;
    index=section_at(p,rva,bytes,1);if(index<0)return CW_HEADER;
    table=f+p->sections[index].raw+(rva-p->sections[index].rva);
    for(i=0;i<bytes;i+=28) {
        uint32_t length=u32(table+i+16),at=u32(table+i+20),raw=u32(table+i+24);
        if(u32(table+i))return CW_UNSUPPORTED;
        if(!length){if(at || raw)return CW_HEADER;continue;}
        index=section_at(p,at,length,1);
        if(index<0 || (uint64_t)u32(f+sections+40*(uint32_t)index+20)+at-p->sections[index].rva!=raw)return CW_HEADER;
    }
    return CW_OK;
}
static const unsigned char *backed(const unsigned char *f,const CwPlan *p,uint32_t rva,uint32_t size) {
    int i=section_at(p,rva,size,1);
    if(i<0)return NULL;
    return f+p->sections[i].raw+(rva-p->sections[i].rva);
}
static int ascii_name(const unsigned char *f,const CwPlan *p,uint32_t rva,char *out,uint32_t cap) {
    uint32_t n;
    for(n=0;n<cap;n++) {
        const unsigned char *c;
        if(rva>UINT32_MAX-n)return 0;
        c=backed(f,p,rva+n,1);if(!c || *c>127)return 0;
        out[n]=(char)*c;if(!*c)return n!=0;
    }
    return 0;
}
/* Resolve a one-based stop slot against the same immutable, admitted image. */
int cw_import_label(const unsigned char *file,const CwPlan *plan,uint32_t slot,char *module,char *symbol) {
    const CwImport *entry;
    char *p;
    if(!slot || slot>plan->import_count)return 0;
    entry=&plan->imports[slot-1];
    if(!ascii_name(file,plan,entry->module_rva,module,64) ||
       !ascii_name(file,plan,entry->name_rva,symbol,128))return 0;
    for(p=module;*p;p++)if(*p<32 || *p==127)*p='?';
    for(p=symbol;*p;p++)if(*p<32 || *p==127)*p='?';
    return 1;
}
/* Dynamic and startup lookup must agree on both the exact export spelling
   and the nonzero ordinal base. A zero return always means no code target. */
uint64_t cw_dll_export(const CwDll *d,const char *name,uint32_t ordinal) {
    uint32_t i,index;
    if(name){
        for(i=0;i<d->named;i++)if(!strcmp(name,d->names[i]))break;
        if(i==d->named)return 0;
        index=d->indexes[i];
    }else{
        if(ordinal<d->first)return 0;
        index=ordinal-d->first;
    }
    return index<d->count?d->plan.base+d->targets[index]:0;
}
/* Each file is a leaf DLL. cw_plan_dll calls the DLL-only validator with
   linking disabled, so parsing cannot recurse down a dependency chain. */
static int plan_modules(CwLinks *links,const CwPlan *app) {
    uint32_t i,j;
    int status;
    if(!links->count || links->count>CW_LINK_LIMIT || links->active)return CW_API;
    links->bytes=links->used=0;
    memset(links->targets,0,sizeof(links->targets));
    for(i=0;i<links->count;i++){
        CwDll *d=&links->modules[i];
        status=cw_plan_dll(&links->files[i],app,d);
        if(status)return status;
        for(j=0;j<i;j++){
            CwDll *other=&links->modules[j];
            if(!strcmp(d->name,other->name))return CW_UNSUPPORTED;
            if(d->plan.base<other->plan.base+other->plan.image_bytes &&
               other->plan.base<d->plan.base+d->plan.image_bytes)return CW_MAPPING;
        }
        links->bytes+=d->plan.image_bytes;
        if((uint64_t)links->bytes+app->image_bytes+CW_STACK+4096>CW_MAX_MEMORY)return CW_MEMORY;
    }
    return CW_OK;
}
static int import_table(const unsigned char *f,CwPlan *p,uint32_t rva,uint32_t bytes,int bindings,CwLinks *links) {
    const unsigned char *table;uint32_t modules,mi,total=0,minimum=UINT32_MAX,maximum=0;
    char module_names[16][64];
    uint32_t lookup_rva[16],iat_rva[16],iat_bytes[16],advertised_rva=p->iat_rva,advertised_bytes=p->iat_bytes;
    if(!bytes)return advertised_bytes?CW_HEADER:CW_OK;
    if((rva&3) || bytes<40 || !(table=backed(f,p,rva,bytes)))return CW_HEADER;
    if(bytes>65536)return CW_UNSUPPORTED;
    /* The directory can include ILTs, IATs and names after its terminator.
       Bound the descriptor scan independently of that trailing payload. */
    for(modules=0;modules<=16;modules++){
        if(!span(bytes,modules*20,20))return CW_HEADER;
        for(mi=0;mi<20;mi++)if(table[modules*20+mi])break;
        if(mi==20)break;
        if(modules==16)return CW_UNSUPPORTED;
    }
    if(!modules)return CW_HEADER;
    for(mi=0;mi<modules;mi++) {
        const CwDll *library=NULL;
        const unsigned char *d=table+mi*20;uint32_t oft=u32(d),ft=u32(d+16),n,k,module_id;char module[64],name[128];
        if(u32(d+4) || u32(d+8) || !ft || (ft&7) || (oft&7) || !ascii_name(f,p,u32(d+12),module,sizeof(module)))return CW_UNSUPPORTED;
        for(n=0;module[n];n++)if(module[n]>='A' && module[n]<='Z')module[n]=(char)(module[n]+32);
        module_id=(uint32_t)cw_api_module_id(module);
        if(!module_id && links){
            for(k=0;k<links->count;k++)if(!strcmp(module,links->modules[k].name))break;
            if(k==links->count)return CW_UNSUPPORTED;
            library=&links->modules[k];
            links->used|=1U<<k;
        }
        if(!module_id && !library && !(p->profile_flags&CW_PROFILE_DEFER_IMPORTS))return CW_UNSUPPORTED;
        for(k=0;k<mi;k++)if(!strcmp(module_names[k],module))return CW_UNSUPPORTED;
        strcpy(module_names[mi],module);if(!oft)oft=ft;
        for(n=0;n<=CW_MAX_IMPORTS;n++) {
            const unsigned char *lookup,*iat;uint64_t value;int api;
            if(oft>UINT32_MAX-n*8 || ft>UINT32_MAX-n*8)return CW_HEADER;
            lookup=backed(f,p,oft+n*8,8);iat=backed(f,p,ft+n*8,8);
            if(!lookup || !iat || u64(lookup)!=u64(iat))return CW_HEADER;
            value=u64(lookup);if(!value)break;
            if(total==CW_MAX_IMPORTS)return CW_UNSUPPORTED;
            p->imports[total].module_rva=u32(d+12);
            p->imports[total].iat=ft+n*8;
            if(value&UINT64_C(0x8000000000000000)){
                /* PE32+ ordinal thunks reserve every bit between the flag
                   and the low word. Built-in contracts remain name-only. */
                if(!library || (value&UINT64_C(0x7fffffffffff0000)))return CW_UNSUPPORTED;
                links->targets[total]=cw_dll_export(library,NULL,(uint16_t)value);
            }else{
                if(value>UINT32_MAX-2 || !backed(f,p,(uint32_t)value,2) ||
                   !ascii_name(f,p,(uint32_t)value+2,name,sizeof(name)))return CW_UNSUPPORTED;
                p->imports[total].name_rva=(uint32_t)value+2;
                if(library)links->targets[total]=cw_dll_export(library,name,0);
            }
            if(library){
                if(!links->targets[total])return CW_UNSUPPORTED;
                p->imports[total++].api=CW_DLL_IMPORT;
                continue;
            }
            api=cw_api_id(name);
            if(!(bindings&CW_BIND_DLL) && api>=CW_LOAD_LIBRARY_A && api<=CW_MODULE_HANDLE_W)api=-1;
            /* Legacy trace masks deliberately leave these slots unresolved.
               Strict images always require their exact static API grants. */
            if(p->profile_flags&CW_PROFILE_DEFER_IMPORTS){
                if(!(bindings&CW_BIND_CONSOLE) && api>=CW_READ_CONSOLE_W && api<=CW_CRT_ABORT)api=-1;
                if(!(bindings&CW_BIND_INPUT_FILES) && api>=CW_CRT_OPEN && api<=CW_CRT_READ)api=-1;
            }
            if(api<0 || !cw_api_module_matches((unsigned int)api,module)){
                if(!(p->profile_flags&CW_PROFILE_DEFER_IMPORTS))return CW_UNSUPPORTED;
                api=-1;p->unresolved_imports++;
            }else {
                if(cw_plan_has_api(p,(unsigned int)api))return CW_UNSUPPORTED;
                cw_plan_add_api(p,(unsigned int)api);
            }
            p->imports[total++].api=api<0?UINT32_MAX:(uint32_t)api;
        }
        if(!n)return CW_HEADER;
        lookup_rva[mi]=oft;iat_rva[mi]=ft;iat_bytes[mi]=(n+1)*8;
        if(((uint64_t)ft<(uint64_t)rva+(modules+1)*20 && (uint64_t)rva<(uint64_t)ft+iat_bytes[mi]) ||
           ((uint64_t)oft<(uint64_t)rva+(modules+1)*20 && (uint64_t)rva<(uint64_t)oft+iat_bytes[mi]))return CW_HEADER;
        {
            int section=section_at(p,ft,iat_bytes[mi],1);
            if(section<0 || !(p->sections[section].permissions&CW_R) || (p->sections[section].permissions&CW_X))return CW_MAPPING;
        }
        if(ft<minimum)minimum=ft;
        if(ft>UINT32_MAX-iat_bytes[mi])return CW_HEADER;
        if(ft+iat_bytes[mi]>maximum)maximum=ft+iat_bytes[mi];
        for(k=0;k<mi;k++)if((uint64_t)ft<(uint64_t)iat_rva[k]+iat_bytes[k] && (uint64_t)iat_rva[k]<(uint64_t)ft+iat_bytes[mi])return CW_HEADER;
    }
    for(mi=0;mi<modules;mi++) {
        uint32_t k;for(k=0;k<modules;k++)if((lookup_rva[mi]!=iat_rva[k] || mi!=k) &&
            (uint64_t)lookup_rva[mi]<(uint64_t)iat_rva[k]+iat_bytes[k] && (uint64_t)iat_rva[k]<(uint64_t)lookup_rva[mi]+iat_bytes[mi])return CW_HEADER;
    }
    p->import_count=total;p->iat_rva=minimum;p->iat_bytes=maximum-minimum;
    if(advertised_bytes && (advertised_rva!=minimum || advertised_bytes!=p->iat_bytes))return CW_HEADER;
    /* Protect the entire aggregate range, including alignment gaps. */
    if(section_at(p,minimum,p->iat_bytes,1)<0)return CW_HEADER;
    return CW_OK;
}
static int nonvolatile_register(unsigned int n) { return n==3 || (n>=5 && n<=7) || n>=12; }
/* Diagnostic-only data admission: handlers are never invoked/unwound. */
static int opaque_unwind(const unsigned char *f,const CwPlan *p,uint32_t rva,uint32_t bytes) {
    const unsigned char *table=backed(f,p,rva,bytes);uint32_t i,previous=0;int section;
    if(bytes%12 || bytes>65536 || !table)return CW_HEADER;
    section=section_at(p,rva,bytes,1);
    if(section<0 || p->sections[section].permissions!=CW_R)return CW_MAPPING;
    for(i=0;i<bytes;i+=12){
        uint32_t start=u32(table+i),end=u32(table+i+4),at=u32(table+i+8),extent,flags;
        const unsigned char *u;
        if(start>=end || (i && start<previous) || (at&3))return CW_HEADER;
        section=section_at(p,start,end-start,1);
        if(section<0 || p->sections[section].permissions!=(CW_R|CW_X) || !(u=backed(f,p,at,4)))return CW_MAPPING;
        flags=u[0]>>3;if((u[0]&7)!=1 || (flags&~3U))return CW_UNSUPPORTED;
        extent=4+(((uint32_t)u[2]+1)&~1U)*2;
        if(flags)extent+=4;
        section=section_at(p,at,extent,1);
        if(section<0 || p->sections[section].permissions!=CW_R)return CW_MAPPING;
        if(flags){
            uint32_t handler=u32(u+extent-4);
            section=section_at(p,handler,1,1);
            if(section<0 || p->sections[section].permissions!=(CW_R|CW_X))return CW_MAPPING;
        }
        previous=end;
    }
    return CW_OK;
}
/* Admit ordinary compiler unwind descriptions, not handlers or actual unwinding. */
static int unwind_metadata(const unsigned char *f,const CwPlan *p,uint32_t rva,uint32_t bytes) {
    uint32_t i,previous=0;const unsigned char *table;
    if(!bytes)return CW_OK;
    if(p->profile_flags&CW_PROFILE_OPAQUE_UNWIND)return opaque_unwind(f,p,rva,bytes);
    if(bytes%12 || bytes>12U*1024U || !(table=backed(f,p,rva,bytes)))return CW_HEADER;
    for(i=0;i<bytes;i+=12) {
        uint32_t start=u32(table+i),end=u32(table+i+4),at=u32(table+i+8),k=0,last;
        const unsigned char *u;int section;unsigned int count,frame;
        if(start>=end || (i && start<previous))return CW_HEADER;
        section=section_at(p,start,end-start,1);
        if(section<0 || !(p->sections[section].permissions&CW_X) || (at&3) || !(u=backed(f,p,at,4)))return CW_HEADER;
        if(u[0]!=1)return CW_UNSUPPORTED; /* version 1, flags 0: no handlers/chains */
        count=u[2];frame=u[3]&15;
        if(u[1]>end-start || (!frame && u[3]) || (frame && !nonvolatile_register(frame)) || !backed(f,p,at,4+((count+1)&~1U)*2))return CW_HEADER;
        last=u[1];
        while(k<count) {
            unsigned int offset=u[4+k*2],op=u[5+k*2]&15,info=u[5+k*2]>>4,extra=0;
            if(offset>last)return CW_HEADER;
            last=offset;
            switch(op) {
            case 0:if(!nonvolatile_register(info))return CW_HEADER;break;
            case 1:if(info>1)return CW_UNSUPPORTED;extra=info?2:1;break;
            case 2:break;
            case 3:if(info || !frame)return CW_HEADER;break;
            case 4:case 5:if(!nonvolatile_register(info))return CW_HEADER;extra=op==4?1:2;break;
            case 8:case 9:if(info<6)return CW_HEADER;extra=op==8?1:2;break;
            default:return CW_UNSUPPORTED;
            }
            if(k+extra>=count)return CW_HEADER;
            k+=1+extra;
        }
        previous=end;
    }
    return CW_OK;
}
static int plan_image(const unsigned char *f,size_t size,uint64_t base,CwPlan *out,
                       uint32_t *unsupported_directory,uint32_t profile,uint64_t section_file_size,int bindings,int dll,CwLinks *links) {
    uint32_t cert=0,cert_bytes=0;
    RyzMemSpace space;
    CwPlan p;uint32_t pe,opt,table,alignment,file_alignment,dirs,i,entry_ok=0;
    uint16_t optional,count,characteristics;
    uint64_t file_size=section_file_size?section_file_size:size;
    uint32_t debug_rva=0,debug_bytes=0,imports_rva=0,imports_bytes=0,unwind_rva=0,unwind_bytes=0;
    uint32_t resource_rva=0,resource_bytes=0,unsupported=UINT32_MAX;
    uint32_t tls_rva=0,tls_bytes=0;
    if(unsupported_directory)*unsupported_directory=UINT32_MAX;
    if(out)memset(out,0,sizeof(*out));
    if(profile&~CW_PROFILE_TRACE)return CW_UNSUPPORTED;
    if(!f || !out || size>CW_MAX_FILE || !span(size,0,64) || f[0]!='M' || f[1]!='Z')return CW_HEADER;
    pe=u32(f+60);
    if(pe<64 || !span(size,pe,24))return CW_HEADER;
    i=coff_header(f+pe,dll);if(i)return (int)i;
    optional=u16(f+pe+20);count=u16(f+pe+6);characteristics=u16(f+pe+22);
    /* Bounds above guarantee pe+24 is representable within the 4 MiB cap. */
    opt=pe+24;
    if(!span(size,opt,optional) || u16(f+opt)!=0x20b)return CW_HEADER;
    if(u16(f+opt+68)!=3 && !(cw_present && profile==CW_PROFILE_TRACE && u16(f+opt+68)==2))return CW_UNSUPPORTED;
    memset(&p,0,sizeof(p));
    p.profile_flags=profile;
    alignment=u32(f+opt+32);file_alignment=u32(f+opt+36);dirs=u32(f+opt+108);
    p.preferred_base=u64(f+opt+24);p.base=base?base:p.preferred_base;
    p.entry=u32(f+opt+16);p.image_bytes=u32(f+opt+56);p.headers=u32(f+opt+60);p.count=count;
    table=opt+optional;
    if(alignment<4096 || alignment>(1U<<20) || (alignment&(alignment-1)) ||
       file_alignment<512 || file_alignment>65536 || (file_alignment&(file_alignment-1)) ||
       alignment<file_alignment || !p.image_bytes || p.image_bytes>CW_MAX_MEMORY-CW_STACK ||
       p.image_bytes%alignment || !address_base(p.preferred_base,p.image_bytes) ||
       !address_base(p.base,p.image_bytes) || !p.headers || p.headers%file_alignment ||
       p.headers>p.image_bytes || !span(size,0,p.headers) ||
       !span(p.headers,table,(uint64_t)count*40))return CW_MAPPING;
    if(dirs>16 || !span(optional,112,(uint64_t)dirs*8))return CW_HEADER;
    if(dll || (bindings&CW_BIND_CERTIFICATE)){
        if(u32(f+pe+12) || u32(f+pe+16))return CW_UNSUPPORTED;
        for(i=dirs;i<16;i++)if(u64(f+opt+112+i*8))return CW_HEADER;
    }
    for(i=0;i<dirs;i++) {
        uint32_t rva=u32(f+opt+112+8*i),bytes=u32(f+opt+116+8*i);
        if(!rva && !bytes)continue;
        if(!rva || !bytes)return CW_HEADER;
        if(dll){
            if(i==1){imports_rva=rva;imports_bytes=bytes;}
            else if(i!=0)return CW_UNSUPPORTED;
            continue;
        }
        if(i==4 && (bindings&CW_BIND_CERTIFICATE)){
            if(!cert_range(file_size,p.headers,rva,bytes) || bytes>size ||
               !cert_record(f+size-bytes,bytes))return CW_HEADER;
            cert=rva;cert_bytes=bytes;
        }else if(i==1){imports_rva=rva;imports_bytes=bytes;}
        else if(i==2){resource_rva=rva;resource_bytes=bytes;}
        else if(i==3){unwind_rva=rva;unwind_bytes=bytes;}
        else if(i==12){p.iat_rva=rva;p.iat_bytes=bytes;}
        else if(i==5){p.reloc_rva=rva;p.reloc_bytes=bytes;}
        else if(i==6){debug_rva=rva;debug_bytes=bytes;}
        else if(i==9){tls_rva=rva;tls_bytes=bytes;}
        else if(unsupported==UINT32_MAX)unsupported=i;
    }
    if((bindings&CW_BIND_CERTIFICATE) && !cert)return CW_HEADER;
    if(p.reloc_bytes && (characteristics&1))return CW_RELOCATION;
    ryzmem_space(&space,p.image_bytes);
    if(!ryzmem_map(&space,p.base,page(p.headers),RyzMemRead))return CW_MAPPING;
    for(i=0;i<count;i++) {
        const unsigned char *s=f+table+i*40;CwSection *d=&p.sections[i];
        uint32_t virtual_size=u32(s+8),flags=u32(s+36);
        d->rva=u32(s+12);d->bytes=u32(s+16);d->raw=u32(s+20);
        d->size=virtual_size>d->bytes?virtual_size:d->bytes;
        d->permissions=((flags&0x40000000U)?CW_R:0)|((flags&0x80000000U)?CW_W:0)|((flags&0x20000000U)?CW_X:0);
        if(!d->size || d->size>p.image_bytes || d->rva%alignment || d->rva<page(p.headers) ||
           !span(p.image_bytes,d->rva,page(d->size)) ||
           (d->permissions&(CW_W|CW_X))==(CW_W|CW_X) ||
           (d->bytes && (d->raw<p.headers || d->raw%file_alignment || d->bytes%file_alignment || !span(file_size,d->raw,d->bytes))))return CW_MAPPING;
        if((dll || cert) && (u32(s+24) || u32(s+28) || u16(s+32) || u16(s+34)))return CW_UNSUPPORTED;
        if(cert && d->bytes && !span(cert,d->raw,d->bytes))return CW_MAPPING;
        if(dll && (d->permissions!=CW_R && d->permissions!=(CW_R|CW_X)))return CW_MAPPING;
        if(raw_overlap(f+table,i,d->raw,d->bytes))return CW_MAPPING;
        if(!ryzmem_map(&space,p.base+d->rva,page(d->size),d->permissions))return CW_MAPPING;
        if((d->permissions&CW_X) && p.entry>=d->rva &&
           span(virtual_size,p.entry-d->rva,1) && span(d->bytes,p.entry-d->rva,1))entry_ok=1;
    }
    if(dll){
        if(p.entry || !dirs || !u32(f+opt+112))return CW_UNSUPPORTED;
        /* GNU ld emits a null import descriptor even without dependencies. */
        if(imports_bytes){
            const unsigned char *empty=backed(f,&p,imports_rva,imports_bytes);
            if(!empty || (imports_bytes!=20 && imports_bytes!=24))return CW_UNSUPPORTED;
            for(i=0;i<imports_bytes;i++)if(empty[i])return CW_UNSUPPORTED;
        }
        *out=p;
        return CW_OK;
    }
    if(!entry_ok || !ryzmem_access(&space,p.base+p.entry,1,RyzMemExec))return CW_MAPPING;
    if(section_file_size){
        /* Raw file pointers have been validated. Translate only the plan,
           leaving the PE headers seen by the program byte-for-byte intact. */
        uint32_t next=p.headers;
        for(i=0;i<count;i++){
            CwSection *d=&p.sections[i];
            if(!span(size,next,d->bytes))return CW_MAPPING;
            d->raw=next;
            next+=d->bytes;
        }
        if((uint64_t)next+cert_bytes!=size)return CW_MAPPING;
    }
    /* Resources are opaque guest bytes. Never follow resource entries or
       expose Win32 resource APIs under this execution profile. */
    if(resource_bytes){
        int index=section_at(&p,resource_rva,resource_bytes,1);
        const unsigned char *header,*root;
        const CwSection *section;
        uint32_t delta,entries;
        if(index<0 || resource_bytes<16 || (resource_rva&3))return CW_MAPPING;
        section=&p.sections[index];
        header=f+table+(uint32_t)index*40;
        delta=resource_rva-section->rva;
        if(section->permissions!=CW_R || memcmp(header,".rsrc\0\0",8) ||
           !span(u32(header+8),delta,resource_bytes))return CW_MAPPING;
        root=f+section->raw+delta;
        entries=(uint32_t)u16(root+12)+u16(root+14);
        if(!span(resource_bytes,16,(uint64_t)entries*8))return CW_HEADER;
    }
    if(unsupported!=UINT32_MAX){
        if(unsupported_directory)*unsupported_directory=unsupported;
        return CW_UNSUPPORTED;
    }
    i=(uint32_t)tls_metadata(f,&p,table,tls_rva,tls_bytes);if(i)return (int)i;
    if(links){
        i=(uint32_t)plan_modules(links,&p);
        if(i)return (int)i;
    }
    i=(uint32_t)import_table(f,&p,imports_rva,imports_bytes,bindings,links);if(i)return (int)i;
    if(links && links->used!=(1U<<links->count)-1)return CW_UNSUPPORTED;
    /* The aggregate IAT may have been inferred when directory 12 was absent. */
    if(p.tls_present && p.iat_bytes && (uint64_t)p.tls_index<(uint64_t)p.iat_rva+p.iat_bytes &&
       (uint64_t)p.iat_rva<(uint64_t)p.tls_index+4)return CW_MAPPING;
    i=(uint32_t)unwind_metadata(f,&p,unwind_rva,unwind_bytes);if(i)return (int)i;
    i=(uint32_t)debug_metadata(f,&p,table,debug_rva,debug_bytes);if(i)return (int)i;
    i=(uint32_t)relocations(f,&p,NULL);if(i)return (int)i;
    *out=p;return CW_OK;
}
/* Only direct, file-backed code exports. All lookup metadata must lie in
   the one read-only export directory. Copy names into trusted state once. */
static int export_name(const unsigned char *dir,uint32_t rva,uint32_t bytes,
                       uint32_t at,char *out,uint32_t cap) {
    uint32_t i;
    if(at<rva || at-rva>=bytes)return 0;
    dir+=at-rva;bytes-=at-rva;
    for(i=0;i<cap && i<bytes;i++){
        if(dir[i] && (dir[i]<33 || dir[i]>126))return 0;
        out[i]=(char)dir[i];
        if(!dir[i])return i!=0;
    }
    return 0;
}
static int dll_exports(const unsigned char *f,CwDll *d) {
    CwPlan *p=&d->plan;
    uint32_t opt=u32(f+60)+24,table=opt+u16(f+opt-4);
    uint32_t rva=u32(f+opt+112),bytes=u32(f+opt+116),i,functions,names,ordinals;
    const unsigned char *dir=backed(f,p,rva,bytes);
    int k=section_at(p,rva,bytes,1);
    if(!dir || bytes<40 || k<0 || p->sections[k].permissions!=CW_R ||
       !span(u32(f+table+k*40+8),rva-p->sections[k].rva,bytes))return CW_MAPPING;
    if(u32(dir) || !export_name(dir,rva,bytes,u32(dir+12),d->name,sizeof(d->name)))return CW_HEADER;
    for(i=0;d->name[i];i++)if(d->name[i]>='A' && d->name[i]<='Z')d->name[i]+=32;
    for(i=0;d->name[i];i++){
        char c=d->name[i];
        if(!((c>='a' && c<='z') || (c>='0' && c<='9') || c=='_' || c=='-'))break;
    }
    if(!i || strcmp(d->name+i,".dll") || cw_api_module_id(d->name))return CW_UNSUPPORTED;
    d->first=u32(dir+16);d->count=u32(dir+20);d->named=u32(dir+24);
    functions=u32(dir+28);names=u32(dir+32);ordinals=u32(dir+36);
    if(!d->first || d->first>65535 || !d->count || d->count>CW_DLL_EXPORTS ||
       d->count>65536-d->first || d->named>CW_DLL_EXPORTS ||
       functions<rva || !span(bytes,functions-rva,4*d->count))return CW_HEADER;
    if(d->named && (names<rva || ordinals<rva || !span(bytes,names-rva,4*d->named) ||
       !span(bytes,ordinals-rva,2*d->named)))return CW_HEADER;
    for(i=0;i<d->count;i++){
        uint32_t target=u32(dir+(functions-rva)+4*i);
        k=section_at(p,target,1,1);
        if(k<0 || !(p->sections[k].permissions&CW_X) ||
           target-p->sections[k].rva>=u32(f+table+k*40+8))return CW_MAPPING;
        d->targets[i]=target;
    }
    for(i=0;i<d->named;i++){
        d->indexes[i]=u16(dir+(ordinals-rva)+2*i);
        if(d->indexes[i]>=d->count ||
           !export_name(dir,rva,bytes,u32(dir+(names-rva)+4*i),d->names[i],sizeof(d->names[i])) ||
           (i && strcmp(d->names[i-1],d->names[i])>=0))return CW_HEADER;
    }
    return CW_OK;
}
int cw_plan_dll(const CwInput *in,const CwPlan *app,CwDll *d) {
    int status;
    if(!d || !in || !app || in->section_file_size)return CW_HEADER;
    memset(d,0,sizeof(*d));
    status=plan_image(in->bytes,in->size,0,&d->plan,NULL,0,0,0,1,NULL);
    if(status)return status;
    /* Leave the low handle range and a guard below the application free.
       All stack and service mappings live above the main image. */
    if(d->plan.base<0x100000 || d->plan.base+d->plan.image_bytes+4096>app->base ||
       (uint64_t)d->plan.image_bytes+app->image_bytes+CW_STACK+4096>CW_MAX_MEMORY)return CW_MAPPING;
    return dll_exports(in->bytes,d);
}
static void copy_sections(unsigned char *arena,const unsigned char *f,const CwPlan *p) {
    uint32_t i;
    memcpy(arena,f,p->headers);
    for(i=0;i<p->count;i++)if(p->sections[i].bytes)
        memcpy(arena+p->sections[i].rva,f+p->sections[i].raw,p->sections[i].bytes);
}
static int dll_alias(CwMachine *m,const CwInput *in,void *a,size_t n) {
    CwServices *s=m->services;
    return cw_overlap(a,n,m,sizeof(*m)) || cw_overlap(a,n,s,sizeof(*s)) ||
        cw_overlap(a,n,m->image,m->plan.image_bytes+CW_STACK) ||
        cw_overlap(a,n,s->heap,s->heap_bytes) || cw_overlap(a,n,in,sizeof(*in)) ||
        cw_overlap(a,n,in->bytes,in->size);
}
int cw_attach_dll(CwMachine *m,const CwInput *in,CwDll *d,unsigned char *image,size_t capacity) {
    int status;
    if(!m || !m->services || m->services->bound_machine!=m || m->services->dll ||
       m->instructions || m->exited)return CW_API;
    if(!in || !d || !image || dll_alias(m,in,d,sizeof(*d)) || dll_alias(m,in,image,capacity) ||
       cw_overlap(d,sizeof(*d),image,capacity))return CW_MEMORY;
    status=cw_plan_dll(in,&m->plan,d);
    if(status)return status;
    if(capacity<d->plan.image_bytes || (uint64_t)d->plan.image_bytes+m->plan.image_bytes+
       CW_STACK+4096+m->services->heap_bytes>CW_MAX_MEMORY)return CW_MEMORY;
    memset(image,0,d->plan.image_bytes);
    copy_sections(image,in->bytes,&d->plan);
    d->image=image;
    m->services->dll=d;
    return CW_OK;
}
static unsigned char *dll_memory(CwDll *d,uint64_t at,size_t n,unsigned int rights) {
    int k;
    if(rights==CW_W)return NULL;
    for(;d;d=d->next){
        uint64_t off=at-d->plan.base;
        if(!d->refs || at<d->plan.base || !span(d->plan.image_bytes,off,n))continue;
        if(rights==CW_R && span(d->plan.headers,off,n))return d->image+(size_t)off;
        k=section_at(&d->plan,(uint32_t)off,(uint32_t)n,0);
        if(k<0 || !(d->plan.sections[k].permissions&rights))return NULL;
        return d->image+(size_t)off;
    }
    return NULL;
}
int cw_plan_linked(const CwInput *in,CwPlan *out,int bindings,CwLinks *links) {
    if(!in || !links)return CW_HEADER;
    return plan_image(in->bytes,in->size,0,out,NULL,0,in->section_file_size,
                      bindings|CW_BIND_DLL,0,links);
}

int cw_plan(const unsigned char *f,size_t size,uint64_t base,CwPlan *out) {
    return plan_image(f,size,base,out,NULL,0,0,0,0,NULL);
}
int cw_plan_diagnostic(const unsigned char *f,size_t size,uint64_t base,CwPlan *out,uint32_t *directory) {
    return plan_image(f,size,base,out,directory,0,0,0,0,NULL);
}
int cw_plan_profile(const unsigned char *f,size_t size,uint64_t base,CwPlan *out,uint32_t profile) {
    return plan_image(f,size,base,out,NULL,profile,0,0,0,NULL);
}
int cw_plan_input(const CwInput *in,uint64_t base,CwPlan *out,uint32_t profile) {
    return cw_plan_app(in,base,out,profile,0);
}
int cw_plan_app(const CwInput *in,uint64_t base,CwPlan *out,uint32_t profile,int bindings) {
    if(!in)return CW_HEADER;
    return plan_image(in->bytes,in->size,base,out,NULL,profile,in->section_file_size,bindings,0,NULL);
}
static void store64(unsigned char *p,uint64_t value) {
    unsigned int i;for(i=0;i<8;i++)p[i]=(unsigned char)(value>>(8*i));
}
static void bootstrap(CwMachine *m) {
    uint64_t token=UINT64_MAX;
    m->r[4]=m->initial_sp;
    if(m->tls_next<m->plan.tls_count){
        m->ip=m->plan.base+m->plan.tls_callbacks[m->tls_next++];
        m->r[1]=m->plan.base;m->r[2]=1;m->r[8]=0;token=CW_TLS_RETURN;
    }else {
        m->ip=m->plan.base+m->plan.entry;
        m->r[0]=m->r[1]=m->r[2]=m->r[8]=m->r[9]=m->r[10]=m->r[11]=0;
    }
    store64(m->stack+CW_STACK-40,token);
    memset(m->stack+CW_STACK-32,0,32);
}
int cw_bootstrap_return(CwMachine *m,uint64_t token,uint64_t sp) {
    if(sp!=m->initial_sp)return CW_ABI;
    if(token==CW_TLS_RETURN){
        if(!m->tls_next || m->tls_next>m->plan.tls_count)return CW_ABI;
        /* Mark startup finished so an entry point cannot replay a callback return. */
        if(m->tls_next==m->plan.tls_count){bootstrap(m);m->tls_next=m->plan.tls_count+1;}
        else bootstrap(m);
        return CW_OK;
    }
    if(token!=UINT64_MAX || (m->plan.tls_count && m->tls_next<=m->plan.tls_count))return CW_ABI;
    m->exit_code=(uint32_t)m->r[0];m->exited=1;return CW_OK;
}
unsigned char *cw_memory(CwMachine *m,uint64_t at,size_t n,unsigned int rights) {
    uint32_t i;
    unsigned char *service;
    if(!m || !m->image || !m->stack || !n || (rights!=CW_R && rights!=CW_W && rights!=CW_X))return NULL;
    /* Services live above the stack. Skip the service lookup on ordinary
     * image and stack accesses. Never cache a grant or permission decision. */
    if(rights!=CW_X && m->services && at>=m->services->command_base){
        service=cw_service_memory(m,at,n,rights);
        if(service)return service;
    }
    if(at>=m->stack_base && n<=CW_STACK && at-m->stack_base<=CW_STACK-n)
        return (rights&CW_X)?NULL:m->stack+(size_t)(at-m->stack_base);
    if(at<m->plan.base)return m->services?dll_memory(m->services->dll,at,n,rights):NULL;
    if(n>m->plan.image_bytes || at-m->plan.base>m->plan.image_bytes-n)return NULL;
    at-=m->plan.base;
    if(rights==CW_W && m->plan.iat_bytes && at<(uint64_t)m->plan.iat_rva+m->plan.iat_bytes &&
       (uint64_t)m->plan.iat_rva<at+n)return NULL;
    if(rights==CW_R && n<=m->plan.headers && at<=m->plan.headers-n)return m->image+(size_t)at;
    for(i=0;i<m->plan.count;i++) {
        CwSection *s=&m->plan.sections[i];
        if((s->permissions&rights)==rights && at>=s->rva &&
           n<=s->size && at-s->rva<=s->size-n)return m->image+(size_t)at;
    }
    return NULL;
}
int cw_read(CwMachine *m,uint64_t at,unsigned char *out,size_t n,unsigned int rights) {
    unsigned char *p;
    if(!m || !m->image || !m->stack || !out || !n || (rights!=CW_R && rights!=CW_X))return CW_MEMORY;
    p=cw_memory(m,at,n,rights);
    if(!p)return CW_MEMORY;
    memcpy(out,p,n);return CW_OK;
}
int cw_write(CwMachine *m,uint64_t at,const unsigned char *in,size_t n) {
    unsigned char *p;
    if(!m || !m->image || !m->stack || !in || !n)return CW_MEMORY;
    p=cw_memory(m,at,n,CW_W);
    if(!p)return CW_MEMORY;
    memcpy(p,in,n);return CW_OK;
}
static int load_image(const unsigned char *f,size_t size,uint64_t base,unsigned char *arena,
                      size_t capacity,CwMachine *m,uint32_t profile,uint64_t section_file_size,int bindings,CwLinks *links) {
    CwPlan p;uint32_t i;int status;
    if(!m)return CW_HEADER;
    memset(m,0,sizeof(*m));
    status=plan_image(f,size,base,&p,NULL,profile,section_file_size,bindings,0,links);
    if(status)return m->status=status;
    if(!arena || capacity<(size_t)p.image_bytes+CW_STACK+(links?links->bytes:0))return m->status=CW_MEMORY;
    /* f and arena must not alias. Use uintptr_t to avoid unrelated-pointer UB. */
    if(cw_overlap(arena,capacity,f,size))return m->status=CW_MEMORY;
    memset(arena,0,(size_t)p.image_bytes+CW_STACK);
    copy_sections(arena,f,&p);
    status=relocations(f,&p,arena);if(status)return m->status=status;
    for(i=0;i<p.import_count;i++) {
        uint32_t api=p.imports[i].api;
        uint64_t token;
        if(api==CW_DLL_IMPORT)token=links->targets[i];
        else if(api==UINT32_MAX)token=CW_MISSING_IMPORT_BASE+16U*i;
        else token=cw_api_token(api);
        store64(arena+p.imports[i].iat,token);
    }
    m->plan=p;m->image=arena;m->stack=arena+p.image_bytes;
    /* Guard page between image and the non-executable stack; another after it. */
    m->stack_base=p.base+p.image_bytes+4096;m->initial_sp=m->stack_base+CW_STACK-40;
    m->r[4]=m->initial_sp;m->ip=p.base+p.entry;m->flags=2;
    m->x87_control=0x037f;m->x87_tag=0xffff;m->mxcsr=0x1f80;
    if(p.tls_present){
        /* A single image and initial thread: isolated TEB, TLS vector and
           <=4 KiB template inside the lower 8 KiB of the guest stack arena. */
        store64(m->stack+8,m->stack_base+CW_STACK);
        store64(m->stack+16,m->stack_base+CW_TLS_RESERVE);
        store64(m->stack+0x30,m->stack_base);
        store64(m->stack+0x58,m->stack_base+0x800);
        store64(m->stack+0x800,m->stack_base+0x1000);
        if(p.tls_bytes)memcpy(m->stack+0x1000,arena+p.tls_rva,p.tls_bytes);
        memset(arena+p.tls_index,0,4);
    }
    /* Synthetic trusted caller: return token is not mapped or executable.
       Only a top-level RET with balanced stack can finish the environment. */
    if(cw_present && profile==CW_PROFILE_TRACE)cw_gui_attach(m,f);
    bootstrap(m);
    return CW_OK;
}
/* Check all writable backing against the launch state and snapshot bytes
   before clearing the machine, preparing module metadata or copying images. */
static int link_storage(const CwInput *in,CwLinks *links,unsigned char *arena,size_t capacity,
                        CwMachine *m,CwServices *s,const CwLaunch *launch,unsigned char *heap,size_t heap_bytes) {
    const void *objects[6];
    size_t sizes[6];
    uint32_t i,j;
    objects[0]=m;sizes[0]=sizeof(*m);
    objects[1]=s;sizes[1]=sizeof(*s);
    objects[2]=links;sizes[2]=sizeof(*links);
    objects[3]=arena;sizes[3]=capacity;
    objects[4]=heap;sizes[4]=heap_bytes;
    objects[5]=launch;sizes[5]=sizeof(*launch);
    for(i=0;i<6;i++){
        if(!objects[i] && sizes[i])return 0;
        for(j=0;j<i;j++)if(cw_overlap(objects[i],sizes[i],objects[j],sizes[j]))return 0;
        if(cw_overlap(objects[i],sizes[i],in,sizeof(*in)) ||
           cw_overlap(objects[i],sizes[i],in->bytes,in->size))return 0;
        for(j=0;j<links->count;j++)
            if(cw_overlap(objects[i],sizes[i],links->files[j].bytes,links->files[j].size))return 0;
    }
    return 1;
}
int cw_start_linked(const CwInput *in,int bindings,CwLinks *links,unsigned char *arena,size_t capacity,
                    CwMachine *m,CwServices *s,const CwLaunch *launch,unsigned char *heap,size_t heap_bytes) {
    unsigned char *next;
    uint32_t i;
    int status;
    if(!in || !links || !links->count || links->count>CW_LINK_LIMIT || links->active ||
       !m || !s || !launch || m->services || s->bound_machine)return CW_API;
    if(!link_storage(in,links,arena,capacity,m,s,launch,heap,heap_bytes))return CW_MEMORY;
    /* Re-parse the snapshots at load time. Never trust an earlier size,
       caller-provided target address or stale export table. */
    status=load_image(in->bytes,in->size,0,arena,capacity,m,0,in->section_file_size,
                      bindings|CW_BIND_DLL,links);
    if(status)return status;
    next=arena+m->plan.image_bytes+CW_STACK;
    if(heap_bytes>CW_MAX_MEMORY || (uint64_t)m->plan.image_bytes+CW_STACK+4096+
       links->bytes+heap_bytes>CW_MAX_MEMORY)status=CW_MEMORY;
    else status=cw_attach_services(m,s,launch,heap,heap_bytes);
    if(status){
        memset(m,0,sizeof(*m));
        return m->status=status;
    }
    /* No fallible operations after service attachment. Publish all modules
       together before the first TLS callback or entry instruction. */
    for(i=0;i<links->count;i++){
        CwDll *d=&links->modules[i];
        memset(next,0,d->plan.image_bytes);
        copy_sections(next,links->files[i].bytes,&d->plan);
        d->image=next;
        d->refs=d->pinned=1;
        d->next=i+1<links->count?&links->modules[i+1]:NULL;
        next+=d->plan.image_bytes;
    }
    links->active=1;
    s->dll=links->modules;
    return CW_OK;
}
int cw_load_profile(const unsigned char *f,size_t size,uint64_t base,unsigned char *arena,size_t capacity,CwMachine *m,uint32_t profile) {
    return load_image(f,size,base,arena,capacity,m,profile,0,0,NULL);
}
int cw_load_input(const CwInput *in,uint64_t base,unsigned char *arena,size_t capacity,CwMachine *m,uint32_t profile) {
    return cw_load_app(in,base,arena,capacity,m,profile,0);
}
int cw_load_app(const CwInput *in,uint64_t base,unsigned char *arena,size_t capacity,CwMachine *m,uint32_t profile,int bindings) {
    if(!in)return CW_HEADER;
    return load_image(in->bytes,in->size,base,arena,capacity,m,profile,in->section_file_size,bindings,NULL);
}
int cw_load(const unsigned char *f,size_t size,uint64_t base,unsigned char *arena,size_t capacity,CwMachine *m) {
    return cw_load_profile(f,size,base,arena,capacity,m,0);
}
