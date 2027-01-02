/* SPDX-License-Identifier: GPL-3.0-only */
/* Opt-in streaming PE execution. File data, guest virtual addresses, and
 * interpreter call tokens never become executable host addresses. */
#ifndef CW_PLAN9
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <errno.h>
#include <time.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#else
#define strcasecmp cistrcmp
typedef long ssize_t;
typedef long long off_t;
#endif
#include "api.h"
#include "files.h"
#include "scale_foundations.h"

typedef char ScaleSparseSize[sizeof(ryz_w15_sparse_rec_t)==24?1:-1];

static int
scaleopen(char *name, uint64_t *size)
{
#ifdef CW_PLAN9
    int fd=open(name,OREAD);
    Dir *d;
    if(fd<0)return -1;
    d=dirfstat(fd);
    if(!d || (d->mode&DMDIR) || d->length<64){
        free(d);
        close(fd);
        return -1;
    }
    *size=d->length;
    free(d);
#else
    struct stat st;
    int fd=open(name,O_RDONLY);
    if(fd<0)return -1;
    if(fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size<64){
        close(fd);
        return -1;
    }
    *size=st.st_size;
#endif
    return fd;
}

static int
scanscale(int fd,uint64_t length,int inspect,int gui,int cli,ryz_w14_report_t *rep)
{
    ryz_w14_policy_t policy;
    int status;
    memset(&policy,0,sizeof policy);
    policy.allow_delay_load=1;
    policy.allow_gui=inspect || gui;
    policy.allow_cert_meta=policy.allow_pdata=
        policy.allow_tls=policy.allow_relocs=inspect || cli;
    status=ryz_w14_inspect_fd(fd,length,&policy,rep);
    if(inspect){
#ifdef CW_PLAN9
        print("CW_SCALE_SCAN status=%d bytes=%llud image=%llud metadata=%ud sections=%ud normal=%ud delay=%ud executed=0\n",
#else
        printf("CW_SCALE_SCAN status=%d bytes=%llu image=%llu metadata=%u sections=%u normal=%u delay=%u executed=0\n",
#endif
              status,(unsigned long long)length,(unsigned long long)rep->size_of_image,
              rep->metadata_bytes_read,rep->section_count,rep->import_slots_total,rep->delay_slots_total);
    }
    return status?CW_UNSUPPORTED:CW_OK;
}

/* The inspector can inventory more than the executable subset. Only a
 * fixed-base EXE with fully backed import tables can reach the CPU.
 * A GUI image requires both a display channel and the surface grant. */
enum {
    SPage=4096, SFrames=64, SRecords=4096, SSlots=1024, STables=64,
    SPipeLimit=256, SWidth=160, SHeight=96, SSwap=8*1024*1024,
    SCli=CW_API_COUNT, SPipe, SDesktop, SGetDC, SReleaseDC, SSetPixel, SGetPixel,
    SPost, SPeek, SStdin=0x10000,SStdout=0x10001, SStderr=0x10002, SDC=0x20001
};
typedef struct ScaleSlot ScaleSlot;
struct ScaleSlot {
    uint32_t rva;
    int api, lazy;
    char module[RYZ_W14_MAX_NAME_LEN],name[RYZ_W14_MAX_NAME_LEN];
};
typedef struct Scale Scale;
typedef struct Cli Cli;
struct Scale {
    Cli *cli;
    CwMachine machine;
    int fd, pipes, display, stdio, swap, acquired, closed;
    uint64_t dcowner;
    uint32_t drawn;
    uint32_t masks[2], budget;
    ryz_w14_report_t pe;
    ryz_w14_section_t sec[RYZ_W14_MAX_SECTIONS];
    unsigned char header[SPage];
    ryz_w15_pager_t *pager;
    ryz_w16_env_t win;
    ryz_w17_table_t handles;
    ryz_w18_compositor_t *screen;
    uint32_t window, pipein, pipeout, pending;
    unsigned char stack[CW_STACK];
    unsigned char output[2][CW_OUTPUT_LIMIT];
    uint32_t written[2], tables, slots, bound, pixels, messages, piped;
    struct { uint32_t begin, end, lookup; } iat[STables];
    ScaleSlot imports[SSlots];
};

static void
putle(unsigned char *p,uint64_t value,unsigned n)
{
    unsigned i;
    for(i=0;i<n;i++)p[i]=(unsigned char)(value>>(i*8));
}

static int
overlaps(uint64_t a,uint64_t an,uint64_t b,uint64_t bn)
{
    return a<=b?b-a<an:a-b<bn;
}

static ryz_w14_section_t *
section(Scale *s,uint64_t rva,size_t n,unsigned right)
{
    unsigned i;
    for(i=0;i<s->pe.section_count;i++){
        ryz_w14_section_t *d=&s->sec[i];
        uint64_t span=d->virtual_size>d->raw_size?d->virtual_size:d->raw_size;
        if(rva>=d->virtual_address && n<=span && rva-d->virtual_address<=span-n &&
           (d->characteristics&right))return d;
    }
    return NULL;
}

/* Retain no pointer to the backing file or a mutable import string. */
static int
metadata(Scale *s,uint64_t rva,unsigned char *buf,unsigned n)
{
    uint64_t off;
    return section(s,rva,n,0x40000000U) &&
        !rva_to_offset(s->sec,s->pe.section_count,s->pe.size_of_headers,rva,n,&off) &&
        !pread_exact(s->fd,s->pe.file_size,off,buf,n,&s->pe.metadata_bytes_read);
}

static int
symbol(Scale *s,uint64_t rva,char *buf,int lower)
{
    unsigned i;
    for(i=0;i<RYZ_W14_MAX_NAME_LEN;i++){
        unsigned char b;
        if(!metadata(s,rva+i,&b,1))return 0;
        if(lower && b>='A' && b<='Z')b+='a'-'A';
        buf[i]=(char)b;
        if(!b)return i>0;
        if(b<33 || b>126)return 0;
    }
    return 0;
}

static int transfer(void *,uint64_t,unsigned char *,size_t,unsigned);
static int storecount(Scale *,uint64_t,unsigned);
static int admit(Scale *);
static int execute(Scale *);
static void scale_release(Scale *);
#include "scale_cli.h"

static int
binding(Scale *s,char *module,char *name)
{
    int id;
    if(!strcmp(module,"kernel32.dll")){
        if(s->pipes && !strcmp(name,"CreatePipe"))return SPipe;
        id=cw_api_id(name);
        switch(id){
        case CW_GET_STD_HANDLE:case CW_WRITE_FILE:case CW_EXIT_PROCESS:
        case CW_GET_LAST_ERROR:case CW_SET_LAST_ERROR:
        case CW_TLS_ALLOC:case CW_TLS_SET:case CW_TLS_GET:case CW_TLS_FREE:
        case CW_READ_FILE:case CW_CLOSE_HANDLE:
            if((id==CW_READ_FILE || id==CW_CLOSE_HANDLE) && !s->pipes)return -1;
            return s->masks[id/32]&(1U<<(id%32))?id:-1;
        }
    }
    if(s->display && !strcmp(module,"user32.dll")){
        if(!strcmp(name,"GetDesktopWindow"))return SDesktop;
        if(!strcmp(name,"GetDC"))return SGetDC;
        if(!strcmp(name,"ReleaseDC"))return SReleaseDC;
        if(!strcmp(name,"PostMessageW"))return SPost;
        if(!strcmp(name,"PeekMessageW"))return SPeek;
    }
    if(s->display && !strcmp(module,"gdi32.dll")){
        if(!strcmp(name,"SetPixel"))return SSetPixel;
        if(!strcmp(name,"GetPixel"))return SGetPixel;
    }
    return -1;
}

static int
imports(Scale *s,uint32_t va,uint32_t bytes,int delay)
{
    uint32_t stride=delay?32:20,pos,i,first=s->tables;
    unsigned char d[32],zero[32],thunk[8],iat[8];
    char module[RYZ_W14_MAX_NAME_LEN],name[RYZ_W14_MAX_NAME_LEN];
    memset(zero,0,sizeof zero);
    if(!bytes)return CW_OK;
    /* GNU ld may emit only the empty import terminator plus alignment. */
    if(!delay && (bytes==20 || bytes==24)){
        if((va&3) || !metadata(s,va,d,bytes) || memcmp(d,zero,bytes))return CW_HEADER;
        return CW_OK;
    }
    if(bytes>65536 || bytes<2*stride || (va&3))return CW_HEADER;
    for(pos=0;pos<=bytes-stride;pos+=stride){
        uint64_t lookup,table,n;
        ryz_w14_section_t *sec;
        if(!metadata(s,(uint64_t)va+pos,d,stride))return CW_HEADER;
        if(!memcmp(d,zero,stride))return s->tables>first?CW_OK:CW_HEADER;
        if(s->tables==STables)return CW_BOUNDS;
        if(delay){
            if(rd_u32(d)!=1 || rd_u32(d+8) || memcmp(d+20,zero,12))return CW_UNSUPPORTED;
            lookup=rd_u32(d+16);
            table=rd_u32(d+12);
        }else{
            if(rd_u64(d+4))return CW_UNSUPPORTED;
            lookup=rd_u32(d);
            table=rd_u32(d+16);
            if(!lookup)lookup=table;
        }
        if(!lookup || !table || ((lookup|table)&7) ||
           !symbol(s,rd_u32(d+(delay?4:12)),module,1))return CW_HEADER;
        for(n=0;;n+=8){
            uint64_t hint;
            int id;
            if(!metadata(s,lookup+n,thunk,8) || !metadata(s,table+n,iat,8))return CW_HEADER;
            hint=rd_u64(thunk);
            /* The delay IAT may initially contain linker helper addresses.
             * The interpreter always replaces them with checked call tokens. */
            if((!delay && memcmp(iat,thunk,8)) || (!hint && rd_u64(iat)))return CW_HEADER;
            if(!hint)break;
            if(s->slots==SSlots)return CW_BOUNDS;
            if(s->cli && !delay && !strcmp(module,"ws2_32.dll") &&
               (hint>>16)==(UINT64_C(1)<<47)){
                /* Resolution does not grant a service. Calls still pass
                 * through the CLI policy, with no host sockets. */
                switch((unsigned)(hint&65535)){
                case 1:strcpy(name,"accept");break;
                case 2:strcpy(name,"bind");break;
                case 3:strcpy(name,"closesocket");break;
                case 4:strcpy(name,"connect");break;
                case 5:strcpy(name,"getpeername");break;
                case 6:strcpy(name,"getsockname");break;
                case 7:strcpy(name,"getsockopt");break;
                case 8:strcpy(name,"htonl");break;
                case 9:strcpy(name,"htons");break;
                case 10:strcpy(name,"ioctlsocket");break;
                case 11:strcpy(name,"inet_addr");break;
                case 12:strcpy(name,"inet_ntoa");break;
                case 13:strcpy(name,"listen");break;
                case 14:strcpy(name,"ntohl");break;
                case 15:strcpy(name,"ntohs");break;
                case 16:strcpy(name,"recv");break;
                case 17:strcpy(name,"recvfrom");break;
                case 18:strcpy(name,"select");break;
                case 19:strcpy(name,"send");break;
                case 20:strcpy(name,"sendto");break;
                case 21:strcpy(name,"setsockopt");break;
                case 22:strcpy(name,"shutdown");break;
                case 23:strcpy(name,"socket");break;
                case 51:strcpy(name,"gethostbyaddr");break;
                case 52:strcpy(name,"gethostbyname");break;
                case 55:strcpy(name,"getservbyname");break;
                case 56:strcpy(name,"getservbyport");break;
                case 57:strcpy(name,"gethostname");break;
                case 111:strcpy(name,"WSAGetLastError");break;
                case 112:strcpy(name,"WSASetLastError");break;
                case 115:strcpy(name,"WSAStartup");break;
                case 116:strcpy(name,"WSACleanup");break;
                case 151:strcpy(name,"__WSAFDIsSet");break;
                default:return CW_UNSUPPORTED;
                }
            }else if(s->cli && !delay && !strcmp(module,"oleaut32.dll") &&
               (hint>>16)==(UINT64_C(1)<<47)){
                switch((unsigned)(hint&65535)){
                case 2:strcpy(name,"SysAllocString");break;
                case 4:strcpy(name,"SysAllocStringLen");break;
                case 6:strcpy(name,"SysFreeString");break;
                case 7:strcpy(name,"SysStringLen");break;
                case 9:strcpy(name,"VariantClear");break;
                case 10:strcpy(name,"VariantCopy");break;
                default:return CW_UNSUPPORTED;
                }
            }else if(hint>0x7ffffffdU || !metadata(s,hint,thunk,2) ||
                     !symbol(s,hint+2,name,0))return CW_UNSUPPORTED;
            if(s->cli && !strcmp(module,"msvcrt.dll"))s->cli->crt.enabled=1;
            id=binding(s,module,name);
            if(id<0 && s->cli)id=SCli;
            if(id<0)return CW_API;
            s->imports[s->slots].rva=(uint32_t)(table+n);
            if(delay || s->cli){
                strcpy(s->imports[s->slots].module,module);
                strcpy(s->imports[s->slots].name,name);
            }
            s->imports[s->slots].api=delay?-1:id;
            s->imports[s->slots++].lazy=delay;
        }
        n+=8;
        sec=section(s,table,(size_t)n,0x40000000U);
        if(!section(s,lookup,(size_t)n,0x40000000U) ||
           !sec || n==8 || (sec->characteristics&IMAGE_SCN_MEM_EXECUTE) ||
           (lookup!=table && overlaps(lookup,n,table,n)))return CW_MAPPING;
        for(i=0;i<s->tables;i++){
            uint32_t len=s->iat[i].end-s->iat[i].begin;
            if(overlaps(table,n,s->iat[i].begin,len) ||
               overlaps(lookup,n,s->iat[i].begin,len) ||
               overlaps(table,n,s->iat[i].lookup,len))return CW_MAPPING;
        }
        s->iat[s->tables].lookup=(uint32_t)lookup;
        s->iat[s->tables].begin=(uint32_t)table;
        s->iat[s->tables++].end=(uint32_t)(table+n);
    }
    return CW_HEADER;
}

static int
admit(Scale *s)
{
    ryz_w14_report_t *p=&s->pe;
    unsigned char *coff,*opt,entry;
    uint32_t i,j,at,dir[16],size[16],align;
    int rc;
    if(p->size_of_headers<64 || p->size_of_headers>SPage ||
       p->section_alignment!=SPage || p->image_base<65536 || (p->image_base&65535) ||
       p->image_base>=UINT64_C(0x700000000000) || !p->entry_rva ||
       p->import_slots_total+p->delay_slots_total>SSlots)return CW_BOUNDS;
    if(pread_exact(s->fd,p->file_size,0,s->header,p->size_of_headers,&p->metadata_bytes_read))return CW_HEADER;
    at=rd_u32(s->header+60);
    if(at<64 || at>p->size_of_headers || 264U+40*p->section_count>p->size_of_headers-at)return CW_HEADER;
    coff=s->header+at;
    opt=coff+24;
    if(memcmp(coff,"PE\0\0",4) || rd_u16(coff+4)!=0x8664 || rd_u16(coff+6)!=p->section_count ||
       rd_u16(coff+20)!=240 || (rd_u16(coff+22)&0x2002)!=2 || rd_u64(coff+12) ||
       rd_u16(opt)!=0x20b || rd_u16(opt+68)!=p->subsystem || rd_u32(opt+108)!=16 ||
       (p->subsystem!=3 && !(cw_present && s->display && p->subsystem==2)) ||
       rd_u64(opt+24)!=p->image_base || rd_u32(opt+56)!=p->size_of_image ||
       rd_u32(opt+16)!=p->entry_rva || rd_u32(opt+60)!=p->size_of_headers)return CW_UNSUPPORTED;
    align=rd_u32(opt+36);
    if(!is_pow2_u32(align) || align<512 || align>SPage || p->size_of_headers%align)return CW_HEADER;
    for(i=0;i<p->section_count;i++){
        unsigned char *h=opt+240+40*i;
        ryz_w14_section_t *d=&s->sec[i];
        uint64_t sizev;
        d->virtual_size=rd_u32(h+8);
        d->virtual_address=rd_u32(h+12);
        d->raw_size=rd_u32(h+16);
        d->raw_offset=rd_u32(h+20);
        d->characteristics=rd_u32(h+36);
        sizev=d->virtual_size>d->raw_size?d->virtual_size:d->raw_size;
        if(!sizev || !d->virtual_address || d->virtual_address%SPage ||
           d->virtual_address+sizev>p->size_of_image || !(d->characteristics&0x40000000U) ||
           (d->characteristics&0xa0000000U)==0xa0000000U || rd_u64(h+24) || rd_u32(h+32) ||
           (d->raw_size && (d->raw_offset<p->size_of_headers || d->raw_offset%align ||
            d->raw_size%align || d->raw_offset+d->raw_size>p->file_size)))return CW_MAPPING;
        for(j=0;j<i;j++){
            ryz_w14_section_t *other=&s->sec[j];
            if(overlaps(d->virtual_address,sizev,other->virtual_address,
                other->raw_size>other->virtual_size?other->raw_size:other->virtual_size) ||
                (d->raw_size && other->raw_size && overlaps(d->raw_offset,d->raw_size,
                 other->raw_offset,other->raw_size)))return CW_MAPPING;
        }
    }
    if(!section(s,p->entry_rva,1,IMAGE_SCN_MEM_EXECUTE) || !metadata(s,p->entry_rva,&entry,1))return CW_MAPPING;
    for(i=0;i<16;i++){
        dir[i]=rd_u32(opt+112+i*8);
        size[i]=rd_u32(opt+116+i*8);
        if(!dir[i] && !size[i])continue;
        if(!dir[i] || !size[i])return CW_UNSUPPORTED;
        if(i!=1 && i!=12 && i!=13 && !s->cli)return CW_UNSUPPORTED;
    }
    if(s->cli && (rc=cli_metadata(s,dir,size))!=CW_OK)return rc;
    rc=imports(s,dir[1],size[1],0);
    if(rc)return rc;
    if(s->slots!=p->import_slots_total)return CW_HEADER;
    if(size[12]){
        uint32_t low=UINT32_MAX,high=0,used=0;
        for(i=0;i<s->tables;i++){
            used+=s->iat[i].end-s->iat[i].begin;
            if(s->iat[i].begin<low)low=s->iat[i].begin;
            if(s->iat[i].end>high)high=s->iat[i].end;
        }
        if(!s->tables || dir[12]!=low || used!=high-low || size[12]<used)return CW_HEADER;
        /* Some MSVC images reserve zero slots up to the import descriptors.
         * Keep the actual thunk ranges exact. Padding cannot be callable. */
        if(size[12]!=used){
            unsigned char pad[8];
            ryz_w14_section_t *sec=section(s,low,size[12],0x40000000U);
            if(!s->cli || size[12]-used>SPage || size[12]%8 ||
               (uint64_t)low+size[12]!=dir[1] || !sec ||
               (sec->characteristics&0xa0000000U))return CW_HEADER;
            for(j=used;j<size[12];j+=8)
                if(!metadata(s,low+j,pad,8) || rd_u64(pad))return CW_HEADER;
        }
    }
    rc=imports(s,dir[13],size[13],1);
    if(rc)return rc;
    return s->slots==p->import_slots_total+p->delay_slots_total?CW_OK:CW_HEADER;
}

/* A clean W15 frame is filled from the section's file offset, not its RVA.
 * Never re-read file data over a sparse or compressed dirty restore. */
static uint64_t
calltoken(Scale *s,unsigned i)
{
    if(s->cli && !s->imports[i].lazy){
        uint64_t data=cli_crt_data(&s->imports[i]);
        if(data)return data;
    }
    return CW_THUNK_BASE+16U*(i+(s->imports[i].lazy?SSlots:0));
}

static ryz_w15_frame_t *
pagein(Scale *s,ryz_w14_section_t *d,uint64_t page)
{
    ryz_w15_pager_t *p=s->pager;
    uint64_t vpn=page/SPage,delta=page-d->virtual_address;
    ryz_w15_frame_t *f;
    unsigned i;
    int cached=find_frame(p,vpn)!=NULL;
    if(!cached && p->stats.live_sparse+p->stats.live_swap>=SRecords)return NULL;
    if(fault_in(p,vpn,&f)!=RYZ_W15_OK)return NULL;
    if(cached || f->dirty)return f;
    if(delta<d->raw_size){
        uint64_t n=d->raw_size-delta;
        if(n>SPage)n=SPage;
        if(pread_full(s->fd,(off_t)(d->raw_offset+delta),f->data,(size_t)n))return NULL;
    }
    for(i=0;i<s->slots;i++){
        uint64_t off=s->imports[i].rva-page;
        if(off<SPage)putle(f->data+off,calltoken(s,i),8);
    }
    return f;
}

/* Service calls use the same access checks as CPU instructions. */
static int
transfer(void *ctx,uint64_t at,unsigned char *buf,size_t n,unsigned right)
{
    Scale *s=ctx;
    uint64_t rva=at-s->pe.image_base;
    ryz_w14_section_t *d;
    unsigned i;
    if(!n || n>65536 || (right!=CW_R && right!=CW_W && right!=CW_X))return 0;
    if(at>=CliStackBase)return cli_stack(s,at,buf,n,right);
    if(rva>=s->pe.size_of_image || n>s->pe.size_of_image-rva)
        return s->cli && cli_transfer(s,at,buf,n,right);
    if(rva<s->pe.size_of_headers && n<=s->pe.size_of_headers-rva && right==CW_R){
        if(buf)memcpy(buf,s->header+rva,n);
        return 1;
    }
    d=section(s,rva,n,right==CW_R?0x40000000U:right==CW_W?0x80000000U:0x20000000U);
    if(!d)return 0;
    if(right==CW_X && (rva-d->virtual_address+n>d->raw_size ||
       rva-d->virtual_address+n>d->virtual_size))return 0;
    if(right==CW_W){
        if(s->cli && s->cli->protected_page && overlaps(at,n,s->cli->protected_page,SPage))return 0;
        for(i=0;i<s->tables;i++)
            if(overlaps(rva,n,s->iat[i].begin,s->iat[i].end-s->iat[i].begin))return 0;
    }
    if(!buf)return 1;
    while(n){
        unsigned within=(unsigned)(rva%SPage);
        size_t take=SPage-within;
        ryz_w15_frame_t *f=pagein(s,d,rva-within);
        if(!f)return 0;
        if(take>n)take=n;
        if(right==CW_W){
            memcpy(f->data+within,buf,take);
            f->dirty=1;
        }else memcpy(buf,f->data+within,take);
        rva+=take;
        buf+=take;
        n-=take;
    }
    return 1;
}

static int
storecount(Scale *s,uint64_t addr,unsigned value)
{
    unsigned char b[4];
    putle(b,value,4);
    return transfer(s,addr,b,4,CW_W);
}

/* One bounded anonymous pipe per job. Never enter a blocking read or fill a
 * kernel pipe. Guest values select W17 capabilities, never raw descriptors. */
static int
filecall(Scale *s,int id,uint64_t *a,uint64_t *result)
{
    unsigned char b[SPipeLimit];
    uint64_t h=a[0];
    unsigned n=(unsigned)a[2];
    long got;
    *result=1;
    if(id==SPipe){
        unsigned char handles[16];
        if(s->pipein || a[2] || a[3] || overlaps(a[0],8,a[1],8) ||
           !transfer(s,a[0],NULL,8,CW_W) || !transfer(s,a[1],NULL,8,CW_W) ||
           ryz_w17_create_pipe(&s->handles,&s->pipein,&s->pipeout))return CW_API;
        putle(handles,s->pipein,8);
        putle(handles+8,s->pipeout,8);
        return transfer(s,a[0],handles,8,CW_W) && transfer(s,a[1],handles+8,8,CW_W)?CW_OK:CW_MEMORY;
    }
    if(id==CW_CLOSE_HANDLE){
        if(h>UINT64_C(0xffffffff) || ryz_w17_close_handle(&s->handles,(uint32_t)h))return CW_API;
        return CW_OK;
    }
    if((a[4]&7) || !transfer(s,a[3],NULL,4,CW_W))return CW_API;
    if(id==CW_WRITE_FILE && s->cli && s->cli->files && s->cli->files->outputs &&
       h!=SStderr && h!=SStdout && !(s->cli->children && cli_channel_token(h)))
        return cli_disk_io(s,cli_handle(s->cli->files,h,CliDisk),a,a[4],result,1);
    if(a[4])return CW_API;
    if(id==CW_WRITE_FILE && s->cli && s->cli->children && cli_channel_token(h))
        return cli_channel_io(s,a,result,1);
    if(id==CW_WRITE_FILE && (h==SStdout || h==SStderr)){
        unsigned index=(unsigned)h-SStdout;
        if(s->cli){
            int rc;
            if(s->cli->redirected[index])return CW_API;
            rc=cli_output(s,index,a[1],n);
            if(rc)return rc;
        }else{
            if(n>CW_OUTPUT_LIMIT-s->written[index])return CW_BOUNDS;
            if(n && !transfer(s,a[1],s->output[index]+s->written[index],n,CW_R))return CW_MEMORY;
            s->written[index]+=n;
        }
    }else if(id==CW_WRITE_FILE){
        if(!s->pipeout || h!=s->pipeout || !n || n>SPipeLimit-s->pending ||
           !lookup(&s->handles,s->pipein))return CW_API;
        if(!transfer(s,a[1],b,n,CW_R))return CW_MEMORY;
        got=ryz_w17_write_pipe(&s->handles,s->pipeout,b,n);
        if(got!=(long)n)return CW_API;
        s->pending+=n;
    }else{
        if(!s->pipein || h!=s->pipein || !n || !s->pending)return CW_API;
        if(n>s->pending)n=s->pending;
        if(!transfer(s,a[1],NULL,n,CW_W))return CW_MEMORY;
        got=ryz_w17_read_pipe(&s->handles,s->pipein,b,n);
        if(got<=0 || got>(long)n)return CW_API;
        n=(unsigned)got;
        if(!transfer(s,a[1],b,n,CW_W))return CW_MEMORY;
        s->pending-=n;
        s->piped+=n;
    }
    return storecount(s,a[3],n)?CW_OK:CW_MEMORY;
}

static uint32_t
rgb(uint32_t colour)
{
    return (colour&0xff00U)|((colour&255U)<<16)|((colour>>16)&255U);
}

/* Use the existing ryzgui pixel-list operation. A packet is always below
 * 64 KiB. Only a launcher-supplied display callback can receive pixels. */
static int
present(Scale *s)
{
    unsigned char *packet;
    unsigned x,y,at=36;
    int event;
    if(!cw_present || s->drawn==s->pixels)return CW_OK;
    if(s->closed)return CW_API;
    packet=calloc(1,36+4*SWidth*SHeight);
    if(!packet)return CW_MEMORY;
    putle(packet,0x315a5952U,4);
    putle(packet+4,3*SWidth,4);
    putle(packet+8,3*SHeight,4);
    putle(packet+12,0xff000000U,4);
    putle(packet+16,4,4);
    putle(packet+24,SWidth|(SHeight<<16),4);
    putle(packet+32,3,4);
    for(y=0;y<SHeight;y++){
        for(x=0;x<SWidth;x++){
            putle(packet+at,0xff000000U|ryz_w18_fb_pixel(s->screen,x,y),4);
            at+=4;
        }
    }
    event=cw_present(packet,at);
    free(packet);
    if(event<0)return CW_API;
    s->drawn=s->pixels;
    if(!event){
        s->closed=1;
        if(ryz_w18_post_msg(s->screen,s->window,RYZ_WM_CLOSE,0,0))return CW_API;
    }else if((event>>24)==1){
        if(ryz_w18_post_msg(s->screen,s->window,RYZ_WM_KEYDOWN,event&0x1fffff,0))return CW_API;
    }
    return CW_OK;
}

/* Each application owns a W18 surface and one leased device context. */
static int
surfacecall(Scale *s,int id,uint64_t *a,uint64_t *result)
{
    unsigned char bytes[48];
    ryz_w18_msg_t msg;
    ryz_w18_rect_t r;
    uint32_t colour;
    if(!s->screen)return CW_API;
    *result=1;
    switch(id){
    case SDesktop:*result=s->window;break;
    case SGetDC:
        if((a[0] && a[0]!=s->window) || s->acquired || s->closed)return CW_API;
        s->acquired=1;
        s->dcowner=a[0];
        *result=SDC;
        break;
    case SReleaseDC:
        if(!s->acquired || a[0]!=s->dcowner || a[1]!=SDC)return CW_API;
        s->acquired=0;
        return present(s);
    case SSetPixel:case SGetPixel:
        if(!s->acquired || a[0]!=SDC || a[1]>=SWidth || a[2]>=SHeight)return CW_API;
        r.x=(uint32_t)a[1];r.y=(uint32_t)a[2];r.w=r.h=1;
        if(id==SSetPixel){
            colour=rgb((uint32_t)a[3]);
            if(ryz_w18_fill_rect(s->screen,s->window,r,colour) ||
               ryz_w18_present_damage(s->screen,s->window,r)!=4)return CW_API;
            s->pixels++;
        }
        *result=rgb(ryz_w18_fb_pixel(s->screen,r.x,r.y));
        break;
    case SPost:
        if(a[0]!=s->window || (a[1]!=RYZ_WM_CHAR && a[1]!=RYZ_WM_PAINT) ||
           (a[1]==RYZ_WM_CHAR && a[2]>65535) ||
           ryz_w18_post_msg(s->screen,s->window,(uint32_t)a[1],a[2],a[3]))return CW_API;
        break;
    case SPeek:
        if((a[1] && a[1]!=s->window) || a[2] || a[3] || a[4]!=1)return CW_API;
        if(!transfer(s,a[0],NULL,sizeof bytes,CW_W))return CW_MEMORY;
        if(ryz_w18_get_msg(s->screen,&msg)<0){*result=0;break;}
        memset(bytes,0,sizeof bytes);
        putle(bytes,msg.hwnd,8);putle(bytes+8,msg.message,4);
        putle(bytes+16,msg.wparam,8);putle(bytes+24,msg.lparam,8);
        if(!transfer(s,a[0],bytes,sizeof bytes,CW_W))return CW_MEMORY;
        s->messages++;
        break;
    default:return CW_API;
    }
    return CW_OK;
}

static int
dispatch(Scale *s)
{
    CwMachine *m=&s->machine;
    uint64_t offset=m->ip-CW_THUNK_BASE,sp=m->r[4],ret,result=0,args[5];
    unsigned char frame[48];
    unsigned i;
    ScaleSlot *slot;
    int id,rc=CW_OK;
    if(s->cli && m->ip==CliOnceReturn)return cli_once_return(s);
    if(s->cli && m->ip==CW_CRT_RETURN)return cli_crt_next(s,1);
    if(offset%16)return CW_API;
    if(s->cli && m->ip>=CliDynamicBase && (m->ip-CliDynamicBase)/16<s->cli->dynamic_count){
        i=(unsigned)((m->ip-CliDynamicBase)/16);
        slot=&s->cli->dynamic[i];
    }else{
        if(offset>=32U*SSlots)return CW_API;
        i=(unsigned)(offset/16)%SSlots;
        if(i>=s->slots)return CW_ABI;
        slot=&s->imports[i];
    }
    if((sp&15)!=8 || sp<m->stack_base+2*SPage ||
       sp>m->initial_sp || !transfer(s,sp,frame,40,CW_R))return CW_ABI;
    if(slot->lazy){
        ryz_w14_section_t *d;
        ryz_w15_frame_t *f;
        if(m->ip!=calltoken(s,i))return CW_API;
        slot->api=binding(s,slot->module,slot->name);
        if(slot->api<0)return CW_API;
        d=section(s,slot->rva,8,0x40000000U);
        if(!d || !(f=pagein(s,d,slot->rva&~(SPage-1U))))return CW_MEMORY;
        slot->lazy=0;
        putle(f->data+slot->rva%SPage,calltoken(s,i),8);
        s->bound++;
    }
    id=slot->api;
    ret=rd_u64(frame);
    args[0]=m->r[1];args[1]=m->r[2];args[2]=m->r[8];args[3]=m->r[9];args[4]=0;
    if(id==CW_READ_FILE || id==CW_WRITE_FILE || id==SPeek){
        if(!transfer(s,sp+40,frame,8,CW_R))return CW_ABI;
        args[4]=rd_u64(frame);
    }
    switch(id){
    case SCli:
        if(cli_crt_data(slot))return CW_API;
        rc=cli_call(s,slot,args,&result);
        if(rc==CW_CRT_PENDING)return CW_OK;
        if(rc==CW_UNIMPLEMENTED){
#ifdef CW_PLAN9
            fprint(2,"CW_CLI unsupported %s!%s\n",slot->module,slot->name);
#else
            fprintf(stderr,"CW_CLI unsupported %s!%s\n",slot->module,slot->name);
#endif
        }
        break;
    case CW_GET_STD_HANDLE:
        if(s->cli && (uint32_t)args[0]==UINT32_MAX-9)result=SStdin;
        else if((uint32_t)args[0]==UINT32_MAX-10)
            result=s->cli && s->cli->redirected[0]?s->cli->redirected[0]:SStdout;
        else if((uint32_t)args[0]==UINT32_MAX-11)
            result=s->cli && s->cli->redirected[1]?s->cli->redirected[1]:SStderr;
        else {result=UINT64_MAX;s->win.teb.last_error=87;}
        break;
    case CW_EXIT_PROCESS:
        m->exit_code=(uint32_t)args[0];m->exited=1;m->exit_kind=1;
        return CW_OK;
    case CW_GET_LAST_ERROR:result=s->win.teb.last_error;break;
    case CW_SET_LAST_ERROR:s->win.teb.last_error=(uint32_t)args[0];break;
    case CW_TLS_ALLOC:result=ryz_w16_tls_alloc(&s->win);break;
    case CW_TLS_FREE:
        result=s->cli?cli_slot_free(s,(uint32_t)args[0],0):ryz_w16_tls_free(&s->win,(uint32_t)args[0]);
        break;
    case CW_TLS_SET:result=ryz_w16_tls_set(&s->win,(uint32_t)args[0],args[1]);break;
    case CW_TLS_GET:result=ryz_w16_tls_get(&s->win,(uint32_t)args[0]);break;
    case SPipe:case CW_WRITE_FILE:case CW_READ_FILE:case CW_CLOSE_HANDLE:
        rc=filecall(s,id,args,&result);break;
    default:rc=surfacecall(s,id,args,&result);break;
    }
    if(rc || m->exited)return rc;
    m->r[0]=result;m->r[4]+=8;
    if(ret>=CW_TLS_RETURN)return cw_bootstrap_return(m,ret,sp);
    m->ip=ret;
    return CW_OK;
}

static int
execute(Scale *s)
{
    CwMachine *m=&s->machine;
    CwPageIO io;
    unsigned count;
    int rc;
    s->pager=ryz_w15_create(s->pe.size_of_image,s->cli && s->cli->pid?CliChildFrames:SFrames,-1,0,s->swap,SSwap);
    if(!s->pager)return CW_MEMORY;
    if(s->display){
        ryz_w18_msg_t initial;
        s->screen=ryz_w18_create(SWidth,SHeight,RYZ_W18_CAP_DISPLAY);
        if(!s->screen)return CW_MEMORY;
        s->window=ryz_w18_create_window(s->screen,0,0,SWidth,SHeight,NULL,NULL);
        if(!s->window || ryz_w18_get_msg(s->screen,&initial)!=1 || initial.message!=RYZ_WM_CREATE)
            return CW_API;
    }
    io.context=s;io.transfer=transfer;io.code_window=NULL;
    m->plan.base=s->pe.image_base;
    m->plan.image_bytes=(uint32_t)s->pe.size_of_image;
    m->plan.tls_present=1; /* GS points to the guest TEB, never a host pointer. */
    m->ip=m->plan.base+s->pe.entry_rva;
    m->stack_base=CliStackBase;
    m->initial_sp=m->r[4]=m->stack_base+CW_STACK-40;
    m->flags=2;m->x87_control=0x37f;m->x87_tag=0xffff;m->mxcsr=0x1f80;
    putle(s->stack+CW_STACK-40,UINT64_MAX,8);
    s->win.peb.image_base_address=m->plan.base;
    s->win.peb.os_major_version=10;
    s->win.teb.self_ptr=m->stack_base;
    s->win.teb.peb_ptr=m->stack_base+SPage;
    s->win.teb.stack_base=m->stack_base+CW_STACK;
    s->win.teb.stack_limit=m->stack_base+2*SPage;
    s->win.teb.process_id=s->cli && s->cli->pid?s->cli->pid:1;
    s->win.teb.thread_id=s->cli && s->cli->pid?s->cli->pid+1:1;
    if(s->cli && (rc=cli_start(s))!=CW_OK)return rc;
    while(m->instructions<s->budget){
        if(m->ip>=CW_THUNK_BASE){count=1;rc=dispatch(s);}
        else{
            count=s->budget-m->instructions;
            if(s->cli && s->cli->mt && count>CliQuantum-s->cli->ticks)
                count=CliQuantum-s->cli->ticks;
            rc=cw_cpu_batch(m,&io,&count);
        }
        m->instructions+=count;
        if(s->cli && s->cli->files && s->cli->files->fault)return s->cli->files->fault;
        if(rc || m->exit_kind)return rc;
        if(s->cli){
            Cli *c=s->cli;
            c->tasks[c->current].steps+=count;
            if(c->mt)c->ticks+=count;
            if(c->pending || (c->current && m->exited) ||
               c->tasks[c->current].wait || (c->ticks>=CliQuantum && !m->exited)){
                rc=cli_schedule(s);
                if(rc)return rc;
            }
        }
        if(m->exited)return CW_OK;
    }
    return CW_BUDGET;
}

static int
scratch(char *path)
{
#ifdef CW_PLAN9
    return create(path,ORDWR|OEXCL|ORCLOSE,0600);
#else
    int fd=open(path,O_CREAT|O_EXCL|O_RDWR,0600);
    if(fd>=0 && unlink(path)<0){close(fd);return -1;}
    return fd;
#endif
}

static int
number(char *str,uint32_t *out)
{
    char *p;
    uint64_t n;
    if(*str<'0' || *str>'9')return 0;
    n=strtoull(str,&p,0);
    if(*p || n>UINT64_C(0xffffffff))return 0;
    *out=(uint32_t)n;
    return 1;
}

static int
launchscale(Scale *s,int argc,char **argv)
{
    int i,inspect=0,rc;
    char *path=NULL,*workdir=NULL,*directory=NULL;
    CliGrant inputs[CliMaxFiles];
    CliGrant child_inputs[CW_INPUT_FILES];
    unsigned child_files=0;
    char *alias=NULL,*program=NULL;
    unsigned files=0;
    uint64_t length;
    s->masks[0]=CW_LEGACY_APIS;
    s->budget=CW_MAX_STEPS;
    for(i=0;i<argc;i++){
        if(!strcmp(argv[i],"-argv"))break;
        if(!strcmp(argv[i],"-cli") && !i){
            s->cli=calloc(1,sizeof *s->cli);
            if(!s->cli)return CW_MEMORY;
        }
        else if(s->cli && !strcmp(argv[i],"-mt") && !s->cli->mt)s->cli->mt=1;
        else if(s->cli && !strcmp(argv[i],"-disk-stdio") && !s->cli->disk_stdio)s->cli->disk_stdio=1;
        else if(s->cli && !strcmp(argv[i],"-large") && !s->cli->large)s->cli->large=1;
        else if(s->cli && !strcmp(argv[i],"-child") && i+2<argc && !alias){
            alias=argv[++i];
            program=argv[++i];
        }
        else if(s->cli && !strcmp(argv[i],"-child-input") && i+2<argc && child_files<CW_INPUT_FILES){
            child_inputs[child_files].kind=CliSnapshot;
            child_inputs[child_files].input.name=argv[++i];
            child_inputs[child_files++].input.source=argv[++i];
        }
        else if(s->cli && !strcmp(argv[i],"-env") && i+2<argc){
            if(!cli_env_add(&s->cli->env,argv[i+1],argv[i+2]))return CW_API;
            i+=2;
        }
        else if(s->cli && i+2<argc && files<CliMaxFiles &&
                (!strcmp(argv[i],"-input-file") || !strcmp(argv[i],"-map-file") || !strcmp(argv[i],"-cow-file") ||
                 !strcmp(argv[i],"-output-file") || !strcmp(argv[i],"-stdout-file") ||
                 !strcmp(argv[i],"-stderr-file") || !strcmp(argv[i],"-mapped-output"))){
            inputs[files].kind=!strcmp(argv[i],"-map-file")?CliPaged:
                !strcmp(argv[i],"-cow-file")?CliCow:
                !strcmp(argv[i],"-output-file")?CliOutputFile:
                !strcmp(argv[i],"-mapped-output")?CliMappedOutput:
                !strcmp(argv[i],"-stdout-file")?CliStdoutFile:
                !strcmp(argv[i],"-stderr-file")?CliStderrFile:CliSnapshot;
            inputs[files].input.name=argv[++i];
            inputs[files++].input.source=argv[++i];
        }
        else if(s->cli && !strcmp(argv[i],"-output-dir") && !directory && i+1<argc)
            directory=argv[++i];
        else if(s->cli && !strcmp(argv[i],"-workdir") && !workdir && i+1<argc)
            workdir=argv[++i];
        else if(!strcmp(argv[i],"-stdin") && s->cli && !s->cli->input)s->cli->input=1;
        else if(!strcmp(argv[i],"-stdio"))s->stdio=1;
        else if(!strcmp(argv[i],"-inspect"))inspect=1;
        else if(!strcmp(argv[i],"-pipe"))s->pipes=1;
        else if(!strcmp(argv[i],"-surface"))s->display=1;
        else if(!strcmp(argv[i],"-swap") && !path && i+1<argc)path=argv[++i];
        else if(!strcmp(argv[i],"-a") && i+1<argc){
            if(!number(argv[++i],&s->masks[0]))return CW_API;
        }else if(!strcmp(argv[i],"-A") && i+1<argc){
            if(!number(argv[++i],&s->masks[1]))return CW_API;
        }else if(!strcmp(argv[i],"-b") && i+1<argc){
            if(!number(argv[++i],&s->budget) || !s->budget || s->budget>1073741824U)return CW_BUDGET;
        }else return CW_API;
    }
    if(s->budget>(s->cli && s->cli->large?1073741824U:s->cli?CW_TRACE_MAX_STEPS:CW_MAX_STEPS))
        return CW_BUDGET;
    if(s->cli){
        char *name,*tail,*args[128];
        int k;
        if(((workdir || directory) && !files) || i+2>argc || inspect || s->pipes || s->display || cw_present)return CW_API;
        if(s->cli->env.count && !(s->masks[0]&(1U<<CW_GET_ENVIRONMENT_VARIABLE)))return CW_API;
        cli_env_pack(&s->cli->env);
        name=argv[i+1];
        for(tail=name;*tail;tail++)if(*tail=='/' || *tail=='\\')name=tail+1;
        s->cli->module[0]='C';s->cli->module[1]=':';s->cli->module[2]='\\';
        if(!*name || !cw_launch_text(name,s->cli->module+3,257))return CW_API;
        if(argc-i-1>128)return CW_API;
        args[0]=name;
        for(k=1;k<argc-i-1;k++)args[k]=argv[i+1+k];
        if(!cw_launch_argv(s->cli->command,argc-i-1,args))return CW_API;
    }else if(i+2!=argc || (inspect && (path || s->pipes || s->display || s->stdio)))return CW_API;
    if(cw_present && (!s->display || inspect))return CW_API;
    s->fd=scaleopen(argv[i+1],&length);
    if(s->fd<0)return CW_HEADER;
    /* A closed standard descriptor may have been re-used by scaleopen.
     * Never read the image as stdin or write guest output to scratch. */
    if(s->cli && s->fd<3)return CW_API;
    rc=scanscale(s->fd,length,inspect,s->display && cw_present,s->cli!=NULL,&s->pe);
    if(inspect){s->stdio=1;return rc;}
    if(rc)return rc;
    rc=admit(s);
    if(rc)return rc;
    if(child_files && !alias)return CW_API;
    if(alias && (rc=cli_allow_child(s,alias,program,child_inputs,child_files))!=CW_OK)return rc;
    if(files && (rc=cli_attach_files(s,inputs,files,workdir,directory))!=CW_OK)return rc;
    if(path && files && s->cli->files->target && !strcmp(path,s->cli->files->target))
        return CW_API;
    if(path && (s->swap=scratch(path))<0)return CW_API;
    return execute(s);
}

static void
scale_release(Scale *s)
{
    cli_destroy(s->cli);
    ryz_w18_destroy(s->screen);
    ryz_w17_table_destroy(&s->handles);
    ryz_w15_destroy(s->pager);
    if(s->swap>=0)close(s->swap);
    if(s->fd>=0)close(s->fd);
    free(s);
}

int
cw_scale(int argc,char **argv)
{
    int rc,i;
#ifdef CW_PLAN9
    uint32_t guestexit=0;
#endif
    Scale *s=calloc(1,sizeof *s);
    ryz_w15_stats_t stat;
    CwMachine *m;
    if(!s)return CW_MEMORY;
    s->fd=s->swap=-1;
    ryz_w17_table_init(&s->handles,1);
    m=&s->machine;
    rc=launchscale(s,argc,argv);
    stat=ryz_w15_get_stats(s->pager);
    if(s->cli && (!s->stdio || rc)){
        Cli *c=s->cli;
        CliInputs *fs=c->files;
        cli_env_report(&c->env);
        cli_child_report(c->children);
        cli_thread_report(c);
        if(fs && fs->count){
            cli_map_report(fs);
#ifdef CW_PLAN9
            fprint(2,"CW_FILES inputs=%ud opened=%ud reads=%ud bytes=%ud listed=%ud\n",
#else
            fprintf(stderr,"CW_FILES inputs=%u opened=%u reads=%u bytes=%u listed=%u\n",
#endif
                fs->count,fs->serial,fs->reads,fs->bytes,fs->listed);
            if(fs->locks || fs->offset_reads || fs->offset_writes){
#ifdef CW_PLAN9
                fprint(2,"CW_RANGES locks=%ud unlocks=%ud reads=%ud writes=%ud\n",
#else
                fprintf(stderr,"CW_RANGES locks=%u unlocks=%u reads=%u writes=%u\n",
#endif
                    fs->locks,fs->unlocks,fs->offset_reads,fs->offset_writes);
            }
        }
        if(c->crt.enabled || c->vm_work){
#ifdef CW_PLAN9
            fprint(2,"CW_CRT callbacks=%ud vm_peak=%ud vm_live=%ud vm_work=%ud\n",
#else
            fprintf(stderr,"CW_CRT callbacks=%u vm_peak=%u vm_live=%u vm_work=%u\n",
#endif
                c->crt.callbacks,c->vm_peak,c->vm_live,c->vm_work);
        }
#ifdef CW_PLAN9
        fprint(2,"CW_CLI callbacks=%ud heap_peak=%ud stdin=%ud stdout=%ud stderr=%ud\n",
#else
        fprintf(stderr,"CW_CLI callbacks=%u heap_peak=%u stdin=%u stdout=%u stderr=%u\n",
#endif
               m->plan.tls_count,c->peak,c->received,s->written[0],s->written[1]);
    }
    if(!s->stdio || rc){
#ifdef CW_PLAN9
        fprint(2,"CW_SCALE status=%s steps=%ud code=%ud imports=%ud bound=%ud peak=%llud faults=%llud sparse=%llud spills=%llud restored=%llud pipe=%ud messages=%ud pixels=%ud\n",
#else
        fprintf(stderr,"CW_SCALE status=%s steps=%u code=%u imports=%u bound=%u peak=%llu faults=%llu sparse=%llu spills=%llu restored=%llu pipe=%u messages=%u pixels=%u\n",
#endif
            cw_status_name(rc),m->instructions,m->exit_code,s->slots,s->bound,
            (unsigned long long)stat.peak_frames,(unsigned long long)stat.faults,
            (unsigned long long)stat.sparse_restores,(unsigned long long)stat.swap_spills,
            (unsigned long long)stat.swap_restores,s->piped,s->messages,s->pixels);
    }
    if(!rc && m->exited){
        for(i=0;i<2;i++){
            unsigned char *bytes=s->cli?s->cli->output[i]:s->output[i];
            unsigned pos=0;
            while(pos<s->written[i]){
                long sent=write(i+1,bytes+pos,s->written[i]-pos);
                if(sent<=0){rc=CW_API;break;}
                pos+=(unsigned)sent;
            }
        }
#ifdef CW_PLAN9
        if(!rc && s->cli && s->stdio)guestexit=m->exit_code;
#endif
        if(!rc && m->exit_code)rc=m->exit_code>255?1:(int)m->exit_code;
    }
    if(s->cli)rc=cli_finish_output(s,rc);
    scale_release(s);
#ifdef CW_PLAN9
    if(guestexit)exits(smprint("guest exit %ud",guestexit));
#endif
    return rc;
}
#ifndef CW_PLAN9
#ifndef CW_SCALE_NO_MAIN
int main(int argc,char **argv) { return cw_scale(argc-1,argv+1); }
#endif
#endif
