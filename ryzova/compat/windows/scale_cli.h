/* SPDX-License-Identifier: GPL-3.0-only */
/* AMD64 terminal services. Guest handles and pointer values
 * never designate a host address, path, library or process. */
#define CliBase UINT64_C(0x700000000000)
#define CliVmBase UINT64_C(0x708000000000)
#define CliReserveBase UINT64_C(0x70c000000000)
enum { CliReservations=64, CliSpan=256*1024*1024 };
typedef struct CliReservation CliReservation;
struct CliReservation { unsigned char **data,*protection;unsigned pages; };
enum { CliVmSlots=16, CliVmLimit=16*1024*1024 };
#define CliHeap UINT64_C(0x710000000000)
#include "scale_env.h"
enum { CliLimit=4*1024*1024,CliDefaultBlocks=8192,CliBlocks=16384,CliOutput=128*1024,CliHeapID=0x31000,CliKernel=0x34000,CliNt=0x36000 };
typedef struct CliBlock CliBlock;
struct CliBlock {
    unsigned char *data;
    unsigned length,kind;
};
typedef struct CliInputs CliInputs;
typedef struct CliChildren CliChildren;
typedef struct CliWorker CliWorker;
enum { CliWorkers=8, CliSignals=64, CliQuantum=32768 };
enum { CliOnceDepth=8 };
typedef struct CliOnce CliOnce;
struct CliOnce { uint64_t at,out,ret,sp; };
typedef struct CliTask CliTask;
struct CliTask {
    CwMachine saved;
    ryz_w16_teb_t teb,fiber;
    uint64_t wait,completion[3],condition,critical;
    unsigned extended;
    unsigned suspended,steps,depth;
    CliOnce once[CliOnceDepth];
};
typedef struct CliSignal CliSignal;
struct CliSignal {
    unsigned kind,count,limit;
};
#define CliCrtBase (CliVmBase-65536)
enum { CliCrtSize=24576,CliCrtIO=64,CliCrtArg=512,CliCrtEnv=5120,CliExitSlots=128 };
typedef struct CliCrt CliCrt;
struct CliCrt {
    unsigned char data[CliCrtSize];
    uint64_t next,end,sp,ret,onexit[CliExitSlots];
    unsigned enabled,active,exiting,code,registered,argc,work,callbacks;
};
enum { CliLocks=512, CliPorts=4, CliPackets=32 };
typedef struct CliPacket CliPacket;
struct CliPacket { uint64_t key,overlapped; unsigned bytes; };
typedef struct CliPort CliPort;
struct CliPort {
    unsigned live,head,count;
    CliPacket queue[CliPackets];
};
struct Cli {
    unsigned ports;
    CliPort port[CliPorts];
    CliCrt crt;
    CliWorker *workers[CliWorkers];
    unsigned started,current,pending,joins;
    unsigned mt,large,disk_stdio,ticks,switches,blocks_waited,wakes,signals,events,semaphores;
    CliTask tasks[CliWorkers+1];
    CliSignal objects[CliSignals];
    unsigned char tls_template[SPage];
    CliInputs *files;
    CliChildren *children;
    unsigned pid,feed_bytes;
    unsigned char *feed;
    uint64_t redirected[2];
    CliBlock blocks[CliBlocks],regions[CliVmSlots];
    CliReservation reserved[CliReservations];
    unsigned vm_live,vm_peak,vm_work,reserve_work;
    uint64_t pointer_cookie;
    unsigned error_mode,winsock,dynamic_count;
    ScaleSlot dynamic[24];
    unsigned committed,peak,random_bytes,received,cost;
    uint16_t available[CliBlocks];
    unsigned unused;
    unsigned char output[2][CliOutput];
    int input;
    ryz_w16_env_t fibers;
    struct {uint64_t at;unsigned depth,owner;} locks[CliLocks];
    uint16_t command[CW_COMMAND_UNITS],module[260];
    unsigned char narrow[CW_COMMAND_UNITS*3];
    CliEnvironment env;
    uint64_t index,protected_page,filter,handler;
    uint64_t control[8];
    unsigned controls,ignore_ctrl_c,oem;
    unsigned char tls[SPage];
    unsigned char src[8192],dst[16384];
};

static int
cli_metadata(Scale *s,uint32_t *dir,uint32_t *size)
{
    unsigned i;
    unsigned char b[40];
    uint64_t base=s->pe.image_base,start,end,list,off;
    CwPlan *p=&s->machine.plan;
    if(s->pe.image_base>CliBase-s->pe.size_of_image)return CW_MAPPING;
    for(i=0;i<16;i++){
        if(!size[i])continue;
        switch(i){
        case 1:case 12:break;
        case 4:{
            unsigned j;
            for(j=0;j<s->pe.section_count;j++)
                if(s->sec[j].raw_size && s->sec[j].raw_offset+s->sec[j].raw_size>dir[i])return CW_HEADER;
            if((uint64_t)dir[i]+size[i]!=s->pe.file_size || (dir[i]&7) || size[i]<8 ||
               pread_exact(s->fd,s->pe.file_size,dir[i],b,8,&s->pe.metadata_bytes_read) ||
               rd_u32(b)<8 || ((rd_u32(b)+7ULL)&~7ULL)!=size[i] ||
               rd_u16(b+4)!=0x200 || rd_u16(b+6)!=2)return CW_HEADER;
            break;
        }
        case 0: /* EXE exports are metadata only, never an import authority. */
            if(size[i]<40)return CW_HEADER;
            /* fall through */
        case 2:case 3:case 5:case 6:case 9:case 10:
            if(!section(s,dir[i],size[i],0x40000000U) ||
               rva_to_offset(s->sec,s->pe.section_count,s->pe.size_of_headers,dir[i],size[i],&off))
                return CW_MAPPING;
            break;
        default:return CW_UNSUPPORTED;
        }
    }
    if(!size[9])return CW_OK;
    if(size[9]!=40 || !metadata(s,dir[9],b,40))return CW_HEADER;
    start=rd_u64(b);end=rd_u64(b+8);
    s->cli->index=rd_u64(b+16);
    list=rd_u64(b+24);
    if(start<base || end<start || end-start>SPage || rd_u32(b+32)>SPage-(end-start) ||
       (end>start && !metadata(s,start-base,s->cli->tls,(unsigned)(end-start))) ||
       (s->cli->index&3) || !section(s,s->cli->index-base,4,0x80000000U))return CW_MAPPING;
    if(!list)return CW_OK;
    if(list<base || (list&7))return CW_MAPPING;
    for(i=0;i<=CW_TLS_CALLBACKS;i++){
        uint64_t target;
        if(!metadata(s,list-base+i*8,b,8))return CW_HEADER;
        target=rd_u64(b);
        if(!target)return CW_OK;
        if(i==CW_TLS_CALLBACKS || !section(s,target-base,1,IMAGE_SCN_MEM_EXECUTE))return CW_MAPPING;
        p->tls_callbacks[p->tls_count++]=(uint32_t)(target-base);
    }
    return CW_HEADER;
}

static int
cli_start(Scale *s)
{
    CwMachine *m=&s->machine;
    unsigned char zero[4];
    unsigned i;
    s->cli->unused=s->cli->large?CliBlocks:CliDefaultBlocks;
    for(i=0;i<s->cli->unused;i++)s->cli->available[i]=(uint16_t)(s->cli->unused-i-1);
    memcpy(s->cli->tls_template,s->cli->tls,SPage);
    for(i=0;s->cli->command[i];i++);
    if(!cw_encode_wide((unsigned char *)s->cli->command,i+1,s->cli->narrow,1))return CW_API;
    /* W16 supplies the PEB prefix. Supply the real x64 ProcessParameters
     * pointer at +0x20 and the read-only UNICODE_STRING records it owns. */
    {
        unsigned char *pp=s->stack+SPage+512;
        unsigned j;
        uint64_t addr=m->stack_base+SPage+512;
        putle(pp,152,4);putle(pp+4,152,4);putle(pp+8,1,4);
        putle(pp+32,SStdin,8);
        putle(pp+40,s->cli->redirected[0]?s->cli->redirected[0]:SStdout,8);
        putle(pp+48,s->cli->redirected[1]?s->cli->redirected[1]:SStderr,8);
        for(j=0;s->cli->module[j];j++);
        putle(pp+96,j*2,2);putle(pp+98,j*2+2,2);
        putle(pp+104,addr+160,8);
        memcpy(pp+160,s->cli->module,2*j+2);
        putle(pp+112,i*2,2);putle(pp+114,i*2+2,2);
        putle(pp+120,CliBase+SPage,8);putle(pp+128,CliEnvBase,8);
        putle(s->stack+SPage+0x118,10,4);
        putle(s->stack+SPage+32,addr,8);
    }
    m->plan.profile_flags=CW_PROFILE_CLI;
    /* The W16 logical process_heap is at +0x18 (Ldr on x64).
     * Leave Ldr null. The real x64 ProcessHeap field is at +0x30. */
    putle(s->stack+SPage+0x30,CliHeapID,8);
    m->stack=s->stack;
    m->plan.entry=s->pe.entry_rva;
    if(s->cli->index){
        memset(zero,0,4);
        if(!transfer(s,s->cli->index,zero,4,CW_W))return CW_MAPPING;
        s->win.teb.reserved2[2]=m->stack_base+1024;
        putle(s->stack+1024,CliBase,8);
    }
    if(m->plan.tls_count){
        putle(s->stack+CW_STACK-40,CW_TLS_RETURN,8);
        m->ip=m->plan.base+m->plan.tls_callbacks[m->tls_next++];
        m->r[1]=m->plan.base;m->r[2]=1;
    }
    return CW_OK;
}

#define CliViewBase UINT64_C(0x720000000000)
#define CliViewEnd UINT64_C(0x7f0000000000)
static int cli_view_transfer(CliInputs *,uint64_t,unsigned char *,size_t,unsigned);

static int cli_reserved_io(Cli *,uint64_t,unsigned char *,size_t,unsigned);
static void cli_drop_reservation(Cli *,CliReservation *);

/* One fixed virtual slot per allocation, with storage only for live bytes. */
static int
cli_transfer(Scale *s,uint64_t at,unsigned char *buf,size_t n,unsigned right)
{
    uint64_t off=at-CliBase;
    unsigned char *p=s->cli->tls;
    size_t len=SPage;
    if(right==CW_X)return 0;
    if((at-CliReserveBase)/CliSpan<CliReservations)
        return cli_reserved_io(s->cli,at-CliReserveBase,buf,n,right);
    if(at>=CliViewBase && at<CliViewEnd)
        return cli_view_transfer(s->cli->files,at,buf,n,right);
    if(s->cli->crt.enabled && at>=CliCrtBase && at<CliCrtBase+CliCrtSize){
        p=s->cli->crt.data;len=CliCrtSize;
        off=at-CliCrtBase;
    }else if(at>=CliVmBase && at<CliVmBase+CliVmSlots*CliVmLimit){
        unsigned id=(unsigned)((at-CliVmBase)/CliVmLimit);
        off=(at-CliVmBase)%CliVmLimit;
        p=s->cli->regions[id].data;
        len=s->cli->regions[id].length;
    }else if(at>=CliHeap){
        uint64_t id=(at-CliHeap)/CliLimit;
        if(id>=CliBlocks)return 0;
        off=(at-CliHeap)%CliLimit;
        p=s->cli->blocks[id].data;
        len=s->cli->blocks[id].length;
    }else if(off>=SPage){
        if(right!=CW_R)return 0;
        if(off<2*SPage){p=(unsigned char *)s->cli->command;len=sizeof s->cli->command;}
        else if(off<3*SPage){p=s->cli->narrow;len=sizeof s->cli->narrow;}
        else return cli_env_read(&s->cli->env,at,buf,n);
        off%=SPage;
    }
    if(!p || n>len || off>len-n)return 0;
    if(buf){
        if(right==CW_W)memcpy(p+off,buf,n);
        else memcpy(buf,p+off,n);
    }
    return 1;
}

static void cli_release_files(CliInputs *);
static void cli_release_children(CliChildren *);

static void
cli_destroy(Cli *c)
{
    unsigned i;
    if(!c)return;
    for(i=0;i<c->started;i++)free(c->workers[i]);
    cli_release_children(c->children);
    for(i=0;i<CliEnvCopies;i++)free(c->env.copies[i].data);
    cli_release_files(c->files);
    for(i=0;i<CliBlocks;i++)free(c->blocks[i].data);
    for(i=0;i<CliVmSlots;i++)free(c->regions[i].data);
    for(i=0;i<CliReservations;i++)cli_drop_reservation(c,&c->reserved[i]);
    free(c);
}

static int
cli_allocate(Scale *s,char *name,uint64_t *a,uint64_t *result,unsigned kind)
{
    unsigned i;
    uint64_t n=a[3];
    Cli *c=s->cli;
    CliBlock *b;
    unsigned char *p;
    if(a[0]!=CliHeapID || ((uint32_t)a[1]&~9U))return CW_API;
    if(!strcmp(name,"HeapAlloc")){
        n=a[2];
        if(!c->unused){*result=0;return CW_OK;}
        i=c->available[c->unused-1];
        b=&c->blocks[i];
    }else{
        uint64_t delta=a[2]-CliHeap;
        if(delta%CliLimit || delta/CliLimit>=CliBlocks)return CW_API;
        i=(uint32_t)(delta/CliLimit);
        b=&c->blocks[i];
        if(!b->data || b->kind!=kind)return CW_API;
        if(!strcmp(name,"HeapFree")){
            free(b->data);
            c->committed-=b->length;
            c->available[c->unused++]=(uint16_t)i;
            memset(b,0,sizeof *b);
            return CW_OK;
        }
        if(!strcmp(name,"HeapSize")){*result=b->length;return CW_OK;}
    }
    *result=0;
    if(n>CliLimit)return CW_OK;
    n=n?((n+15)/16)*16:16;
    if(n>CliLimit-(c->committed-b->length))return CW_OK;
    /* Bound aggregate allocation work even if the guest frees every block. */
    if(n>32U*1024*1024-c->cost)return CW_BOUNDS;
    c->cost+=(unsigned)n;
    p=realloc(b->data,(size_t)n);
    if(!p)return CW_OK;
    if(n>b->length)memset(p+b->length,0,(size_t)n-b->length);
    c->committed=c->committed-b->length+(unsigned)n;
    if(!b->length)c->unused--;
    if(c->committed>c->peak)c->peak=c->committed;
    b->data=p;b->length=(unsigned)n;b->kind=kind;
    *result=CliHeap+(uint64_t)i*CliLimit;
    return CW_OK;
}

static int
cli_heap(Scale *s,char *name,uint64_t *a,uint64_t *result)
{
    return cli_allocate(s,name,a,result,0);
}

static int cli_block(Cli *,uint64_t);
static unsigned cli_wake(Cli *,uint64_t,int);

static int
cli_lock(Scale *s,char *f,uint64_t at)
{
    unsigned i,limit=s->cli->large?CliLocks:128,empty=limit;
    unsigned char b[40];
    Cli *c=s->cli;
    if(!at || (at&7) || !transfer(s,at,NULL,40,CW_W))return CW_MEMORY;
    for(i=0;i<limit;i++){
        if(c->locks[i].at==at)break;
        if(!c->locks[i].at)empty=i;
    }
    if(f[0]=='I'){
        if(i!=limit || empty==limit)return CW_API;
        memset(b,0,sizeof b);
        if(!transfer(s,at,b,sizeof b,CW_W))return CW_MEMORY;
        c->locks[empty].at=at;
    }else if(i==limit)return CW_API;
    else if(c->locks[i].depth && c->locks[i].owner!=c->current){
        if(c->mt && f[0]=='E')return cli_block(c,at);
        return CW_API;
    }
    else if(f[0]=='E'){
        c->locks[i].owner=c->current;
        c->locks[i].depth++;
    }
    else if(f[0]=='L' && c->locks[i].depth){
        if(--c->locks[i].depth==0 && c->mt){
            unsigned next=cli_wake(c,at,0);
            if(next){
                c->locks[i].depth=1;
                c->locks[i].owner=next-1;
            }
        }
    }
    else if(f[0]=='D' && !c->locks[i].depth)c->locks[i].at=0;
    else return CW_API;
    return CW_OK;
}

/* The low byte identifies an exclusive owner. Four bits per task track
 * shared acquisitions. Never let a blocking conflict succeed silently. */
static int
cli_srw(Scale *s,char *f,uint64_t at,uint64_t *result)
{
    unsigned char b[8];
    uint64_t owner=s->cli->current+1,state;
    uint64_t unit=UINT64_C(1)<<(8+4*s->cli->current);
    int shared=strstr(f,"Shared")!=NULL;
    if((at&7) || !transfer(s,at,b,8,CW_R) || !transfer(s,at,NULL,8,CW_W))return CW_MEMORY;
    state=rd_u64(b);
    if(f[0]=='I')state=0;
    else if(f[0]=='R'){
        if(shared){
            if((state&255) || !(state&(15*unit)))return CW_API;
            state-=unit;
        }else{
            if(state!=owner)return CW_API;
            state=0;
        }
    }else if(shared?(state&255):state){
        if(f[0]!='T')return CW_API;
        *result=0;
        return CW_OK;
    }else{
        if(shared && (state&(15*unit))==15*unit)return CW_BOUNDS;
        state=shared?state+unit:owner;
        *result=1;
    }
    putle(b,state,8);
    return transfer(s,at,b,8,CW_W)?CW_OK:CW_MEMORY;
}

static int
cli_string(Scale *s,uint64_t at,char *out,unsigned limit,int wide)
{
    unsigned char b[2];
    unsigned i;
    for(i=0;i<limit;i++){
        if(!transfer(s,at+i*(wide?2:1),b,wide?2:1,CW_R))return 0;
        out[i]=(wide && b[1])?'?':(char)b[0];
        if(!out[i])return 1;
    }
    return 0;
}

static int
cli_args(Scale *s,uint64_t *args,unsigned n)
{
    unsigned char bytes[48];
    unsigned i;
    uint64_t sp=s->machine.r[4];
    if(n>6 || sp>s->machine.initial_sp-8*n ||
       !transfer(s,sp+40,bytes,8*n,CW_R))return 0;
    for(i=0;i<n;i++)args[i]=rd_u64(bytes+8*i);
    return 1;
}

static int
cli_convert(Scale *s,uint64_t *a,uint64_t *result,int wide)
{
    uint64_t x[4];
    unsigned char *src=s->cli->src,*dst=s->cli->dst;
    unsigned units=(uint32_t)a[3],width=wide?2:1,needed=0,i,used,cp;
    if(!cli_args(s,x,wide?4:2))return CW_ABI;
    int nofit=wide && !a[0] && a[1]==0x400; /* WC_NO_BEST_FIT_CHARS */
    if((a[0]>1 && a[0]!=65001) || (!nofit && (a[1]&~(uint64_t)(wide?128:(a[0]?8:9)))) ||
       !units || (wide && a[0]!=1 && !nofit && (x[2] || x[3])))return CW_API;
    if(wide && (a[0]==1 || nofit)){
        /* Virtual ANSI and OEM pages encode every scalar as UTF-8. */
        if(x[2] && !transfer(s,x[2],NULL,1,CW_R))return CW_MEMORY;
        if(x[3] && !storecount(s,x[3],0))return CW_MEMORY;
    }
    if(units==UINT32_MAX){
        for(units=1;units<=4096;units++){
            unsigned char *p=src+(units-1)*width;
            if(!transfer(s,a[2]+(units-1)*width,p,width,CW_R))return CW_MEMORY;
            if(!p[0] && (!wide || !p[1]))break;
        }
        if(units>4096)return CW_BOUNDS;
    }else{
        if(units>4096)return CW_BOUNDS;
        if(!transfer(s,a[2],src,units*width,CW_R))return CW_MEMORY;
    }
    if(wide)needed=cw_encode_wide(src,units,dst,(a[1]&128)!=0);
    else for(i=0;i<units;i+=used){
        cp=cw_utf8_scalar(src+i,units-i,&used,NULL);
        if(cp==UINT32_MAX){
            if(a[1]&8){needed=0;break;}
            cp=0xfffd;
        }
        if(cp>=65536){
            cp-=65536;
            putle(dst+2*needed++,0xd800+(cp>>10),2);
            cp=0xdc00+(cp&1023);
        }
        putle(dst+2*needed++,cp,2);
    }
    *result=needed;
    if(!needed)s->win.teb.last_error=1113;
    else if((uint32_t)x[1]){
        if((uint32_t)x[1]<needed){*result=0;s->win.teb.last_error=122;}
        else if(!transfer(s,x[0],dst,needed*(wide?1:2),CW_W))return CW_MEMORY;
    }
    return CW_OK;
}

static int
cli_output(Scale *s,unsigned fd,uint64_t at,unsigned n)
{
    unsigned done=0;
    if(n>CliOutput-s->written[fd])return CW_BOUNDS;
    while(done<n){
        unsigned take=n-done;
        if(take>65536)take=65536;
        if(!transfer(s,at+done,s->cli->output[fd]+s->written[fd]+done,take,CW_R))return CW_MEMORY;
        done+=take;
    }
    s->written[fd]+=n;
    return CW_OK;
}

/* Short reads are reported to the guest. At the exact limit, a single
 * EOF probe distinguishes a complete stream from an overlong one. */
static int
cli_read(Scale *s,uint64_t at,unsigned *bytes)
{
    unsigned n=*bytes;
    long got;
    Cli *c=s->cli;
    if(!c->input || !(s->masks[0]&(1U<<CW_READ_FILE)))return CW_API;
    if(!n)return CW_OK;
    if(n>sizeof c->src)n=sizeof c->src;
    if(n>CW_STDIN_LIMIT-c->received)n=CW_STDIN_LIMIT-c->received;
    if(c->pid){
        if(n>c->feed_bytes-c->received)n=c->feed_bytes-c->received;
        if(n && !transfer(s,at,c->feed+c->received,n,CW_W))return CW_MEMORY;
        c->received+=n;
        *bytes=n;
        return CW_OK;
    }
    if(n && !transfer(s,at,NULL,n,CW_W))return CW_MEMORY;
    got=read(0,c->src,n?n:1);
    if(got<0)return CW_API;
    if(!n && got)return CW_BOUNDS;
    if(got && !transfer(s,at,c->src,(unsigned)got,CW_W))return CW_MEMORY;
    *bytes=(unsigned)got;
    c->received+=*bytes;
    return CW_OK;
}

#include "scale_inputs.h"
#include "scale_children.h"
#include "scale_threads.h"

/* Synchronous NT reads and writes. No events, APC, offsets or keys. */
static int
cli_io(Scale *s,uint64_t *a,uint64_t *result,int writing)
{
    uint64_t x[5];
    unsigned char iosb[16];
    unsigned n,code=0;
    if(!cli_args(s,x,5))return CW_ABI;
    if(a[1] || a[2] || a[3] || x[3] || x[4])return CW_API;
    if(!transfer(s,x[0],NULL,16,CW_W))return CW_MEMORY;
    n=(uint32_t)x[2];
    if(writing){
        int rc;
        if(!(s->masks[0]&(1U<<CW_WRITE_FILE)))return CW_API;
        if(a[0]==SStdout || a[0]==SStderr){
            if(s->cli->redirected[(unsigned)a[0]-SStdout])return CW_API;
            rc=cli_output(s,(unsigned)(a[0]-SStdout),x[1],n);
        }else{
            CliOpen *h=cli_handle(s->cli->files,a[0],CliDisk);
            if(!h || !h->writable)return CW_API;
            if(cli_blocked(s->cli->files,h,h->cursor->position,n,1))return CW_API;
            rc=cli_file_write(s,h,x[1],n);
        }
        if(rc)return rc;
    }else{
        int rc;
        if(a[0]==SStdin)rc=cli_read(s,x[1],&n);
        else{
            CliOpen *h=cli_handle(s->cli->files,a[0],CliDisk);
            if(!h || cli_blocked(s->cli->files,h,h->cursor->position,n,0))return CW_API;
            rc=cli_file_read(s,a[0],x[1],&n);
        }
        if(rc)return rc;
        if(!n && (uint32_t)x[2])code=0xc0000011U;
    }
    putle(iosb,code,8);putle(iosb+8,n,8);
    if(!transfer(s,x[0],iosb,16,CW_W))return CW_MEMORY;
    *result=code;
    return CW_OK;
}

/* FILETIME starts on Monday, 1601-01-01. Reduce to a Gregorian cycle
 * before walking at most 399 years. The virtual timezone is UTC. */
static int
cli_calendar(Scale *s,uint64_t input,unsigned char *b,uint64_t *result)
{
    static const unsigned lengths[]={31,28,31,30,31,30,31,31,30,31,30,31};
    uint64_t ticks;
    unsigned ms,days,year,month,leap,n;
    if(!transfer(s,input,b,8,CW_R))return CW_MEMORY;
    ticks=rd_u64(b);
    if(ticks>>63)return cli_file_error(s,result,0,87);
    ms=(unsigned)((ticks/10000)%86400000);
    days=(unsigned)(ticks/UINT64_C(864000000000));
    putle(b+4,(days+1)%7,2);
    year=1601+(days/146097)*400;
    days%=146097;
    for(;;year++){
        leap=year%4==0 && (year%100!=0 || year%400==0);
        if(days<365+leap)break;
        days-=365+leap;
    }
    for(month=0;month<12;month++){
        n=lengths[month]+(month==1 && leap);
        if(days<n)break;
        days-=n;
    }
    putle(b,year,2);
    putle(b+2,month+1,2);
    putle(b+6,days+1,2);
    putle(b+8,ms/3600000,2);
    putle(b+10,(ms/60000)%60,2);
    putle(b+12,(ms/1000)%60,2);
    putle(b+14,ms%1000,2);
    return CW_OK;
}

#include "scale_msvcrt.h"
#include "scale_once.h"
#include "scale_system.h"
#include "scale_reserve.h"
#include "scale_automation.h"

static int
cli_entropy(unsigned char *b,unsigned length)
{
    int fd;
    unsigned n=0;
    long got;
#ifdef CW_PLAN9
    fd=open("/dev/random",OREAD);
#else
    fd=open("/dev/urandom",O_RDONLY);
#endif
    if(fd<0)return 0;
    while(n<length){
        got=read(fd,b+n,(unsigned)length-n);
        if(got<=0)break;
        n+=(unsigned)got;
    }
    close(fd);
    if(n!=length)return 0;
    return 1;
}

static int
cli_call(Scale *s,ScaleSlot *slot,uint64_t *a,uint64_t *result)
{
    char *f=slot->name;
    unsigned char b[128];
    char name[260];
    if(!strcmp(slot->module,"user32.dll") && !strcmp(f,"GetSystemMetrics") && (unsigned)a[0]==67){
        *result=0; /* SM_CLEANBOOT, normal startup */
        return CW_OK;
    }
    if(!strcmp(slot->module,"winmm.dll") && !strcmp(f,"timeGetTime")){
        *result=s->machine.instructions/1000;return CW_OK;
    }
    if(!strcmp(slot->module,"ws2_32.dll"))return cli_winsock(s,f,a,result);
    if(!strcmp(slot->module,"bcrypt.dll") && !strcmp(f,"BCryptGenRandom")){
        unsigned n=(unsigned)a[2];
        /* Only BCRYPT_USE_SYSTEM_PREFERRED_RNG with a null algorithm. */
        if(a[0] || (unsigned)a[3]!=2 || !n || n>sizeof b || n>4096-s->cli->random_bytes){
            *result=0xc000000dU;return CW_OK;
        }
        if(!transfer(s,a[1],NULL,n,CW_W))return CW_MEMORY;
        if(!cli_entropy(b,n))return CW_API;
        if(!transfer(s,a[1],b,n,CW_W))return CW_MEMORY;
        s->cli->random_bytes+=n;
        *result=0;
        return CW_OK;
    }
    if(!strcmp(slot->module,"bcryptprimitives.dll") && !strcmp(f,"ProcessPrng")){
        unsigned n=(unsigned)a[1];
        if(!a[1] || a[1]>sizeof b || a[1]>4096-s->cli->random_bytes ||
           !transfer(s,a[0],NULL,n,CW_W) || !cli_entropy(b,n))return CW_API;
        if(!transfer(s,a[0],b,n,CW_W))return CW_MEMORY;
        s->cli->random_bytes+=n;
        *result=1;
        return CW_OK;
    }
    if(!strcmp(slot->module,"userenv.dll") && !strcmp(f,"GetUserProfileDirectoryW")){
        *result=0;s->win.teb.last_error=5;return CW_OK;
    }
    if(!strcmp(slot->module,"ntdll.dll")){
        if(!strcmp(f,"NtWriteFile") || !strcmp(f,"NtReadFile"))return cli_io(s,a,result,f[2]=='W');
        return cli_nt(s,f,a,result);
    }
    if(!strcmp(slot->module,"advapi32.dll")){
        if(!strcmp(f,"OpenProcessToken"))return cli_file_error(s,result,0,5);
        if(!strcmp(f,"RegOpenKeyExW")){*result=2;return CW_OK;}
    }
    if(!strcmp(slot->module,"oleaut32.dll"))return cli_automation(s,f,a,result);
    if(!strcmp(slot->module,"user32.dll") && !strcmp(f,"CharPrevExA")){
        unsigned cp=(uint16_t)a[0],used,n=0;
        uint64_t p=a[2];
        if((cp>1 && cp!=65001) || (unsigned)a[3] || p<a[1])return CW_API;
        if(p==a[1]){*result=p;return CW_OK;}
        do{
            if(!transfer(s,--p,b+3-n,1,CW_R))return CW_MEMORY;
            n++;
        }while(p>a[1] && n<4 && (b[4-n]&0xc0)==0x80);
        if(cw_utf8_scalar(b+4-n,n,&used,NULL)==UINT32_MAX || used!=n)return CW_API;
        *result=p;
        return CW_OK;
    }
    if(!strcmp(slot->module,"user32.dll") && !strcmp(f,"CharUpperW")){
        unsigned ch=(unsigned)a[0];
        /* Single UTF-16 code unit form. Pointers require an in-place conversion. */
        if(a[0]>65535)return CW_API;
        if((ch>='a' && ch<='z') || (ch>=0xe0 && ch<=0xfe && ch!=0xf7))ch-=32;
        else if(ch==0xff)ch=0x178;
        *result=ch;
        return CW_OK;
    }
    if(!strcmp(slot->module,"msvcrt.dll"))return cli_msvcrt(s,f,a,result);
    if(strcmp(slot->module,"kernel32.dll"))return CW_UNIMPLEMENTED;
    if(s->cli->mt){
        int rc;
        if(!strcmp(f,"CreateIoCompletionPort") || !strcmp(f,"PostQueuedCompletionStatus") ||
           !strcmp(f,"GetQueuedCompletionStatus") || !strcmp(f,"GetQueuedCompletionStatusEx") ||
           (!strcmp(f,"CloseHandle") && a[0]-CliPortBase<CliPorts))
            return cli_port(s,f,a,result);
        rc=cli_signal_call(s,f,a,result);
        if(rc!=CW_UNIMPLEMENTED)return rc;
    }
    if(s->cli->started || !strcmp(f,"CreateThread")){
        int rc=cli_thread_call(s,f,a,result);
        if(rc!=CW_UNIMPLEMENTED)return rc;
    }
    if(s->cli->children || !strcmp(f,"CreateProcessW")){
        int rc=cli_child_call(s,f,a,result);
        if(rc!=CW_UNIMPLEMENTED)return rc;
    }
    if(s->cli->files){
        int rc=cli_file_call(s,f,a,result);
        if(rc!=CW_UNIMPLEMENTED)return rc;
    }
    *result=1;
    if(!strcmp(f,"GetSystemTimePreciseAsFileTime") || !strcmp(f,"GetSystemTimeAsFileTime") || !strcmp(f,"QueryPerformanceCounter") ||
       !strcmp(f,"QueryPerformanceFrequency")){
        uint64_t t;
#ifdef CW_PLAN9
        t=nsec();
#else
        struct timespec ts;
        if(clock_gettime(CLOCK_REALTIME,&ts))return CW_API;
        t=(uint64_t)ts.tv_sec*1000000000+ts.tv_nsec;
#endif
        if(f[0]=='G')t=t/100+UINT64_C(116444736000000000);
        else if(!strcmp(f,"QueryPerformanceFrequency"))t=1000000000;
        putle(b,t,8);
        if(!transfer(s,a[0],b,8,CW_W))return CW_MEMORY;
    }
    /* Deterministic process clock for the bounded interpreter. */
    else if(!strcmp(f,"GetTickCount64") || !strcmp(f,"GetTickCount"))*result=s->machine.instructions/1000;
    else if(!strcmp(f,"FileTimeToSystemTime") || !strcmp(f,"FileTimeToDosDateTime")){
        int rc=cli_calendar(s,a[0],b,result);
        if(rc || !*result)return rc;
        if(!strcmp(f,"FileTimeToSystemTime"))return transfer(s,a[1],b,16,CW_W)?CW_OK:CW_MEMORY;
        if(rd_u16(b)<1980 || rd_u16(b)>2107)return cli_file_error(s,result,0,87);
        putle(b,((rd_u16(b)-1980)<<9)|(rd_u16(b+2)<<5)|rd_u16(b+6),2);
        putle(b+2,(rd_u16(b+8)<<11)|(rd_u16(b+10)<<5)|(rd_u16(b+12)/2),2);
        if(!transfer(s,a[1],b,2,CW_W) || !transfer(s,a[2],b+2,2,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetTimeZoneInformation")){
        unsigned char zone[172];
        memset(zone,0,sizeof zone);
        putle(zone+4,0x004300540055ULL,8);
        putle(zone+88,0x004300540055ULL,8);
        if(!transfer(s,a[0],zone,sizeof zone,CW_W))return CW_MEMORY;
        *result=0;
    }
    else if(!strcmp(f,"SystemTimeToTzSpecificLocalTime")){
        if(a[0])return cli_file_error(s,result,0,50);
        if(!transfer(s,a[1],b,16,CW_R) || !transfer(s,a[2],b,16,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetVersion"))*result=s->win.peb.os_major_version;
    else if(!strcmp(f,"GetProcessAffinityMask")){
        if(a[0]!=UINT64_MAX)return cli_file_error(s,result,0,6);
        putle(b,s->cli->mt?3:1,8);
        if(!transfer(s,a[1],b,8,CW_W) || !transfer(s,a[2],b,8,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetCurrentThreadId"))*result=s->win.teb.thread_id;
    else if(!strcmp(f,"GetCurrentProcessId"))*result=s->win.teb.process_id;
    else if(!strcmp(f,"GetCurrentProcess"))*result=UINT64_MAX;
    else if(!strcmp(f,"GetCurrentThread"))*result=UINT64_MAX-1;
    else if(!strcmp(f,"IsDebuggerPresent"))*result=0;
    else if(!strcmp(f,"IsProcessorFeaturePresent"))*result=(a[0]==6 || a[0]==10);
    else if(!strcmp(f,"GetStartupInfoW") || !strcmp(f,"InitializeSListHead")){
        unsigned n=!strcmp(f,"GetStartupInfoW")?104:16;
        memset(b,0,n);
        if(n==104)b[0]=104;
        if(n==104 && s->cli->pid){
            putle(b+60,0x100,4);
            putle(b+80,SStdin,8);putle(b+88,SStdout,8);putle(b+96,SStderr,8);
        }
        if(!transfer(s,a[0],b,n,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"LoadLibraryW") || !strcmp(f,"LoadLibraryExW") || !strcmp(f,"LoadLibraryA") || !strcmp(f,"LoadLibraryExA") ||
            !strcmp(f,"GetModuleHandleA") || !strcmp(f,"GetModuleHandleW")){
        int wide=f[strlen(f)-1]=='W';
        if(!a[0] && f[0]=='G')*result=s->pe.image_base;
        else{
            if(!cli_string(s,a[0],name,sizeof name,wide))return CW_MEMORY;
            if(!strcasecmp(name,"kernel32") || !strcasecmp(name,"kernel32.dll"))*result=CliKernel;
            else if(!strcasecmp(name,"ntdll") || !strcasecmp(name,"ntdll.dll"))*result=CliNt;
            else {*result=0;s->win.teb.last_error=126;}
        }
    }
    else if(!strcmp(f,"GetProcAddress")){
        unsigned i;
        if(!cli_string(s,a[1],name,sizeof name,0))return CW_MEMORY;
        *result=0;
        if(a[0]==CliKernel)for(i=0;i<s->slots;i++){
            if(!strcmp(s->imports[i].module,"kernel32.dll") && !strcmp(s->imports[i].name,name)){
                *result=CW_THUNK_BASE+16U*i;
                break;
            }
        }
        if(!*result)*result=cli_dynamic(s->cli,a[0],name);
        if(!*result)s->win.teb.last_error=127;
    }
    else if(!strcmp(f,"FreeLibrary")){
        if(a[0]!=CliKernel && a[0]!=CliNt && a[0]!=s->pe.image_base)return CW_API;
    }
    else if(!strcmp(f,"EncodePointer") || !strcmp(f,"DecodePointer")){
        uint64_t *key=&s->cli->pointer_cookie;
        if(!*key && (!cli_entropy((unsigned char *)key,8) || !*key))return CW_API;
        *result=a[0]^*key;
    }
    else if(!strcmp(f,"WakeAllConditionVariable") || !strcmp(f,"WakeConditionVariable") ||
            !strcmp(f,"InitializeConditionVariable") || !strcmp(f,"SleepConditionVariableCS"))
        return cli_condition(s,f,a);
    else if(!strcmp(f,"InitOnceExecuteOnce") || !strcmp(f,"InitOnceBeginInitialize") ||
            !strcmp(f,"InitOnceComplete"))return cli_once(s,f,a,result);
    else if(!strcmp(f,"SetErrorMode")){
        *result=s->cli->error_mode;
        s->cli->error_mode=(unsigned)a[0];
    }
    else if(!strcmp(f,"GetThreadTimes")){
        uint64_t last;
        if(a[0]!=UINT64_MAX-1)return cli_file_error(s,result,0,6);
        if(!cli_args(s,&last,1))return CW_ABI;
        memset(b,0,8);
        if(!transfer(s,a[1],b,8,CW_W) || !transfer(s,a[2],b,8,CW_W) ||
           !transfer(s,a[3],b,8,CW_W))return CW_MEMORY;
        putle(b,s->cli->tasks[s->cli->current].steps,8);
        if(!transfer(s,last,b,8,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"VerSetConditionMask")){
        unsigned bit=0,attr=(unsigned)a[1];
        *result=a[0];
        if(attr && attr<=128 && !(attr&(attr-1))){
            while((attr>>bit)>1)bit++;
            *result|=(a[2]&7)<<(bit*3);
        }
    }
    else if(!strcmp(f,"VerifyVersionInfoW"))return cli_verify_version(s,a,result);
    else if(!strcmp(f,"SetHandleInformation") || !strcmp(f,"GetHandleInformation")){
        /* Standard streams are private. Permit clearing inheritance only. */
        if(a[0]<SStdin || a[0]>SStderr)return cli_file_error(s,result,0,6);
        if(f[0]=='G'){
            if(!storecount(s,a[1],0))return CW_MEMORY;
        }else if((unsigned)a[1]!=1 || (a[2]&1))return cli_file_error(s,result,0,87);
    }
    else if(!strcmp(f,"OpenThread"))return cli_file_error(s,result,0,5);
    else if(!strcmp(f,"RtlPcToFileHeader")){
        *result=a[0]-s->pe.image_base<s->pe.size_of_image && transfer(s,a[0],NULL,1,CW_R)?
            s->pe.image_base:0;
        putle(b,*result,8);
        if(!transfer(s,a[1],b,8,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetLocaleInfoEx")){
        static unsigned char locale[]={'e',0,'n',0,'-',0,'U',0,'S',0,0,0};
        if(a[0] || (unsigned)a[1]!=0x5c)return cli_file_error(s,result,0,87);
        if((unsigned)a[3]){
            if((unsigned)a[3]<6)return cli_file_error(s,result,0,122);
            if(!transfer(s,a[2],locale,sizeof locale,CW_W))return CW_MEMORY;
        }
        *result=6;
    }
    else if(!strcmp(f,"GetConsoleTitleW")){
        unsigned i,n=(unsigned)a[1];
        if(!n)return cli_file_error(s,result,0,87);
        for(i=0;i+1<n && s->cli->module[i];i++);
        if(i && !transfer(s,a[0],(unsigned char *)s->cli->module,2*i,CW_W))return CW_MEMORY;
        putle(b,0,2);
        if(!transfer(s,a[0]+2*i,b,2,CW_W))return CW_MEMORY;
        *result=i;
    }
    else if(!strcmp(f,"TryEnterCriticalSection")){
        Cli *c=s->cli;
        unsigned i;
        for(i=0;i<CliLocks;i++)if(c->locks[i].at==a[0])break;
        if(!a[0] || i==CliLocks)return CW_API;
        if(c->locks[i].depth && c->locks[i].owner!=c->current)*result=0;
        else return cli_lock(s,"EnterCriticalSection",a[0]);
    }
    else if(!strcmp(f,"RemoveVectoredExceptionHandler")){
        if(a[0]!=0x35000 || !s->cli->handler)*result=0;
        else s->cli->handler=0;
    }
    else if(!strcmp(f,"GetProcessHeap"))*result=CliHeapID;
    else if(!strcmp(f,"HeapAlloc") || !strcmp(f,"HeapFree") ||
            !strcmp(f,"HeapReAlloc") || !strcmp(f,"HeapSize"))
        return cli_heap(s,f,a,result);
    else if(!strcmp(f,"InitializeCriticalSection") || !strcmp(f,"InitializeCriticalSectionEx") ||
            !strcmp(f,"InitializeCriticalSectionAndSpinCount") ||
            !strcmp(f,"EnterCriticalSection") || !strcmp(f,"LeaveCriticalSection") ||
            !strcmp(f,"DeleteCriticalSection"))return cli_lock(s,f,a[0]);
    else if(!strcmp(f,"InitializeSRWLock") || !strcmp(f,"AcquireSRWLockExclusive") ||
            !strcmp(f,"ReleaseSRWLockExclusive") || !strcmp(f,"TryAcquireSRWLockExclusive") ||
            !strcmp(f,"AcquireSRWLockShared") || !strcmp(f,"ReleaseSRWLockShared") ||
            !strcmp(f,"TryAcquireSRWLockShared"))
        return cli_srw(s,f,a[0],result);
    else if(!strcmp(f,"FlsAlloc"))*result=ryz_w16_tls_alloc(&s->cli->fibers);
    else if(!strcmp(f,"FlsGetValue"))*result=ryz_w16_tls_get(&s->cli->fibers,(uint32_t)a[0]);
    else if(!strcmp(f,"FlsSetValue"))*result=ryz_w16_tls_set(&s->cli->fibers,(uint32_t)a[0],a[1]);
    else if(!strcmp(f,"FlsFree"))*result=cli_slot_free(s,(uint32_t)a[0],1);
    else if(!strcmp(f,"VirtualProtect")){
        uint64_t page=a[0]-(a[0]%SPage);
        uint32_t prot=(uint32_t)a[2];
        if(!a[1] || a[1]>SPage-(a[0]%SPage) || (prot!=2 && prot!=4) ||
           (s->cli->protected_page && s->cli->protected_page!=page) ||
           !section(s,a[0]-s->pe.image_base,(size_t)a[1],0x80000000U))return CW_API;
        putle(b,s->cli->protected_page?2:4,4);
        if(!transfer(s,a[3],b,4,CW_W))return CW_MEMORY;
        s->cli->protected_page=prot==2?page:0;
    }
    else if(!strcmp(f,"GetFileType")){
        if(a[0]<SStdin || a[0]>SStderr){s->win.teb.last_error=6;*result=0;}
        /* Synchronous stream capture can be presented as redirected files.
         * No handle exposes a host path or grants additional I/O. */
        else *result=s->cli->disk_stdio?1:3;
    }
    else if(!strcmp(f,"SetConsoleCtrlHandler")){
        /* Registration is process-local. No console events are synthesized. */
        Cli *c=s->cli;
        unsigned i=c->controls;
        if(!a[0])c->ignore_ctrl_c=(unsigned)a[1]!=0;
        else if((unsigned)a[1]){
            if(!transfer(s,a[0],NULL,1,CW_X))return CW_MEMORY;
            if(i==8)return cli_file_error(s,result,0,8);
            c->control[c->controls++]=a[0];
        }else{
            while(i && c->control[i-1]!=a[0])i--;
            if(!i)return cli_file_error(s,result,0,87);
            for(;i<c->controls;i++)c->control[i-1]=c->control[i];
            c->controls--;
        }
    }
    else if(!strcmp(f,"SetConsoleMode") || !strcmp(f,"GetConsoleMode") ||
            !strcmp(f,"GetConsoleScreenBufferInfo")){
        *result=0;s->win.teb.last_error=6;
    }
    else if(!strcmp(f,"GetCommandLineW"))*result=CliBase+SPage;
    else if(!strcmp(f,"GetCommandLineA"))*result=CliBase+2*SPage;
    else if(strstr(f,"Environment"))return cli_env_call(s,&s->cli->env,f,a,result);
    else if(!strcmp(f,"AreFileApisANSI"))*result=!s->cli->oem;
    else if(!strcmp(f,"SetFileApisToOEM"))s->cli->oem=1;
    else if(!strcmp(f,"SetFileApisToANSI"))s->cli->oem=0;
    else if(!strcmp(f,"GetACP") || !strcmp(f,"GetOEMCP"))*result=65001;
    else if(!strcmp(f,"GetConsoleOutputCP"))*result=0;
    else if(!strcmp(f,"IsValidCodePage"))*result=(uint32_t)a[0]==65001;
    else if(!strcmp(f,"GetCPInfo")){
        memset(b,0,20);
        if(a[0] && a[0]!=65001){*result=0;s->win.teb.last_error=87;}
        else{b[0]=4;b[4]='?';if(!transfer(s,a[1],b,20,CW_W))return CW_MEMORY;}
    }
    else if(!strcmp(f,"GetModuleFileNameW")){
        unsigned i,cap=(uint32_t)a[2];
        if(a[0] && a[0]!=s->pe.image_base)return CW_API;
        for(i=0;s->cli->module[i];i++);
        *result=i;
        if(cap<=i){s->win.teb.last_error=122;*result=cap;}
        if(cap && !transfer(s,a[1],(unsigned char *)s->cli->module,2*(cap<=i?cap:i+1),CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"WideCharToMultiByte"))return cli_convert(s,a,result,1);
    else if(!strcmp(f,"MultiByteToWideChar"))return cli_convert(s,a,result,0);
    else if(!strcmp(f,"SetUnhandledExceptionFilter")){
        if(a[0] && !transfer(s,a[0],NULL,1,CW_X))return CW_MEMORY;
        *result=s->cli->filter;s->cli->filter=a[0];
    }
    else if(!strcmp(f,"AddVectoredExceptionHandler")){
        if(!transfer(s,a[1],NULL,1,CW_X) || s->cli->handler)return CW_API;
        s->cli->handler=a[1];*result=0x35000;
    }
    else if(!strcmp(f,"SetThreadStackGuarantee")){
        if(!transfer(s,a[0],b,4,CW_R))return CW_MEMORY;
        *result=0;s->win.teb.last_error=50;
    }
    else if(!strcmp(f,"GetModuleHandleExW")){
        uint64_t module=s->pe.image_base;
        if(a[0]==4 || a[0]==6){ /* FROM_ADDRESS, main image stays pinned. */
            if(a[1]-module>=s->pe.size_of_image || !transfer(s,a[1],NULL,1,CW_R)){
                module=0;s->win.teb.last_error=126;*result=0;
            }
        }else if(a[0])return CW_API;
        else if(a[1]){
            if(!cli_string(s,a[1],name,sizeof name,1))return CW_MEMORY;
            if(!strcasecmp(name,"kernel32") || !strcasecmp(name,"kernel32.dll"))module=CliKernel;
            else{module=0;s->win.teb.last_error=126;*result=0;}
        }
        putle(b,module,8);
        if(!transfer(s,a[2],b,8,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetCurrentDirectoryW")){
        *result=4;
        if((uint32_t)a[0]>=4){
            putle(b,0x005c003a0043ULL,8);
            if(!transfer(s,a[1],b,8,CW_W))return CW_MEMORY;
            *result=3;
        }
    }
    else if(!strcmp(f,"GetFileInformationByHandleEx") || !strcmp(f,"GetFileInformationByHandle")){
        *result=0;
        s->win.teb.last_error=(a[0]>=SStdin && a[0]<=SStderr)?1:6;
    }
    else if(!strcmp(f,"GetFileAttributesW")){
        if(!cli_string(s,a[0],name,sizeof name,1))return CW_MEMORY;
        *result=UINT64_C(0xffffffff);s->win.teb.last_error=2;
    }
    else if(!strcmp(f,"VirtualAlloc")){
        Cli *c=s->cli;
        unsigned i,len;
        if(!(s->masks[0]&(1U<<CW_VIRTUAL_ALLOC)))return CW_API;
        if(s->cli->large && ((unsigned)a[2]==0x2000 || (a[0]-CliReserveBase)/CliSpan<CliReservations))
            return cli_reserve(s,a,result,0);
        if(a[0] || !a[1] || ((unsigned)a[2]!=0x1000 && (unsigned)a[2]!=0x3000) ||
           (unsigned)a[3]!=4)return cli_file_error(s,result,0,87);
        if(a[1]>CliVmLimit-c->vm_live)return cli_file_error(s,result,0,8);
        len=((unsigned)a[1]+SPage-1)&~(SPage-1U);
        if(len>4*CliVmLimit-c->vm_work)return CW_BOUNDS;
        for(i=0;i<CliVmSlots;i++)if(!c->regions[i].data)break;
        if(i==CliVmSlots)return cli_file_error(s,result,0,8);
        c->regions[i].data=calloc(1,len);
        if(!c->regions[i].data)return cli_file_error(s,result,0,8);
        c->regions[i].length=len;
        c->vm_live+=len;c->vm_work+=len;
        if(c->vm_peak<c->vm_live)c->vm_peak=c->vm_live;
        *result=CliVmBase+i*CliVmLimit;
    }
    else if(!strcmp(f,"VirtualFree")){
        uint64_t off=a[0]-CliVmBase;
        CliBlock *r;
        if(!(s->masks[0]&(1U<<CW_VIRTUAL_FREE)))return CW_API;
        if(s->cli->large && (a[0]-CliReserveBase)/CliSpan<CliReservations)
            return cli_reserve(s,a,result,1);
        if(off%CliVmLimit || off/CliVmLimit>=CliVmSlots || a[1] || (unsigned)a[2]!=0x8000)
            return cli_file_error(s,result,0,87);
        r=&s->cli->regions[(unsigned)(off/CliVmLimit)];
        if(!r->data)return cli_file_error(s,result,0,487);
        s->cli->vm_live-=r->length;
        free(r->data);memset(r,0,sizeof *r);
    }
    else if(!strcmp(f,"GlobalMemoryStatusEx")){
        unsigned i;
        if(!transfer(s,a[0],b,4,CW_R))return CW_MEMORY;
        if(rd_u32(b)!=64)return cli_file_error(s,result,0,87);
        putle(b+4,100*(s->cli->committed+s->cli->vm_live)/(CliLimit+CliVmLimit),4);
        for(i=8;i<56;i+=16){
            putle(b+i,CliLimit+CliVmLimit,8);
            putle(b+i+8,CliLimit+CliVmLimit-s->cli->committed-s->cli->vm_live,8);
        }
        putle(b+56,0,8);
        if(!transfer(s,a[0],b,64,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetLargePageMinimum"))*result=0;
    else if(!strcmp(f,"FileTimeToLocalFileTime") || !strcmp(f,"LocalFileTimeToFileTime")){
        if(!transfer(s,a[0],b,8,CW_R) || !transfer(s,a[1],b,8,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"CompareFileTime")){
        uint64_t left,right;
        if(!transfer(s,a[0],b,8,CW_R) || !transfer(s,a[1],b+8,8,CW_R))return CW_MEMORY;
        left=rd_u64(b);right=rd_u64(b+8);
        *result=left<right?UINT32_MAX:left>right;
    }
    else if(!strcmp(f,"DosDateTimeToFileTime")){
        static const unsigned months[]={31,28,31,30,31,30,31,31,30,31,30,31};
        unsigned date=(uint16_t)a[0],timeword=(uint16_t)a[1];
        unsigned year=1980+(date>>9),month=(date>>5)&15,day=date&31;
        unsigned hour=timeword>>11,minute=(timeword>>5)&63,second=2*(timeword&31);
        unsigned i,days=0,leap=year%4==0 && year!=2100;
        uint64_t seconds;
        if(!month || month>12 || !day || day>months[month-1]+(month==2 && leap) ||
           hour>=24 || minute>=60 || second>=60)return cli_file_error(s,result,0,87);
        for(i=1970;i<year;i++)days+=365+(i%4==0 && i!=2100);
        for(i=1;i<month;i++)days+=months[i-1]+(i==2 && leap);
        seconds=(uint64_t)(days+day-1)*86400+hour*3600+minute*60+second;
        putle(b,UINT64_C(116444736000000000)+seconds*10000000,8);
        if(!transfer(s,a[2],b,8,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetSystemInfo")){
        memset(b,0,48);b[0]=9;
        putle(b+4,SPage,4);putle(b+8,65536,8);
        putle(b+16,UINT64_C(0x7ffffffeffff),8);
        putle(b+24,s->cli->mt?3:1,8);putle(b+32,s->cli->mt?2:1,4);putle(b+36,8664,4);
        putle(b+40,65536,4);putle(b+44,6,2);
        if(!transfer(s,a[0],b,48,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetComputerNameExW")){
        unsigned i;
        char *host="ryzova";
        if((uint32_t)a[0]>7 || !transfer(s,a[2],b,4,CW_R))return CW_API;
        if(!a[1] || rd_u32(b)<7){
            *result=0;s->win.teb.last_error=234;
        }else{
            for(i=0;i<7;i++)putle(b+2*i,host[i],2);
            if(!transfer(s,a[1],b,14,CW_W))return CW_MEMORY;
        }
        putle(b,*result?6:7,4);
        if(!transfer(s,a[2],b,4,CW_W))return CW_MEMORY;
    }
    else if(!strcmp(f,"GetFullPathNameW")){
        unsigned i,j=3;
        unsigned char *out=s->cli->dst;
        if(!cli_string(s,a[0],name,sizeof name,1) || a[3])return CW_API;
        putle(out,0x005c003a0043ULL,8);
        i=!strncmp(name,"C:\\",3)?3:0;
        if(strcmp(name+i,"."))for(;name[i];i++){
            if(name[i]=='?' || name[i]==':' || (name[i]=='.' && name[i+1]=='.')){
                *result=0;s->win.teb.last_error=123;return CW_OK;
            }
            putle(out+2*j++,name[i]=='/'?'\\':(unsigned char)name[i],2);
        }
        putle(out+2*j,0,2);
        *result=j+1;
        if((uint32_t)a[1]>j){
            if(!transfer(s,a[2],out,2*(j+1),CW_W))return CW_MEMORY;
            *result=j;
        }
    }
    else if(!strcmp(f,"GetFileAttributesExW") || !strcmp(f,"GetFileAttributesW")){
        if(!cli_string(s,a[0],name,sizeof name,1))return CW_MEMORY;
        *result=!strcmp(f,"GetFileAttributesW")?UINT32_MAX:0;
        s->win.teb.last_error=2;
    }
    else if(!strcmp(f,"CreateFileW") || !strcmp(f,"FindFirstFileExW")){
        /* This profile grants only the three standard streams. */
        if(!cli_string(s,a[0],name,sizeof name,1))return CW_MEMORY;
        *result=UINT64_MAX;s->win.teb.last_error=5;
    }
    else if(!strcmp(f,"ReadFile")){
        uint64_t extra;
        unsigned n=(unsigned)a[2];
        int rc;
        if(!cli_args(s,&extra,1) || extra || a[0]!=SStdin)return CW_API;
        if(!transfer(s,a[3],NULL,4,CW_W))return CW_MEMORY;
        rc=cli_read(s,a[1],&n);
        if(rc)return rc;
        if(s->cli->pid && !n && (uint32_t)a[2]){
            *result=0;s->win.teb.last_error=109;
        }
        putle(b,n,4);
        if(!transfer(s,a[3],b,4,CW_W))return CW_MEMORY;
    }
    else return CW_UNIMPLEMENTED;
    return CW_OK;
}
