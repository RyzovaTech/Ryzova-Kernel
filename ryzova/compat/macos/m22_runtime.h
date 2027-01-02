/* SPDX-License-Identifier: GPL-3.0-only */
/* Private to m20_link.h. One instance per explicit --posix launch.
 * System imports are tokens, never addresses in the host's libc. */
#define M22_BASE (MAC21_SERVICE+8192)
enum {
    M22Args=32, M22ArgBytes=16384, M22Storage=M22ArgBytes+Mac8HeapBytes,
    M22Fds=16, M22Pipes=2, M22PipeSize=8192, M22Vectors=16,
    M22CallLimit=65536, M22WorkLimit=128*1024*1024, M22IOLimit=8*1024*1024,
    M22StringLimit=1024*1024
};
#include "m23_types.h"
#include "m24_types.h"
#include "m25_types.h"
#include "m26_types.h"
#include "m27_types.h"
#include "m28_types.h"
#include "m29_types.h"
#include "m30_types.h"
#include "m31_types.h"
#include "m32_channel.h"
typedef struct Mac22Opts Mac22Opts;
typedef struct Mac22Fd Mac22Fd;
typedef struct Mac22Pipe Mac22Pipe;
typedef struct Mac22 Mac22;
struct Mac22Opts {
    int enabled, input, argc, vfs, ipc, dispatch, foundation, graphics, text, animation, appkit, desktop;
    char *program, *image;
    char *alias, *path, **argv;
};
enum { M22Input=1, M22Output, M22Error, M22File, M22Reader, M22Writer, M23Local };
struct Mac22Fd {
    unsigned refs, kind, pipe, nonblock, access, append;
    Mac23Node *node;
    uint64_t offset;
};
struct Mac22Pipe {
    unsigned head, used, readers, writers;
    unsigned char data[M22PipeSize];
};
struct Mac22 {
    Mac22Opts options;
    Mac8Heap heap;
    Mac22Fd *fd[M22Fds], description[M22Fds];
    Mac22Pipe storage[M22Pipes], *pipes;
    Mac23World *world;
    Mac24 *ipc;
    Mac25 *dispatch;
    Mac26 *foundation;
    Mac27 *graphics;
    Mac28 *text;
    Mac29 *animation;
    unsigned ca_imports, quartz;
    Mac30 *ui;
    unsigned ui_imports, appkit;
    Mac31 *desktop;
    uint64_t ws_imports;
    uint64_t text_imports[2];
    uint64_t graphics_imports[2];
    unsigned image_imports;
    uint64_t framework_imports[2];
    Mac23Node *cwd;
    Mac23Task *task;
    Mac23Stream streams[M23Streams];
    unsigned mask, pid, cpu;
    int file;
    uint64_t length, base, area, imports[4];
    unsigned cloexec, calls, work, input, output, moved, opens, allocations, peak, errors;
    unsigned char buf[PgSize], other[PgSize];
};
static const char *m22_fds[]={
    "_read", "_write", "_pread", "_readv", "_writev", "_open", "_close",
    "_dup", "_dup2", "_pipe", "_lseek", "_isatty", "_poll", "_select",
    "_select$1050", "_select$DARWIN_EXTSN", "_fcntl", "_puts"
};
static const char *m22_names[]={
    "___error",
    "_malloc", "_calloc", "_realloc", "_free", "_malloc_size",
    "_memcpy", "_memmove", "_memset", "_memcmp", "_memchr", "_bzero",
    "___bzero", "_bcopy", "___memcpy_chk", "___memmove_chk", "___memset_chk",
    "_strlen", "_strnlen", "_strcmp", "_strncmp", "_strchr", "_strrchr",
    "_strdup", "_strlcpy", "_getenv", "__NSGetArgc", "__NSGetArgv",
    "__NSGetEnviron", "_getprogname", "_getpagesize", "_exit", "__exit"
};
#define M22_FDS (sizeof m22_fds/sizeof m22_fds[0])
#define M22_COUNT (M22_FDS+sizeof m22_names/sizeof m22_names[0])
#define M23_COUNT (M22_COUNT+sizeof m23_names/sizeof m23_names[0])

#define M24_COUNT (M23_COUNT+sizeof m24_names/sizeof m24_names[0])

#define M25_COUNT (M24_COUNT+sizeof m25_names/sizeof m25_names[0])

static const char *
m22_name(unsigned i)
{
    if(i>=M24_COUNT)return m25_names[i-M24_COUNT];
    if(i>=M23_COUNT)return m24_names[i-M23_COUNT];
    if(i>=M22_COUNT)return m23_names[i-M22_COUNT];
    return i<M22_FDS?m22_fds[i]:m22_names[i-M22_FDS];
}

static uint64_t
m22_bind(Mac22 *p,const char *name)
{
    unsigned i;
    unsigned limit=p->options.dispatch?M25_COUNT:p->options.ipc?M24_COUNT:p->options.vfs?M23_COUNT:M22_COUNT;
    if(p->options.dispatch){
        for(i=0;i<sizeof m25_globals/sizeof m25_globals[0];i++)
            if(!strcmp(name,m25_globals[i]))return M25Global+16*i;
    }
    if(p->options.ipc){
        for(i=0;i<sizeof m24_globals/sizeof m24_globals[0];i++)
            if(!strcmp(name,m24_globals[i]))return M24Global+16*i;
    }
    for(i=0;i<limit && i<256;i++){
        if(strcmp(name,m22_name(i)))continue;
        p->imports[i/64]|=UINT64_C(1)<<(i%64);
        return M22_BASE+16*i;
    }
    return 0;
}

static int
m22_parse(Mac22Opts *o,int *count,char ***args,int inspect)
{
    char **v=*args;
    int i=2,n=*count,j;
    unsigned k;
    o->enabled=1;
    if(i<n && !strcmp(v[i],"--vfs")){
        o->vfs=1;i++;
        if(i<n && !strcmp(v[i],"--ipc")){o->ipc=1;i++;}
        if(o->ipc && i<n && !strcmp(v[i],"--dispatch")){o->dispatch=1;i++;}
        if(o->dispatch && i<n && !strcmp(v[i],"--foundation")){o->foundation=1;i++;}
        if(o->foundation && i<n && !strcmp(v[i],"--graphics")){o->graphics=1;i++;}
        if(o->graphics && i<n && !strcmp(v[i],"--text")){o->text=1;i++;}
        if(o->text && i<n && !strcmp(v[i],"--animation")){o->animation=1;i++;}
        if(o->animation && i<n && !strcmp(v[i],"--appkit")){o->appkit=1;i++;}
        if(o->appkit && i<n && !strcmp(v[i],"--desktop")){o->desktop=1;i++;}
        if(i<n && !strcmp(v[i],"--child")){
            if(i+3>=n || !*v[i+1] || !*v[i+2] || strlen(v[i+1])>255 ||
               strchr(v[i+1],'/') || !strcmp(v[i+1],".") || !strcmp(v[i+1],".."))return 0;
            o->program=v[i+1];o->image=v[i+2];i+=3;
        }
    }
    if(i<n && !strcmp(v[i],"--stdin")){o->input=1;i++;}
    if(i<n && !strcmp(v[i],"--read-only")){
        if(i+3>=n)return 0;
        o->alias=v[i+1];
        o->path=v[i+2];
        i+=3;
        if(!*o->path || !*o->alias || !strcmp(o->alias,".") || !strcmp(o->alias,".."))return 0;
        for(k=0;o->alias[k];k++)
            if(k>=255 || o->alias[k]<' ' || o->alias[k]>'~' || o->alias[k]=='/')return 0;
    }
    for(j=i;j<n && strcmp(v[j],"--");j++)
        ;
    if(j==i || !*v[j-1] || (j<n && (j+1==n || !*v[j+1] || n-j-1>M22Args)))return 0;
    if(j<n){
        o->argc=n-j-1;
        o->argv=v+j+1;
    }else if(!inspect)return 0;
    /* Keep the parser's dummy argv[0] and strip only profile options. */
    *count=j-i+1;
    *args=v+i-1;
    return 1;
}

static int
m22_span(M20Graph *g,uint64_t at,uint64_t n,unsigned rights)
{
    return !n || (n<=M22WorkLimit && pg_range(g->space,at,(size_t)n,rights)!=NULL);
}

static int
m22_copy(M20Graph *g,uint64_t at,unsigned char *data,unsigned n,unsigned rights)
{
    Mac22 *p=g->posix;
    if(!n)return 1;
    if(n>M22WorkLimit-p->work){g->error="posix-budget";return 0;}
    p->work+=n;
    if(pg_transfer(g->space,at,data,n,rights))return 1;
    if(!g->error)g->error="memory";
    return 0;
}

static int
m22_store(M20Graph *g,uint64_t at,uint64_t value,unsigned width)
{
    unsigned i;
    unsigned char bytes[8];
    for(i=0;i<width;i++)bytes[i]=(unsigned char)(value>>(8*i));
    return m22_copy(g,at,bytes,width,PgW);
}

static int
m22_errno(M20Graph *g,Mac21Word *result,uint64_t value,unsigned error)
{
    g->posix->errors++;
    *result=value;
    return m22_store(g,g->posix->base,error,4);
}

#include "m22_memory.h"
#include "m22_fd.h"
#include "m23_process.h"
#include "m24_runtime.h"
#include "m25_dispatch.h"
#include "m27_runtime.h"
#include "m26_runtime.h"
#include "m28_runtime.h"
#include "m29_runtime.h"
#include "m36_imageio.h"
#include "m30_runtime.h"
#include "m32_client.h"
#include "m31_runtime.h"

/* The first page stores errno, argc, pointers and the two null-terminated
 * vectors. The next three pages store the strings. No host environment
 * or executable path enters the process. */
static int
m22_start(M20Graph *g,PgSegment *heap)
{
    Mac22 *p=g->posix;
    Mac22Opts *o=&p->options;
    Mac21IO *io=&g->io;
    PgSpace *s=g->space;
    uint64_t next;
    unsigned i,k,n,used=0;
    int j;
    char *arg;
    unsigned bytes=M22Storage+(o->vfs?M23DirBytes:0)+(o->ipc?M24Storage:0)+(o->dispatch?M25Storage:0)+
                   (o->foundation?M26Storage:0)+(o->graphics?M27Storage:0);
    p->pipes=p->storage;
    p->cpu=g->page;
    if(s->ceiling-s->brk<bytes){g->error="posix-space";return 0;}
    if(!p->task && o->path && !m22_grant(p)){g->error="posix-grant";return 0;}
    p->base=s->brk;
    p->area=p->base+M22ArgBytes;
    heap->memory_bytes+=bytes;
    heap->map_end=s->brk=p->base+bytes;
    io->argc=o->argc;
    io->argv=p->base+64;
    io->envp=io->argv+(io->argc+1)*8;
    if(!m22_store(g,p->base+4,io->argc,4) ||
       !m22_store(g,p->base+8,io->argv,8) ||
       !m22_store(g,p->base+16,io->envp,8))return 0;
    for(j=0;j<o->argc;j++){
        arg=o->argv[j];
        next=p->base+PgSize+used;
        n=strlen(arg)+1;
        if(n>M22ArgBytes-PgSize-used){g->error="posix-argv";return 0;}
        if(!m22_store(g,io->argv+8*j,next,8))return 0;
        if(!j){
            k=0;
            for(i=0;i<n;i++)if(arg[i]=='/')k=i+1;
            if(!m22_store(g,p->base+24,next+k,8))return 0;
        }
        used+=n;
        while(n){
            k=n>PgSize?PgSize:n;
            if(!m22_copy(g,next,(unsigned char *)arg,k,PgW))return 0;
            n-=k;arg+=k;next+=k;
        }
    }
    if(!p->task)for(i=0;i<3;i++)m22_attach(p,i,M22Input+i,0);
    if(o->vfs && !m23_start(p)){g->error="vfs-start";return 0;}
    if(o->ipc && !m24_start(g)){g->error="ipc-start";return 0;}
    if(o->dispatch && !m25_start(g)){g->error="dispatch-start";return 0;}
    if(o->foundation && !m26_start(g)){g->error="foundation-start";return 0;}
    if(o->graphics && !m27_start(g)){g->error="graphics-start";return 0;}
    if(o->text && !m28_start(g)){g->error="text-start";return 0;}
    if(o->animation && !m29_start(g)){g->error="animation-start";return 0;}
    if(o->appkit && !m30_start(g)){g->error="appkit-start";return 0;}
    if(o->desktop && !m31_start(g)){g->error="desktop-start";return 0;}
    return 1;
}

static int
m22_call(M20Graph *g,Mac21Word pc,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    const char *name;
    unsigned i;
    unsigned char ptr[8];
    if(pc%16 || pc-M22_BASE>=M25_COUNT*16)return 0;
    i=(unsigned)((pc-M22_BASE)/16);
    if(i>=256 || !(p->imports[i/64]&(UINT64_C(1)<<(i%64))))return 0;
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    p->calls++;
    name=m22_name(i);
    *r=0;
    if(i>=M24_COUNT){
        int action=p->dispatch?m25_service(g,name,a,r):0;
        if(!action && !g->error)g->error="dispatch-service";
        return g->error?0:action;
    }
    if(i>=M23_COUNT){
        if(!p->ipc || !m24_service(g,name,a,r)){
            if(!g->error)g->error="ipc-service";
            return 0;
        }
    }else if(i>=M22_COUNT){
        if(!p->world || !m23_service(g,name,a,r)){
            if(!g->error)g->error="vfs-service";
            return 0;
        }
    }else if(!strcmp(name,"___error"))*r=p->base;
    else if(!strcmp(name,"__NSGetArgc"))*r=p->base+4;
    else if(!strcmp(name,"__NSGetArgv"))*r=p->base+8;
    else if(!strcmp(name,"__NSGetEnviron"))*r=p->base+16;
    else if(!strcmp(name,"_getprogname")){
        if(!m22_copy(g,p->base+24,ptr,8,PgR))return 0;
        *r=dm64(ptr);
    }else if(!strcmp(name,"_getpagesize"))*r=g->page;
    else if(!strcmp(name,"_getenv"))*r=0;
    else if(!strcmp(name,"_exit") || !strcmp(name,"__exit")){
        *r=a[0]&255;
        return Mac22Exit;
    }else if(!(i<M22_FDS?
               m22_fd(g,name,a,r):m22_memory(g,name,a,r))){
        if(!g->error)g->error="posix-service";
        return 0;
    }
    return g->error?0:Mac21Return;
}

static void
m22_finish(Mac22 *p)
{
    unsigned i;
    for(i=0;i<M22Fds;i++)if(p->fd[i])m22_close(p,i);
    if(p->desktop)m31_finish(p);
    if(p->ui)m30_finish(p);
    if(p->animation)m29_finish(p);
    if(p->text)m28_finish(p);
    if(p->graphics){i36_finish(p);m27_finish(p);}
    if(p->foundation)m26_finish(p);
    if(p->dispatch)m25_finish(p);
    if(p->ipc)m24_finish(p);
    if(p->world)m23_finish(p);
    if(p->task){free(p);return;}
    if(p->file>=0)close(p->file);
#ifdef CW_PLAN9
    fprint(2,"M22_POSIX services=%ud work=%ud input=%ud output=%ud pipe_bytes=%ud opens=%ud allocs=%ud peak_blocks=%ud live_blocks=%ud errors=%ud\n",
#else
    fprintf(stderr,"M22_POSIX services=%u work=%u input=%u output=%u pipe_bytes=%u opens=%u allocs=%u peak_blocks=%u live_blocks=%u errors=%u\n",
#endif
            p->calls,p->work,p->input,p->output,p->moved,p->opens,p->allocations,p->peak,p->heap.count,p->errors);
    free(p);
}
