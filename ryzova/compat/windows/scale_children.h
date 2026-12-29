/* SPDX-License-Identifier: GPL-3.0-only */
/* Interpret one launcher-selected image in a fresh CPU, address space and
 * handle table per call. No guest string is passed to a host launcher. */
#define CliChannelBase UINT64_C(0x600000000)
#define CliProcessBase UINT64_C(0x600000100)
enum { CliChannels=8,CliRuns=4,CliChildFrames=512 };
typedef struct CliChannel CliChannel;
struct CliChannel {
    unsigned char *data;
    unsigned live,inherit,used,taken;
};
typedef struct CliRun CliRun;
struct CliRun {
    unsigned live,pid;
    uint32_t code;
};
struct CliChildren {
    int fd;
    uint64_t length;
    uint16_t alias[CW_PATH_LIMIT+1];
    CliInputs *inputs;
    CliChannel channels[CliChannels];
    CliRun runs[CliRuns];
    unsigned pipes,count,attempts,steps,received,out,err,waits;
};

static void
cli_release_children(CliChildren *g)
{
    unsigned i;
    if(!g)return;
    if(g->fd>=0)close(g->fd);
    for(i=0;i<g->pipes;i++)free(g->channels[i].data);
    cli_release_files(g->inputs);
    free(g);
}

static int
cli_allow_child(Scale *s,char *alias,char *program,CliGrant *files,unsigned count)
{
    CliChildren *g;
    unsigned n,need=(1U<<CW_GET_STD_HANDLE)|(1U<<CW_WRITE_FILE)|(1U<<CW_READ_FILE)|
        (1U<<CW_CLOSE_HANDLE)|(1U<<CW_EXIT_PROCESS)|(1U<<CW_GET_ENVIRONMENT_VARIABLE);
    if((s->masks[0]&need)!=need)return CW_API;
    s->cli->children=g=calloc(1,sizeof *g);
    if(!g)return CW_MEMORY;
    g->fd=-1;
    if(!cw_launch_text(alias,g->alias,CW_PATH_LIMIT+1))return CW_API;
    n=cli_env_len(g->alias);
    if(n<5 || !cw_wide_component(g->alias,n) || g->alias[n-4]!='.' ||
       cli_fold(g->alias[n-3])!='e' || cli_fold(g->alias[n-2])!='x' ||
       cli_fold(g->alias[n-1])!='e')return CW_API;
    if(count){
        int rc=cli_attach_files(s,files,count,".",NULL);
        if(rc)return rc;
        g->inputs=s->cli->files;
        s->cli->files=NULL;
        if(cli_lookup(g->inputs,g->alias)!=CliNodes)return CW_API;
    }
    g->fd=scaleopen(program,&g->length);
    return g->fd<3?CW_API:CW_OK;
}

/* Tokens are never recycled. The low bit selects the writer or thread. */
static int
cli_channel_token(uint64_t h)
{
    return h-CliChannelBase<2*CliChannels;
}

static CliChannel *
cli_channel(CliChildren *g,uint64_t h,unsigned writing)
{
    unsigned i;
    if(!cli_channel_token(h) || (h&1)!=writing)return NULL;
    i=(unsigned)(h-CliChannelBase)/2;
    if(i>=g->pipes || !(g->channels[i].live&(1U<<writing)))return NULL;
    return &g->channels[i];
}

static int
cli_create_channel(Scale *s,uint64_t *a,uint64_t *result)
{
    CliChildren *g=s->cli->children;
    CliChannel *p;
    unsigned char b[24];
    uint64_t h=CliChannelBase+2*g->pipes;
    unsigned flags=0;
    if(a[2]){
        if(!transfer(s,a[2],b,24,CW_R))return CW_MEMORY;
        if(rd_u32(b)!=24 || rd_u64(b+8))return cli_file_error(s,result,0,87);
        if(rd_u32(b+16))flags=3;
    }
    if((uint32_t)a[3]>CW_STDIN_LIMIT || overlaps(a[0],8,a[1],8))
        return cli_file_error(s,result,0,87);
    if(g->pipes==CliChannels)return cli_file_error(s,result,0,8);
    if(!transfer(s,a[0],NULL,8,CW_W) || !transfer(s,a[1],NULL,8,CW_W))return CW_MEMORY;
    p=&g->channels[g->pipes];
    p->data=malloc(CW_STDIN_LIMIT);
    if(!p->data)return CW_MEMORY;
    g->pipes++;
    p->live=3;
    p->inherit=flags;
    putle(b,h,8);putle(b+8,h+1,8);
    *result=1;
    return transfer(s,a[0],b,8,CW_W) && transfer(s,a[1],b+8,8,CW_W)?CW_OK:CW_MEMORY;
}

static int
cli_channel_io(Scale *s,uint64_t *a,uint64_t *result,unsigned writing)
{
    CliChannel *p=cli_channel(s->cli->children,a[0],writing);
    unsigned n=(uint32_t)a[2];
    uint64_t extra;
    if(!cli_args(s,&extra,1) || extra)return CW_API;
    if(!storecount(s,a[3],0))return CW_MEMORY;
    if(!p)return cli_file_error(s,result,0,6);
    if(writing){
        if(!(p->live&1))return cli_file_error(s,result,0,109);
        if(n>CW_STDIN_LIMIT-p->used)return cli_file_error(s,result,0,112);
        if(n && !transfer(s,a[1],p->data+p->used,n,CW_R))return CW_MEMORY;
        p->used+=n;
    }else{
        if(n && p->used==p->taken)return cli_file_error(s,result,0,p->live&2?232:109);
        if(n>p->used-p->taken)n=p->used-p->taken;
        if(n && !transfer(s,a[1],p->data+p->taken,n,CW_W))return CW_MEMORY;
        p->taken+=n;
    }
    *result=1;
    return storecount(s,a[3],n)?CW_OK:CW_MEMORY;
}

/* Only the immutable bytes from -child-input are borrowed. Rebind every
 * node to independent file metadata, cursors and a fresh virtual root. */
static int
cli_child_files(Cli *c,CliInputs *src)
{
    unsigned i;
    CliInputs *fs;
    if(!src)return CW_OK;
    c->files=fs=calloc(1,sizeof *fs);
    if(!fs)return CW_MEMORY;
    fs->workspace=1;
    fs->used=src->used;
    fs->count=src->count;
    fs->next_base=CliViewBase;
    memcpy(fs->nodes,src->nodes,src->used*sizeof *fs->nodes);
    for(i=0;i<src->count;i++){
        fs->sources[i]=src->sources[i];
        fs->nodes[fs->sources[i].node].file=&fs->sources[i];
    }
    return CW_OK;
}

static int
cli_child_env(Scale *s,CliEnvironment *env,uint64_t block)
{
    if(!block){
        env->count=s->cli->env.count;
        memcpy(env->vars,s->cli->env.vars,env->count*sizeof *env->vars);
    }else{
        uint16_t line[64+256];
        unsigned j,at=0;
        for(;;){
            CwEnvironment e;
            int found,rc=cli_env_text(s,env,block+at*2,line,64+256,1);
            if(rc)return rc;
            if(!line[0]){
                if(!at){
                    if(!transfer(s,block+2,(unsigned char *)line,2,CW_R))return CW_MEMORY;
                    if(line[0])return CW_API;
                }
                break;
            }
            for(j=0;line[j] && line[j]!='=';j++);
            if(!j || j>=64 || !line[j] || cli_env_len(line+j+1)>=256 ||
               env->count==CW_ENV_COUNT)return CW_API;
            memset(&e,0,sizeof e);
            memcpy(e.name,line,2*j);
            memcpy(e.value,line+j+1,2*cli_env_len(line+j+1));
            at+=cli_env_len(line)+1;
            j=cli_env_index(env,e.name,&found);
            if(found)return CW_API;
            cli_env_insert(env,j,&e);
        }
    }
    cli_env_pack(env);
    return CW_OK;
}

/* Match a basename or C:\basename. No PATH search, suffix inference,
 * shell expansion or directory lookup. */
static int
cli_child_name(Scale *s,Cli *c,uint64_t app,uint64_t command)
{
    uint16_t name[260],*p=name;
    uint16_t *alias=s->cli->children->alias;
    unsigned i,n;
    int rc;
    if(!app && !command)return CW_API;
    rc=cli_env_text(s,&c->env,command?command:app,c->command,CW_COMMAND_UNITS,1);
    if(rc)return rc;
    if(command && !transfer(s,command,NULL,2*(cli_env_len(c->command)+1),CW_W))return CW_MEMORY;
    if(app){
        rc=cli_env_text(s,&c->env,app,name,260,1);
        if(rc)return rc;
    }else{
        uint16_t *src=c->command;
        int quoted=src[0]=='"';
        if(quoted)src++;
        for(i=0;i<259 && src[i];i++){
            if(quoted?src[i]=='"':(src[i]==' ' || src[i]=='\t'))break;
            name[i]=src[i];
        }
        if(i==259 || (quoted && (src[i]!='"' || (src[i+1] && src[i+1]!=' ' && src[i+1]!='\t'))))
            return CW_API;
        name[i]=0;
    }
    if(cli_fold(p[0])=='c' && p[1]==':' && p[2]=='\\')p+=3;
    for(n=0;alias[n] && cli_fold(p[n])==cli_fold(alias[n]);n++);
    if(p[n] || alias[n])return CW_UNSUPPORTED;
    c->module[0]='C';c->module[1]=':';c->module[2]='\\';
    memcpy(c->module+3,alias,(n+1)*2);
    return CW_OK;
}

/* Run to completion. Sealed input cannot block. Commit both output streams
 * only after the child exits within the remaining shared step budget. */
static int
cli_start_child(Scale *s,uint64_t *a,uint64_t *result)
{
    CliChildren *g=s->cli->children;
    uint64_t x[6];
    unsigned char si[104],pi[24];
    unsigned i,id;
    CliChannel *p[3];
    CliRun *run;
    Scale *child;
    Cli *c;
    int rc;
    if(!g)return cli_file_error(s,result,0,5);
    if(!cli_args(s,x,6))return CW_ABI;
    if(++g->attempts>16)return CW_BOUNDS;
    if(g->count==CliRuns)return cli_file_error(s,result,0,8);
    if(a[2] || a[3] || !(uint32_t)x[0] || ((uint32_t)x[1]&~0x400U) ||
       (x[2] && !(x[1]&0x400)) || x[3])return cli_file_error(s,result,0,87);
    if(!transfer(s,x[4],si,sizeof si,CW_R) || !transfer(s,x[5],NULL,sizeof pi,CW_W))return CW_MEMORY;
    if(rd_u32(si)!=104 || rd_u32(si+60)!=0x100 || rd_u64(si+8) ||
       rd_u64(si+16) || rd_u64(si+24) || rd_u16(si+66) || rd_u64(si+72))
        return cli_file_error(s,result,0,87);
    for(i=0;i<3;i++){
        p[i]=cli_channel(g,rd_u64(si+80+8*i),i!=0);
        if(!p[i] || !(p[i]->inherit&(i?2:1)))return cli_file_error(s,result,0,6);
    }
    if(p[0]->live!=1 || p[1]->live!=3 || p[2]->live!=3 || p[1]==p[2])
        return cli_file_error(s,result,0,87);
    if(s->budget-s->machine.instructions<=1)return CW_BUDGET;
    id=2+2*g->count;
    child=calloc(1,sizeof *child);
    if(!child)return CW_MEMORY;
    child->swap=-1;
    child->fd=g->fd;
    child->budget=s->budget-s->machine.instructions-1;
    memcpy(child->masks,s->masks,sizeof child->masks);
    ryz_w17_table_init(&child->handles,id);
    child->cli=c=calloc(1,sizeof *c);
    if(!c){rc=CW_MEMORY;goto done;}
    c->pid=id;
    c->input=1;
    c->feed=p[0]->data+p[0]->taken;
    c->feed_bytes=p[0]->used-p[0]->taken;
    rc=cli_child_name(s,c,a[0],a[1]);
    if(!rc)rc=cli_child_env(s,&c->env,x[2]);
    if(rc){
        if(rc!=CW_MEMORY)rc=cli_file_error(s,result,0,rc==CW_UNSUPPORTED?2:87);
        goto done;
    }
    rc=scanscale(child->fd,g->length,0,0,1,&child->pe);
    if(!rc)rc=admit(child);
    if(rc){
        if(rc!=CW_MEMORY)rc=cli_file_error(s,result,0,193);
        goto done;
    }
    rc=cli_child_files(c,g->inputs);
    if(rc)goto done;
    rc=execute(child);
    s->machine.instructions+=child->machine.instructions;
    g->steps+=child->machine.instructions;
    if(rc)goto done;
    for(i=0;i<2;i++){
        if(child->written[i]>CW_STDIN_LIMIT-p[i+1]->used){rc=CW_BOUNDS;goto done;}
    }
    putle(pi,CliProcessBase+2*g->count,8);
    putle(pi+8,CliProcessBase+2*g->count+1,8);
    putle(pi+16,id,4);putle(pi+20,id+1,4);
    if(!transfer(s,x[5],pi,sizeof pi,CW_W)){rc=CW_MEMORY;goto done;}
    run=&g->runs[g->count++];
    run->live=3;
    run->pid=id;
    run->code=child->machine.exit_code;
    p[0]->taken+=c->received;
    for(i=0;i<2;i++){
        CliChannel *dst=p[i+1];
        memcpy(dst->data+dst->used,c->output[i],child->written[i]);
        dst->used+=child->written[i];
    }
    g->received+=c->received;
    g->out+=child->written[0];
    g->err+=child->written[1];
    *result=1;
done:
    child->fd=-1; /* the launcher retains the pinned descriptor */
    scale_release(child);
    return rc;
}

static int
cli_child_call(Scale *s,char *f,uint64_t *a,uint64_t *result)
{
    CliChildren *g=s->cli->children;
    unsigned thread=(unsigned)a[0]&1,bit=1U<<thread;
    uint64_t index=(a[0]-CliProcessBase)/2;
    int wait=!strcmp(f,"WaitForSingleObject");
    int process=!strcmp(f,"GetExitCodeProcess") || !strcmp(f,"GetProcessId");
    int tid=!strcmp(f,"GetThreadId");
    if(!strcmp(f,"CreateProcessW"))return cli_start_child(s,a,result);
    if(!g)return CW_UNIMPLEMENTED;
    *result=1;
    if(!strcmp(f,"CreatePipe"))return cli_create_channel(s,a,result);
    if(cli_channel_token(a[0])){
        CliChannel *p=cli_channel(g,a[0],thread);
        if(!strcmp(f,"ReadFile"))return cli_channel_io(s,a,result,0);
        if(!strcmp(f,"CloseHandle") || !strcmp(f,"SetHandleInformation") ||
           !strcmp(f,"GetHandleInformation") || !strcmp(f,"GetFileType")){
            if(!p)return cli_file_error(s,result,0,6);
            if(!strcmp(f,"CloseHandle"))p->live&=~bit;
            else if(!strcmp(f,"GetFileType"))*result=3;
            else if(!strcmp(f,"GetHandleInformation")){
                if(!storecount(s,a[1],(p->inherit&bit)!=0))return CW_MEMORY;
            }else{
                if((uint32_t)a[1]!=1 || (uint32_t)a[2]>1)return cli_file_error(s,result,0,87);
                p->inherit=(p->inherit&~bit)|((uint32_t)a[2]?bit:0);
            }
            return CW_OK;
        }
    }
    if(wait || process || tid || (index<CliRuns && !strcmp(f,"CloseHandle"))){
        CliRun *run;
        if(index>=g->count || !(g->runs[index].live&bit) || (process && thread) || (tid && !thread))
            return cli_file_error(s,result,wait?UINT32_MAX:0,6);
        run=&g->runs[index];
        if(wait){*result=0;g->waits++;}
        else if(!strcmp(f,"CloseHandle"))run->live&=~bit;
        else if(!strcmp(f,"GetExitCodeProcess")){
            if(!storecount(s,a[1],run->code))return CW_MEMORY;
        }else *result=run->pid+thread;
        return CW_OK;
    }
    if(!strcmp(f,"SetHandleInformation") || !strcmp(f,"GetHandleInformation") ||
       (!s->cli->files && !strcmp(f,"CloseHandle")))return cli_file_error(s,result,0,6);
    return CW_UNIMPLEMENTED;
}

static void
cli_child_report(CliChildren *g)
{
    unsigned i,live=0;
    if(!g)return;
    for(i=0;i<g->pipes+g->count;i++){
        unsigned bits=i<g->pipes?g->channels[i].live:g->runs[i-g->pipes].live;
        live+=(bits&1)+(bits>>1);
    }
#ifdef CW_PLAN9
    fprint(2,"CW_CHILD runs=%ud waits=%ud pipes=%ud live=%ud steps=%ud stdin=%ud stdout=%ud stderr=%ud\n",
#else
    fprintf(stderr,"CW_CHILD runs=%u waits=%u pipes=%u live=%u steps=%u stdin=%u stdout=%u stderr=%u\n",
#endif
        g->count,g->waits,g->pipes,live,g->steps,g->received,g->out,g->err);
}
