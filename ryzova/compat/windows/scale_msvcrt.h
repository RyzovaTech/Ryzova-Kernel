/* SPDX-License-Identifier: GPL-3.0-only */
/* The legacy x64 CRT exports writable variables as well as functions.
 * Its guest FILE objects are opaque identities, never host stdio pointers. */
static uint64_t
cli_crt_data(ScaleSlot *slot)
{
    char *f=slot->name;
    if(strcmp(slot->module,"msvcrt.dll"))return 0;
    if(!strcmp(f,"_fmode"))return CliCrtBase;
    if(!strcmp(f,"_commode"))return CliCrtBase+4;
    if(!strcmp(f,"__initenv"))return CliCrtBase+8;
    if(!strcmp(f,"_iob"))return CliCrtBase+CliCrtIO;
    return 0;
}

static int
cli_crt_args(Scale *s,uint64_t *a)
{
    CliCrt *c=&s->cli->crt;
    CliEnvironment *env=&s->cli->env;
    unsigned char *args=c->data+CliCrtArg,*vars=c->data+CliCrtEnv;
    unsigned char *wide=s->cli->src;
    unsigned i,n,pos,off;
    uint64_t argbase=CliCrtBase+CliCrtArg,envbase=CliCrtBase+CliCrtEnv;
    unsigned char word[8];
    if((unsigned)a[3])return CW_API;
    if(!c->argc){
        if(cw_crt_arguments(s->cli->command,0,1,0,wide,&c->argc))return CW_CRT;
        memset(args,0,CliCrtSize-CliCrtArg);
        pos=1032;
        for(i=0;i<c->argc;i++){
            off=(unsigned)rd_u64(wide+i*8);
            n=0;
            while(off+2*n<4096 && rd_u16(wide+off+2*n))n++;
            if(off+2*n>=4096 || 3*n+1>CliCrtEnv-CliCrtArg-pos)return CW_BOUNDS;
            putle(args+8*i,argbase+pos,8);
            n=cw_encode_wide(wide+off,n+1,args+pos,1);
            if(!n)return CW_CRT;
            pos+=n;
        }
        pos=(CW_ENV_COUNT+1)*8;
        off=0;
        for(i=0;i<env->count;i++){
            unsigned len=cli_env_len(env->block+off)+1;
            putle(vars+8*i,envbase+pos,8);
            if(3*len>CliCrtSize-CliCrtEnv-pos)return CW_BOUNDS;
            n=cw_encode_wide((unsigned char *)(env->block+off),len,vars+pos,1);
            if(!n)return CW_CRT;
            pos+=n;
            off+=len;
        }
    }
    if(!storecount(s,a[0],c->argc))return CW_MEMORY;
    putle(word,argbase,8);
    if(!transfer(s,a[1],word,8,CW_W))return CW_MEMORY;
    putle(word,envbase,8);
    return transfer(s,a[2],word,8,CW_W)?CW_OK:CW_MEMORY;
}

/* Call initializers and exit handlers as normal guest code. Each callback
 * has shadow space, a checked return stack and the process instruction limit. */
static int
cli_crt_next(Scale *s,int returning)
{
    CliCrt *c=&s->cli->crt;
    CwMachine *m=&s->machine;
    unsigned char b[8];
    uint64_t target=0;
    if(!c->active || c->active!=s->cli->current+1 ||
       (returning && m->r[4]!=c->sp-40))return CW_ABI;
    if(c->exiting){
        if(c->registered)target=c->onexit[--c->registered];
    }else while(!target && c->next<c->end){
        if(c->work>CliReadLimit-8)return CW_BOUNDS;
        c->work+=8;
        if(!transfer(s,c->next,b,8,CW_R))return CW_MEMORY;
        c->next+=8;
        target=rd_u64(b);
    }
    if(target){
        if(!transfer(s,target,NULL,1,CW_X))return CW_MEMORY;
        putle(b,CW_CRT_RETURN,8);
        if(c->sp<m->stack_base+2*SPage+48 || !transfer(s,c->sp-48,b,8,CW_W))return CW_MEMORY;
        c->callbacks++;
        m->r[4]=c->sp-48;
        m->ip=target;
    }else{
        c->active=0;
        if(c->exiting){
            m->exited=1;m->exit_kind=1;m->exit_code=c->code;
        }else{
            m->r[0]=0;m->r[4]=c->sp+8;m->ip=c->ret;
            if(c->ret>=CW_TLS_RETURN)return cw_bootstrap_return(m,c->ret,c->sp);
        }
    }
    return CW_OK;
}

static int
cli_crt_begin(Scale *s,uint64_t *a,int exiting)
{
    CliCrt *c=&s->cli->crt;
    unsigned char b[8];
    int rc;
    if(c->active)return CW_CRT;
    if(!exiting && (((a[0]|a[1])&7) || a[1]-a[0]>4096))return CW_API;
    c->active=s->cli->current+1;
    c->sp=s->machine.r[4];
    c->exiting=exiting;
    c->code=(unsigned)a[0];
    c->next=a[0];c->end=a[1];
    if(!transfer(s,c->sp,b,8,CW_R))return CW_MEMORY;
    c->ret=rd_u64(b);
    rc=cli_crt_next(s,0);
    return rc?rc:CW_CRT_PENDING;
}

static int
cli_crt_memory(Scale *s,char *f,uint64_t *a,uint64_t *result)
{
    unsigned n,done=0;
    unsigned char *buf=s->cli->src;
    int compare=!strcmp(f,"memcmp"),fill=!strcmp(f,"memset");
    int reverse=!compare && !fill && a[0]>a[1] && a[0]-a[1]<a[2];
    if(a[2]>CliLimit || a[2]>CliReadLimit-s->cli->crt.work)return CW_BOUNDS;
    n=(unsigned)a[2];s->cli->crt.work+=n;
    *result=compare?0:a[0];
    while(done<n){
        unsigned take=n-done,off;
        if(take>sizeof s->cli->src)take=sizeof s->cli->src;
        off=reverse?n-done-take:done;
        if(fill)memset(buf,(unsigned char)a[1],take);
        else if(a[1]+off<a[1] || !transfer(s,a[1]+off,buf,take,CW_R))return CW_MEMORY;
        if(a[0]+off<a[0])return CW_MEMORY;
        if(compare){
            int d;
            if(!transfer(s,a[0]+off,s->cli->dst,take,CW_R))return CW_MEMORY;
            d=memcmp(s->cli->dst,buf,take);
            if(d){*result=d<0?UINT32_MAX:1;break;}
        }else if(!transfer(s,a[0]+off,buf,take,CW_W))return CW_MEMORY;
        done+=take;
    }
    return CW_OK;
}

static int
cli_msvcrt(Scale *s,char *f,uint64_t *a,uint64_t *result)
{
    CliCrt *c=&s->cli->crt;
    *result=0;
    if(s->cli->mt && !strcmp(f,"_beginthreadex"))return cli_create_thread(s,a,result);
    if(!strcmp(f,"_isatty"))return CW_OK;
    if(!strcmp(f,"_get_osfhandle")){
        unsigned fd=(unsigned)a[0];
        *result=fd>2?UINT64_MAX:SStdin+fd;
        if(fd && fd<=2 && s->cli->redirected[fd-1])*result=s->cli->redirected[fd-1];
        return CW_OK;
    }
    if(!strcmp(f,"fflush")){
        uint64_t base=CliCrtBase+CliCrtIO;
        if(a[0] && a[0]!=base+48 && a[0]!=base+96)return CW_API;
        return CW_OK;
    }
    if(!strcmp(f,"fputc") || !strcmp(f,"fputs")){
        uint64_t base=CliCrtBase+CliCrtIO;
        unsigned fd=a[1]==base+48?0:1,i;
        unsigned char ch;
        if(a[1]!=base+48*(fd+1) || s->cli->redirected[fd] ||
           !(s->masks[0]&(1U<<CW_WRITE_FILE)))return CW_API;
        for(i=0;i<CliOutput;i++){
            if(f[4]=='c')ch=(unsigned char)a[0];
            else{
                if(!transfer(s,a[0]+i,&ch,1,CW_R))return CW_MEMORY;
                if(!ch)return CW_OK;
            }
            if(s->written[fd]>=CliOutput-(ch=='\n'))return CW_BOUNDS;
            if(ch=='\n')s->cli->output[fd][s->written[fd]++]='\r';
            s->cli->output[fd][s->written[fd]++]=ch;
            if(f[4]=='c'){*result=ch;return CW_OK;}
        }
        return CW_BOUNDS;
    }
    if(!strcmp(f,"__set_app_type"))return (unsigned)a[0]==1?CW_OK:CW_API;
    if(!strcmp(f,"__getmainargs"))return cli_crt_args(s,a);
    if(!strcmp(f,"_initterm"))return cli_crt_begin(s,a,0);
    if(!strcmp(f,"_onexit")){
        if(!transfer(s,a[0],NULL,1,CW_X))return CW_MEMORY;
        if(c->registered==CliExitSlots)return CW_BOUNDS;
        c->onexit[c->registered++]=*result=a[0];
        return CW_OK;
    }
    if(!strcmp(f,"exit") || !strcmp(f,"_exit")){
        if(!(s->masks[0]&(1U<<CW_EXIT_PROCESS)))return CW_API;
        if(f[0]=='e')return cli_crt_begin(s,a,1);
        s->machine.exit_code=(unsigned)a[0];s->machine.exited=s->machine.exit_kind=1;
        return CW_OK;
    }
    if(!strcmp(f,"malloc") || !strcmp(f,"realloc") || !strcmp(f,"free")){
        uint64_t x[4];
        x[0]=CliHeapID;x[1]=0;x[2]=a[0];x[3]=a[1];
        if(f[0]=='m' || (f[0]=='r' && !a[0])){
            if(f[0]=='r')x[2]=a[1];
            return cli_heap(s,"HeapAlloc",x,result);
        }
        if(!a[0])return CW_OK;
        return cli_heap(s,f[0]=='f' || !a[1]?"HeapFree":"HeapReAlloc",x,result);
    }
    if(!strcmp(f,"memcpy") || !strcmp(f,"memmove") || !strcmp(f,"memset") || !strcmp(f,"memcmp"))
        return cli_crt_memory(s,f,a,result);
    if(!strcmp(f,"strlen") || !strcmp(f,"strcmp") || !strcmp(f,"wcscmp")){
        unsigned i,width=f[0]=='w'?2:1;
        for(i=0;i<65536;i+=width){
            unsigned char b[2];
            unsigned x,y=0;
            if(c->work>CliReadLimit-4)return CW_BOUNDS;
            c->work+=4;
            if(!transfer(s,a[0]+i,b,width,CW_R))return CW_MEMORY;
            x=width==1?b[0]:rd_u16(b);
            if(f[3]!='l'){
                if(!transfer(s,a[1]+i,b,width,CW_R))return CW_MEMORY;
                y=width==1?b[0]:rd_u16(b);
                if(x!=y){*result=x<y?UINT32_MAX:1;return CW_OK;}
            }
            if(!x){*result=f[3]=='l'?i:0;return CW_OK;}
        }
        return CW_BOUNDS;
    }
    return CW_UNIMPLEMENTED;
}
