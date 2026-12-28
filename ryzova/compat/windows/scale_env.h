/* SPDX-License-Identifier: GPL-3.0-only */
/* The paged CLI owns its entire environment. No lookup reaches the host.
 * The process parameters point at a live, read-only UTF-16 block. Each
 * enumeration gets a separate snapshot with its own retired address. */
#define CliEnvBase (CliBase+3*SPage)
enum {
    CliEnvCopies=8, CliEnvStride=65536, CliEnvCalls=4096,
    CliEnvUnits=CW_ENV_COUNT*(64+256)+2, CliEnvExpanded=4096
};
typedef struct CliEnvCopy CliEnvCopy;
struct CliEnvCopy {
    unsigned char *data;
    uint64_t base;
    unsigned bytes,wide;
};
typedef struct CliEnvironment CliEnvironment;
struct CliEnvironment {
    CwEnvironment vars[CW_ENV_COUNT];
    uint16_t block[CliEnvUnits],input[CW_COMMAND_UNITS],expanded[CliEnvExpanded];
    unsigned char encoded[3*CliEnvUnits];
    CliEnvCopy copies[CliEnvCopies];
    unsigned count,units,calls,changes,queries,expands,serial,live,bytes;
};

static unsigned
cli_env_len(const uint16_t *s)
{
    unsigned i;
    for(i=0;s[i];i++)
        ;
    return i;
}

static unsigned
cli_env_fold(unsigned c)
{
    return c>='a' && c<='z'?c-'a'+'A':c;
}

/* Return the equal entry or the insertion point in ordinal name order. */
static unsigned
cli_env_index(CliEnvironment *env,const uint16_t *name,int *found)
{
    unsigned i,j;
    *found=0;
    for(i=0;i<env->count;i++){
        const uint16_t *key=env->vars[i].name;
        for(j=0;key[j] && cli_env_fold(key[j])==cli_env_fold(name[j]);j++)
            ;
        if(cli_env_fold(key[j])<cli_env_fold(name[j]))continue;
        *found=!key[j] && !name[j];
        break;
    }
    return i;
}

static int
cli_env_name(const uint16_t *name)
{
    unsigned i;
    for(i=0;name[i];i++)if(name[i]=='=')return 0;
    return i!=0;
}

static void
cli_env_insert(CliEnvironment *env,unsigned i,CwEnvironment *entry)
{
    if(i<env->count)
        memmove(&env->vars[i+1],&env->vars[i],(env->count-i)*sizeof *entry);
    env->vars[i]=*entry;
    env->count++;
}

static int
cli_env_add(CliEnvironment *env,const char *name,const char *value)
{
    CwEnvironment entry;
    int found;
    unsigned i;
    memset(&entry,0,sizeof entry);
    if(env->count>=CW_ENV_COUNT || !cw_launch_text(name,entry.name,64) ||
       !cli_env_name(entry.name) || !cw_launch_text(value,entry.value,256))return 0;
    i=cli_env_index(env,entry.name,&found);
    if(found)return 0;
    cli_env_insert(env,i,&entry);
    return 1;
}

static void
cli_env_pack(CliEnvironment *env)
{
    unsigned i,j,n=0;
    for(i=0;i<env->count;i++){
        CwEnvironment *v=&env->vars[i];
        for(j=0;v->name[j];j++)env->block[n++]=v->name[j];
        env->block[n++]='=';
        for(j=0;v->value[j];j++)env->block[n++]=v->value[j];
        env->block[n++]=0;
    }
    if(!n)env->block[n++]=0;
    env->block[n++]=0;
    env->units=n;
}

static int
cli_env_read(CliEnvironment *env,uint64_t at,unsigned char *buf,size_t n)
{
    unsigned i;
    uint64_t offset=at-CliEnvBase;
    unsigned bytes=2*env->units;
    unsigned char *src=(unsigned char *)env->block;
    if(offset>=bytes){
        for(i=0;i<CliEnvCopies;i++){
            CliEnvCopy *v=&env->copies[i];
            if(!v->data || at-v->base>=v->bytes)continue;
            offset=at-v->base;
            bytes=v->bytes;
            src=v->data;
            break;
        }
        if(i==CliEnvCopies)return 0;
    }
    if(n>bytes-offset)return 0;
    if(buf)memcpy(buf,src+(unsigned)offset,n);
    return 1;
}

static int
cli_env_error(Scale *s,uint64_t *result,unsigned error)
{
    s->win.teb.last_error=error;
    *result=0;
    return CW_OK;
}

/* Read a complete string across guest memory regions before committing any
 * change. The A functions use the paged CLI's UTF-8 code page. */
static int
cli_env_text(Scale *s,CliEnvironment *env,uint64_t at,uint16_t *out,unsigned cap,int wide)
{
    unsigned i;
    if(!at)return CW_MEMORY;
    if(wide){
        for(i=0;i<cap;i++){
            if(!transfer(s,at+2*i,(unsigned char *)&out[i],2,CW_R))return CW_MEMORY;
            if(!out[i])
                return cw_encode_wide((unsigned char *)out,i+1,NULL,1)?CW_OK:CW_API;
        }
    }else{
        for(i=0;i<3*cap;i++){
            if(!transfer(s,at+i,env->encoded+i,1,CW_R))return CW_MEMORY;
            if(!env->encoded[i])
                return cw_launch_text((char *)env->encoded,out,cap)?CW_OK:CW_API;
        }
    }
    return CW_API;
}

/* Expand only source tokens. A percent sign introduced by a replacement
 * stays literal, as do unknown variables and an unmatched trailing token. */
static unsigned
cli_env_expand(CliEnvironment *env)
{
    uint16_t *p=env->input,*out=env->expanded;
    unsigned i=0,n=0;
    while(p[i]){
        unsigned end=i+1,len=1;
        uint16_t *src=p+i;
        if(p[i]=='%'){
            int found;
            unsigned index;
            while(p[end] && p[end]!='%')end++;
            if(p[end]){
                p[end]=0;
                index=cli_env_index(env,p+i+1,&found);
                p[end++]='%';
                if(found){
                    src=env->vars[index].value;
                    len=cli_env_len(src);
                }else len=end-i;
            }else len=end-i;
        }
        if(len>CliEnvExpanded-1-n)return 0;
        memcpy(out+n,src,2*len);
        n+=len;
        i=end;
    }
    out[n]=0;
    return n+1;
}

static int
cli_env_change(Scale *s,CliEnvironment *env,uint64_t *a,uint64_t *result,
               CwEnvironment *entry,unsigned i,int found,int wide)
{
    int rc;
    if(!a[1]){
        if(!found)return cli_env_error(s,result,203);
        env->count--;
        if(i<env->count)
            memmove(&env->vars[i],&env->vars[i+1],(env->count-i)*sizeof *entry);
        memset(&env->vars[env->count],0,sizeof *entry);
    }else{
        rc=cli_env_text(s,env,a[1],entry->value,256,wide);
        if(rc==CW_MEMORY)return rc;
        if(rc)return cli_env_error(s,result,87);
        if(found)env->vars[i]=*entry;
        else{
            if(env->count==CW_ENV_COUNT)return cli_env_error(s,result,8);
            cli_env_insert(env,i,entry);
        }
    }
    cli_env_pack(env);
    env->changes++;
    *result=1;
    return CW_OK;
}

static int
cli_env_call(Scale *s,CliEnvironment *env,char *f,uint64_t *a,uint64_t *result)
{
    CwEnvironment entry;
    int found,rc,wide=f[strlen(f)-1]=='W';
    unsigned i,units,bytes,needed;
    unsigned char *src;
    int list=!strcmp(f,"GetEnvironmentStringsW") || !strcmp(f,"GetEnvironmentStringsA") ||
             !strcmp(f,"GetEnvironmentStrings");
    int expand=!strcmp(f,"ExpandEnvironmentStringsW") || !strcmp(f,"ExpandEnvironmentStringsA");
    int change=!strcmp(f,"SetEnvironmentVariableW") || !strcmp(f,"SetEnvironmentVariableA");
    int release=!strcmp(f,"FreeEnvironmentStringsW") || !strcmp(f,"FreeEnvironmentStringsA");
    if(!list && !expand && !change && !release && strcmp(f,"GetEnvironmentVariableW") &&
       strcmp(f,"GetEnvironmentVariableA"))return CW_UNIMPLEMENTED;
    if(!(s->masks[0]&(1U<<CW_GET_ENVIRONMENT_VARIABLE)))return CW_API;
    if(++env->calls>CliEnvCalls)return CW_BOUNDS;
    if(release){
        for(i=0;i<CliEnvCopies;i++){
            CliEnvCopy *v=&env->copies[i];
            if(v->data && v->base==a[0] && v->wide==(unsigned)wide){
                free(v->data);
                v->data=NULL;
                env->live--;
                *result=1;
                return CW_OK;
            }
        }
        return cli_env_error(s,result,87);
    }
    if(list){
        src=(unsigned char *)env->block;
        units=env->units;
    }else if(expand){
        env->expands++;
        rc=cli_env_text(s,env,a[0],env->input,CW_COMMAND_UNITS,wide);
        if(rc==CW_MEMORY)return rc;
        if(rc)return cli_env_error(s,result,87);
        units=cli_env_expand(env);
        if(!units)return cli_env_error(s,result,122);
        src=(unsigned char *)env->expanded;
    }else{
        memset(&entry,0,sizeof entry);
        rc=cli_env_text(s,env,a[0],entry.name,64,wide);
        if(rc==CW_MEMORY)return rc;
        if(rc || !cli_env_name(entry.name))return cli_env_error(s,result,87);
        i=cli_env_index(env,entry.name,&found);
        if(change)return cli_env_change(s,env,a,result,&entry,i,found,wide);
        env->queries++;
        if(!found)return cli_env_error(s,result,203);
        units=cli_env_len(env->vars[i].value)+1;
        src=(unsigned char *)env->vars[i].value;
    }
    bytes=units*2;
    if(!wide){
        bytes=cw_encode_wide(src,units,env->encoded,1);
        if(!bytes)return cli_env_error(s,result,1113);
        src=env->encoded;
    }
    needed=wide?units:bytes;
    if(!list && (uint32_t)a[2]<needed){
        *result=needed;
        return CW_OK;
    }
    if(bytes>CW_STREAM_LIMIT-env->bytes)return CW_BOUNDS;
    if(list){
        CliEnvCopy *v;
        for(i=0;i<CliEnvCopies;i++)if(!env->copies[i].data)break;
        if(i==CliEnvCopies)return cli_env_error(s,result,8);
        v=&env->copies[i];
        v->data=malloc(bytes);
        if(!v->data)return CW_MEMORY;
        memcpy(v->data,src,bytes);
        v->wide=wide;
        v->bytes=bytes;
        v->base=CliBase+(uint64_t)(++env->serial)*CliEnvStride;
        env->live++;
        *result=v->base;
    }else{
        if(!transfer(s,a[1],src,bytes,CW_W))return CW_MEMORY;
        *result=expand?needed:needed-1;
        if(!*result)s->win.teb.last_error=0;
    }
    env->bytes+=bytes;
    return CW_OK;
}

static void
cli_env_report(CliEnvironment *env)
{
    if(!env->count && !env->changes && !env->expands && !env->serial)return;
#ifdef CW_PLAN9
    fprint(2,"CW_ENV entries=%ud queries=%ud changes=%ud expands=%ud snapshots=%ud live=%ud bytes=%ud\n",
#else
    fprintf(stderr,"CW_ENV entries=%u queries=%u changes=%u expands=%u snapshots=%u live=%u bytes=%u\n",
#endif
        env->count,env->queries,env->changes,env->expands,env->serial,env->live,env->bytes);
}
