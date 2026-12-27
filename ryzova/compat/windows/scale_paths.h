/* SPDX-License-Identifier: GPL-3.0-only */
/* All names below are relative to the private C: drive. No resolved
 * string is ever given to a host filesystem operation. */
static unsigned
cli_fold(unsigned c)
{
    return c>='A' && c<='Z'?c+32:c;
}

static unsigned
cli_lookup(CliInputs *fs,const uint16_t *name)
{
    unsigned i,j;
    for(i=0;i<fs->used;i++){
        uint16_t *p=fs->nodes[i].path;
        for(j=0;name[j] && cli_fold(p[j])==cli_fold(name[j]);j++);
        if(!p[j] && !name[j])return i;
    }
    return CliNodes;
}

/* Grant aliases are always root-relative and canonical. Guest requests
 * may walk dotted components, but can never pop the virtual root. */
static int
cli_resolve(CliInputs *fs,const uint16_t *p,uint16_t *path,unsigned *glob,int grant)
{
    unsigned n=0,depth=0,start,i;
    int extended=0;
    if(!*p)return CW_API;
    if(!grant){
        if(p[0]=='\\' && p[1]=='\\' && p[2]=='?' && p[3]=='\\'){
            extended=1;
            p+=4;
        }
        if(cli_fold(p[0])=='c' && p[1]==':' && p[2]=='\\'){
            p+=3;
            if(!*p){path[0]=0;return CW_OK;}
        }else{
            const uint16_t *base=fs->nodes[fs->cwd].path;
            if(extended)return CW_API;
            if(*base)depth=1;
            for(;base[n];n++){
                path[n]=base[n];
                if(base[n]=='/')depth++;
            }
        }
    }
    for(i=0;;){
        start=i;
        while(p[i] && p[i]!='/' && p[i]!='\\')i++;
        if(i==start)return CW_API;
        if(glob && !p[i] && i==start+1 && p[start]=='*'){
            *glob=1;
            break;
        }
        if(!grant && !extended && p[start]=='.' &&
           (i==start+1 || (i==start+2 && p[start+1]=='.'))){
            if(i==start+2){
                if(!depth)return CW_API;
                while(n && path[n-1]!='/')n--;
                if(n)n--;
                depth--;
            }
        }else{
            unsigned length=i-start;
            if(++depth>16 || !cw_wide_component(p+start,length) ||
               n+(n?1:0)+length>CW_PATH_LIMIT)return CW_API;
            if(n)path[n++]='/';
            memcpy(path+n,p+start,length*sizeof *path);
            n+=length;
        }
        if(!p[i])break;
        i++;
    }
    path[n]=0;
    return CW_OK;
}

static int
cli_alias(CliInputs *fs,const CwInputFile *input,uint16_t *path)
{
    uint16_t wide[CW_PATH_LIMIT+1];
    char legacy[CW_PATH_LIMIT+1];
    unsigned i;
    if(fs->workspace){
        if(!input->source || !*input->source ||
           !cw_launch_text(input->name,wide,CW_PATH_LIMIT+1))return CW_API;
        return cli_resolve(fs,wide,path,NULL,1);
    }
    if(!cw_input_name(input,legacy))return CW_API;
    for(i=0;legacy[i];i++)path[i]=(unsigned char)legacy[i];
    path[i]=0;
    return CW_OK;
}

/* Keep the default W21 grammar and lowercase output unchanged. */
static int
cli_path(Scale *s,uint64_t at,uint16_t *path,unsigned *glob)
{
    CliInputs *fs=s->cli->files;
    char legacy[CW_PATH_LIMIT+1];
    uint16_t wide[260],*p=wide;
    unsigned char bytes[2];
    unsigned i;
    uint32_t drive;
    int absolute=0;
    for(i=0;i<260;i++){
        if(at>UINT64_MAX-2*i || !transfer(s,at+2*i,bytes,2,CW_R))return CW_MEMORY;
        wide[i]=rd_u16(bytes);
        if(!wide[i])break;
        if(!fs->workspace && wide[i]>=127)return CW_API;
        if(wide[i]=='/')wide[i]='\\';
    }
    if(!i || i==260)return CW_API;
    if(fs->workspace)return cli_resolve(fs,wide,path,glob,0);
    if(i>=4 && p[0]=='\\' && p[1]=='\\' && p[2]=='?' && p[3]=='\\'){p+=4;i-=4;}
    if(i>=3 && (p[0]=='C'||p[0]=='c') && p[1]==':' && p[2]=='\\'){
        absolute=1;p+=3;i-=3;
    }else if(p!=wide)return CW_API;
    if(i && p[0]=='\\')return CW_API;
    if(i>=2 && p[0]=='.' && p[1]=='\\'){p+=2;i-=2;absolute=1;}
    if(i && p[0]=='\\')return CW_API;
    if(glob && i && p[i-1]=='*' && (i==1 || p[i-2]=='\\')){
        *glob=1;
        p[--i]=0;
        if(i)p[--i]=0;
        absolute=1;
    }
    if((!i && absolute) || (i==1 && *p=='.')){*path=0;return CW_OK;}
    if(i>CW_PATH_LIMIT || (i>1 && p[1]==':') || cw_file_path(p,legacy,&drive))return CW_API;
    for(i=0;legacy[i];i++)path[i]=(unsigned char)legacy[i];
    path[i]=0;
    return CW_OK;
}

/* The size counts UTF-16 code units, including both halves of a surrogate
 * pair. A failed change leaves the previous directory untouched. */
static int
cli_directory(Scale *s,uint64_t *a,uint64_t *result,int set)
{
    CliInputs *fs=s->cli->files;
    uint16_t path[CW_PATH_LIMIT+1],*p;
    unsigned i,j,id;
    unsigned char *buf=s->cli->dst;
    int rc;
    if(set){
        rc=cli_path(s,a[0],path,NULL);
        if(rc==CW_MEMORY)return rc;
        if(rc)return cli_file_error(s,result,0,123);
        id=cli_lookup(fs,path);
        if(id==CliNodes)return cli_file_error(s,result,0,3);
        if(fs->nodes[id].file)return cli_file_error(s,result,0,267);
        fs->cwd=id;
        *result=1;
        return CW_OK;
    }
    p=fs->nodes[fs->cwd].path;
    putle(buf,0x005c003a0043ULL,8);
    for(i=0,j=3;p[i];i++)putle(buf+2*j++,p[i]=='/'?'\\':p[i],2);
    putle(buf+2*j,0,2);
    *result=j+1;
    if((uint32_t)a[0]>j){
        if(!transfer(s,a[1],buf,2*(j+1),CW_W))return CW_MEMORY;
        *result=j;
    }
    return CW_OK;
}
