/* SPDX-License-Identifier: GPL-3.0-only */
/* Only the launcher resolves host paths. Guest names index this fixed tree.
 * A snapshot owns bytes. A paged source owns one pinned, read-only fd. */
enum { CliMaxFiles=32, CliNodes=1+16*CliMaxFiles, CliDisk=1, CliFind, CliMapping,
       CliViews=16, CliFrames=64, CliGranularity=65536, CliReadLimit=64*1024*1024 };
typedef struct CliGrant CliGrant;
typedef struct CliSource CliSource;
typedef struct CliFrame CliFrame;
typedef struct CliView CliView;
struct CliGrant {
    CwInputFile input;
    int mapped;
};
struct CliSource {
    uint64_t size;
    int fd;
    unsigned char *copy;
#ifdef CW_PLAN9
    unsigned version;
#else
    struct timespec modified;
#endif
};
struct CliFrame {
    CliSource *source;
    uint64_t offset;
    unsigned char data[SPage];
};
struct CliView {
    CliSource *source;
    uint64_t base,offset,length;
};
typedef struct CliNode CliNode;
typedef struct CliOpen CliOpen;
struct CliNode {
    char path[CW_PATH_LIMIT+1];
    unsigned parent,leaf;
    CliSource *file;
};
typedef struct CliCursor CliCursor;
struct CliCursor {
    uint64_t position;
    unsigned refs;
};
struct CliOpen {
    CliCursor *cursor;
    uint64_t token,maximum;
    unsigned kind,node,readable,share,next;
};
struct CliInputs {
    InputCopy *copies;
    CliSource sources[CliMaxFiles];
    CliFrame *frames;
    CliView views[CliViews];
    uint64_t next_base;
    unsigned paged,maps,views_created,active,peak,unmapped,loads,fetched,view_bytes,copy_bytes;
    int fault;
    CliNode nodes[CliNodes];
    CliOpen handles[CW_FILE_HANDLES];
    CliCursor cursors[CW_FILE_HANDLES];
    unsigned count,used,serial,reads,bytes,listed;
};

static void
cli_release_files(CliInputs *fs)
{
    unsigned i;
    if(!fs)return;
    for(i=0;i<fs->count;i++)if(fs->sources[i].fd>=0)close(fs->sources[i].fd);
    free(fs->frames);
    free(fs->copies);
    free(fs);
}

static unsigned
cli_lookup(CliInputs *fs,const char *name)
{
    unsigned i;
    for(i=0;i<fs->used;i++)if(!strcmp(fs->nodes[i].path,name))return i;
    return CliNodes;
}

static int cli_pin(CliSource *,const char *);

static int
cli_attach_files(Scale *s,CliGrant *inputs,unsigned count)
{
    CwInputFile small[CW_INPUT_FILES];
    unsigned copies=0;
    uint64_t total=0;
    unsigned i,required=(1U<<CW_CREATE_FILE)|(1U<<CW_READ_FILE)|
        (1U<<CW_CLOSE_HANDLE)|(1U<<CW_GET_FILE_SIZE);
    CliInputs *fs;
    if(!s->cli || (s->masks[0]&required)!=required)return CW_API;
    fs=calloc(1,sizeof *fs);
    if(!fs)return CW_MEMORY;
    s->cli->files=fs;
    for(i=0;i<count;i++)fs->sources[i].fd=-1;
    fs->count=count;
    fs->next_base=CliViewBase;
    fs->used=1; /* C:\ */
    for(i=0;i<count;i++){
        unsigned j,parent=0,leaf=0;
        char path[CW_PATH_LIMIT+1];
        if(!cw_input_name(&inputs[i].input,path))return CW_API;
        if(!inputs[i].mapped){
            if(copies==CW_INPUT_FILES)return CW_API;
            small[copies++]=inputs[i].input;
        }
        for(j=0;;j++){
            unsigned id;
            char end=path[j];
            if(end && end!='/')continue;
            path[j]=0;
            id=cli_lookup(fs,path);
            if(id==CliNodes){
                CliNode *node;
                if(fs->used==CliNodes)return CW_BOUNDS;
                id=fs->used++;
                node=&fs->nodes[id];
                strcpy(node->path,path);
                node->parent=parent;
                node->leaf=leaf;
            }else if(!end || fs->nodes[id].file)return CW_API;
            if(!end){fs->nodes[id].file=&fs->sources[i];break;}
            path[j]=end;
            leaf=j+1;
            parent=id;
        }
    }
    /* Validate the complete mixed namespace before opening any source. */
    if(copies && cw_capture_inputs(small,copies,&fs->copies))return CW_API;
    copies=0;
    for(i=0;i<count;i++){
        CliSource *file=&fs->sources[i];
        if(inputs[i].mapped){
            if(!cli_pin(file,inputs[i].input.source))return CW_API;
            total+=file->size;
            if(total>UINT64_C(34359738368))return CW_BOUNDS;
            fs->paged++;
        }else{
            file->size=fs->copies[copies].size;
            file->copy=fs->copies[copies++].data;
        }
    }
    return CW_OK;
}

/* Accept the extended local drive prefix used by Rust. Never reinterpret
 * device, UNC, drive-relative, parent or non-ASCII names as local aliases. */
static int
cli_path(Scale *s,uint64_t at,char *path,unsigned *glob)
{
    uint16_t wide[260],*p=wide;
    unsigned char bytes[2];
    unsigned i;
    uint32_t drive;
    int absolute=0;
    for(i=0;i<260;i++){
        if(!transfer(s,at+2*i,bytes,2,CW_R))return CW_MEMORY;
        wide[i]=rd_u16(bytes);
        if(!wide[i])break;
        if(wide[i]>=127)return CW_API;
        if(wide[i]=='/')wide[i]='\\';
    }
    if(!i || i==260)return CW_API;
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
    if(i>CW_PATH_LIMIT || (i>1 && p[1]==':') || cw_file_path(p,path,&drive))return CW_API;
    return CW_OK;
}

static int
cli_file_error(Scale *s,uint64_t *result,uint64_t value,unsigned error)
{
    *result=value;
    s->win.teb.last_error=error;
    return CW_OK;
}

static CliOpen *
cli_handle(CliInputs *fs,uint64_t token,unsigned kind)
{
    unsigned i;
    if(fs)for(i=0;i<CW_FILE_HANDLES;i++){
        CliOpen *h=&fs->handles[i];
        if(h->kind==kind && h->token==token)return h;
    }
    return NULL;
}

#include "scale_maps.h"

static int
cli_file_read(Scale *s,uint64_t token,uint64_t at,unsigned *bytes)
{
    CliInputs *fs=s->cli->files;
    CliOpen *h=cli_handle(fs,token,CliDisk);
    CliSource *file;
    unsigned n=*bytes;
    int rc;
    if(!h || !h->readable)return CW_API;
    file=fs->nodes[h->node].file;
    if(!file)return CW_API;
    if(h->cursor->position>=file->size)n=0;
    else if(n>file->size-h->cursor->position)n=(unsigned)(file->size-h->cursor->position);
    if(n>CW_FILE_LIMIT)n=CW_FILE_LIMIT;
    if(n>CliReadLimit-fs->bytes-fs->view_bytes)return CW_BOUNDS;
    if(n && !transfer(s,at,NULL,n,CW_W))return CW_MEMORY;
    if(n){
        unsigned done=0;
        while(done<n){
            unsigned take=n-done;
            if(take>sizeof s->cli->src)take=sizeof s->cli->src;
            rc=cli_fetch(fs,file,h->cursor->position+done,s->cli->src,take);
            if(rc)return rc;
            if(!transfer(s,at+done,s->cli->src,take,CW_W))return CW_MEMORY;
            done+=take;
        }
    }
    fs->reads++;
    fs->bytes+=n;
    h->cursor->position+=n;
    *bytes=n;
    return CW_OK;
}

static unsigned
cli_attrs(CliNode *node)
{
    return node->file?0x80:0x10;
}

/* Synthetic timestamps and serials avoid exposing host metadata. */
static void
cli_info(CliNode *node,unsigned char *b,int byhandle)
{
    unsigned i;
    putle(b,cli_attrs(node),4);
    for(i=4;i<28;i+=8)putle(b+i,UINT64_C(116444736000000000),8);
    if(byhandle)putle(b+28,1,4);
    if(node->file){
        putle(b+(byhandle?32:28),node->file->size>>32,4);
        putle(b+(byhandle?36:32),node->file->size,4);
    }
}

static int
cli_find(Scale *s,CliOpen *h,uint64_t at,uint64_t *result,int first)
{
    CliInputs *fs=s->cli->files;
    unsigned char data[592];
    CliNode *node;
    char *name;
    unsigned i=h->next,j;
    if(i){
        for(;i<fs->used;i++)if(fs->nodes[i].parent==h->node)break;
        if(i>=fs->used)return cli_file_error(s,result,first?UINT64_MAX:0,first?2:18);
    }else i=h->node; /* exact search */
    node=&fs->nodes[i];
    name=node->path+node->leaf;
    memset(data,0,sizeof data);
    cli_info(node,data,0);
    for(j=0;name[j];j++)putle(data+44+2*j,name[j],2);
    if(!transfer(s,at,data,sizeof data,CW_W))return CW_MEMORY;
    h->next=h->next?i+1:fs->used;
    fs->listed++;
    *result=1;
    return CW_OK;
}

static int
cli_file_open(Scale *s,char *f,uint64_t *a,uint64_t *result,unsigned id,unsigned glob)
{
    CliInputs *fs=s->cli->files;
    unsigned i,find=f[0]=='F',access=(uint32_t)a[1],share=(uint32_t)a[2];
    unsigned readable=(access&0x80000001U)!=0;
    CliOpen *h=NULL;
    uint64_t x[3];
    if(find){
        if(!strcmp(f,"FindFirstFileExW")){
            if(!cli_args(s,x,2))return CW_ABI;
            if(access>1 || (unsigned)a[3] || x[0] || ((unsigned)x[1]&~2U))
                return cli_file_error(s,result,UINT64_MAX,50);
        }
        if(!glob && !id)return cli_file_error(s,result,UINT64_MAX,2);
    }else{
        if(!cli_args(s,x,3))return CW_ABI;
        if((access&~0x80120089U) || (share&~7U) || a[3] || (unsigned)x[0]!=3 ||
           ((unsigned)x[1]&~0x1a200080U) || x[2] ||
           (!fs->nodes[id].file && !((unsigned)x[1]&0x02000000U)))
            return cli_file_error(s,result,UINT64_MAX,5);
    }
    for(i=0;i<CW_FILE_HANDLES;i++){
        CliOpen *other=&fs->handles[i];
        if(!other->kind)h=other;
        if(!find && other->kind==CliDisk && other->node==id &&
           ((readable && !(other->share&1)) || (other->readable && !(share&1))))
            return cli_file_error(s,result,UINT64_MAX,32);
    }
    if(!h || fs->serial==UINT32_MAX)return cli_file_error(s,result,UINT64_MAX,4);
    memset(h,0,sizeof *h);
    h->node=id;
    if(find){
        int rc;
        h->next=glob;
        rc=cli_find(s,h,!strcmp(f,"FindFirstFileW")?a[1]:a[2],result,1);
        if(rc || *result!=1)return rc;
    }else{
        for(i=0;i<CW_FILE_HANDLES;i++)if(!fs->cursors[i].refs)break;
        if(i==CW_FILE_HANDLES)return CW_BOUNDS;
        h->cursor=&fs->cursors[i];
        h->cursor->position=0;
        h->cursor->refs=1;
        h->readable=readable;
        h->share=share;
    }
    h->kind=find?CliFind:CliDisk;
    h->token=UINT64_C(0x400000000)+ ++fs->serial;
    *result=h->token;
    return CW_OK;
}

static int
cli_file_call(Scale *s,char *f,uint64_t *a,uint64_t *result)
{
    CliInputs *fs=s->cli->files;
    CliOpen *h;
    CliNode *node;
    unsigned char b[64];
    unsigned n;
    uint64_t out,size;
    memset(b,0,sizeof b);
    if(!strcmp(f,"FormatMessageW")){
        uint64_t x[3];
        const char *msg=NULL;
        unsigned i;
        if(!cli_args(s,x,3))return CW_ABI;
        if((unsigned)a[0]==0x1200 && !a[1] && !(unsigned)a[3] && !x[2]){
            switch((unsigned)a[2]){
            case 2:msg="The system cannot find the file specified.\r\n";break;
            case 5:msg="Access is denied.\r\n";break;
            case 6:msg="The handle is invalid.\r\n";break;
            case 50:msg="The request is not supported.\r\n";break;
            case 123:msg="The filename, directory name, or volume label syntax is incorrect.\r\n";break;
            }
        }
        if(!msg)return cli_file_error(s,result,0,317);
        n=strlen(msg);
        if((unsigned)x[1]<=n)return cli_file_error(s,result,0,122);
        for(i=0;i<=n;i++)putle(s->cli->dst+2*i,msg[i],2);
        if(!transfer(s,x[0],s->cli->dst,2*(n+1),CW_W))return CW_MEMORY;
        *result=n;
        return CW_OK;
    }
    if(!strcmp(f,"CreateFileW") || !strcmp(f,"GetFileAttributesW") ||
       !strcmp(f,"GetFileAttributesExW") || !strcmp(f,"FindFirstFileExW") ||
       !strcmp(f,"FindFirstFileW") || !strcmp(f,"GetFullPathNameW")){
        unsigned id,glob=0;
        char path[CW_PATH_LIMIT+1];
        int rc=cli_path(s,a[0],path,(f[0]=='F' || !strcmp(f,"GetFullPathNameW"))?&glob:NULL);
        uint64_t error=f[0]!='G'?UINT64_MAX:!strcmp(f,"GetFileAttributesW")?UINT32_MAX:0;
        if(rc==CW_MEMORY)return rc;
        if(rc)return cli_file_error(s,result,error,123);
        if(!strcmp(f,"GetFullPathNameW")){
            unsigned i,j=3,leaf=3;
            unsigned char *buf=s->cli->dst;
            putle(buf,0x005c003a0043ULL,8);
            for(i=0;path[i];i++){
                if(path[i]=='/')leaf=j+1;
                putle(buf+2*j++,path[i]=='/'?'\\':path[i],2);
            }
            if(glob){
                if(j>3)putle(buf+2*j++,'\\',2);
                leaf=j;putle(buf+2*j++,'*',2);
            }
            putle(buf+2*j,0,2);
            *result=j+1;
            if((unsigned)a[1]>j){
                if(!transfer(s,a[2],buf,2*(j+1),CW_W))return CW_MEMORY;
                putle(b,j==3?0:a[2]+2*leaf,8);
                if(a[3] && !transfer(s,a[3],b,8,CW_W))return CW_MEMORY;
                *result=j;
            }
            return CW_OK;
        }
        id=cli_lookup(fs,path);
        if(id==CliNodes)return cli_file_error(s,result,error,2);
        node=&fs->nodes[id];
        if(f[0]!='G')return cli_file_open(s,f,a,result,id,glob);
        if(!strcmp(f,"GetFileAttributesW")){*result=cli_attrs(node);return CW_OK;}
        if((unsigned)a[1])return cli_file_error(s,result,0,87);
        cli_info(node,b,0);
        if(!transfer(s,a[2],b,36,CW_W))return CW_MEMORY;
        *result=1;
        return CW_OK;
    }
    if(!strcmp(f,"FindNextFileW") || !strcmp(f,"FindClose")){
        h=cli_handle(fs,a[0],CliFind);
        if(!h)return cli_file_error(s,result,0,6);
        if(!strcmp(f,"FindNextFileW"))return cli_find(s,h,a[1],result,0);
        h->kind=0;*result=1;return CW_OK;
    }
    if(!strcmp(f,"DuplicateHandle"))return cli_duplicate(s,a,result);
    if(!strcmp(f,"CreateFileMappingW") || !strcmp(f,"CreateFileMappingA") ||
       !strcmp(f,"MapViewOfFile") || !strcmp(f,"UnmapViewOfFile") ||
       (!strcmp(f,"CloseHandle") && cli_handle(fs,a[0],CliMapping)))
        return cli_map_call(s,f,a,result);
    if(a[0]>=SStdin && a[0]<=SStderr)return CW_UNIMPLEMENTED;
    h=cli_handle(fs,a[0],CliDisk);
    if(!h){
        if(!strcmp(f,"CloseHandle") || !strcmp(f,"ReadFile") || !strcmp(f,"GetFileSizeEx") ||
           !strcmp(f,"SetFilePointerEx"))return cli_file_error(s,result,0,6);
        return CW_UNIMPLEMENTED;
    }
    *result=1;
    node=&fs->nodes[h->node];
    size=node->file?node->file->size:0;
    out=a[1];
    if(!strcmp(f,"CloseHandle")){h->cursor->refs--;h->kind=0;return CW_OK;}
    if(!strcmp(f,"GetFileType"))return CW_OK;
    if(!strcmp(f,"GetFinalPathNameByHandleW")){
        unsigned i,j=0;
        unsigned char *buf=s->cli->dst;
        const char *root="\\\\?\\C:\\";
        if((unsigned)a[3])return cli_file_error(s,result,0,50);
        for(i=0;root[i];i++)putle(buf+2*j++,root[i],2);
        for(i=0;node->path[i];i++)
            putle(buf+2*j++,node->path[i]=='/'?'\\':node->path[i],2);
        putle(buf+2*j,0,2);
        *result=j+1;
        if((unsigned)a[2]>j){
            if(!transfer(s,a[1],buf,2*(j+1),CW_W))return CW_MEMORY;
            *result=j;
        }
        return CW_OK;
    }
    if(!strcmp(f,"ReadFile")){
        int rc;
        uint64_t extra;
        n=(unsigned)a[2];
        if(!cli_args(s,&extra,1))return CW_ABI;
        if(extra)return cli_file_error(s,result,0,50);
        if(!transfer(s,a[3],NULL,4,CW_W))return CW_MEMORY;
        if(!h->readable || !node->file)return cli_file_error(s,result,0,5);
        rc=cli_file_read(s,a[0],a[1],&n);
        if(rc)return rc;
        putle(b,n,4);n=4;out=a[3];
    }else if(!strcmp(f,"GetFileSizeEx")){
        putle(b,size,8);n=8;
    }else if(!strcmp(f,"SetFilePointerEx")){
        uint64_t pos;
        if(!(s->masks[0]&(1U<<CW_SET_FILE_POINTER)))return CW_API;
        if(!h->readable || !node->file)return cli_file_error(s,result,0,5);
        if((unsigned)a[3]>2)return cli_file_error(s,result,0,87);
        pos=(unsigned)a[3]==0?0:(unsigned)a[3]==1?h->cursor->position:size;
        pos+=a[1];
        if(pos>>63)return cli_file_error(s,result,0,131);
        h->cursor->position=pos;
        if(!a[2])return CW_OK;
        putle(b,pos,8);n=8;out=a[2];
    }else if(!strcmp(f,"GetFileInformationByHandle")){
        cli_info(node,b,1);putle(b+40,1,4);putle(b+48,h->node+1,4);n=52;
    }else if(!strcmp(f,"GetFileInformationByHandleEx")){
        unsigned i;
        switch((unsigned)a[1]){
        case 0:
            for(i=0;i<32;i+=8)putle(b+i,UINT64_C(116444736000000000),8);
            putle(b+32,cli_attrs(node),4);n=40;break;
        case 1:
            putle(b,(size+4095U)&~UINT64_C(4095),8);putle(b+8,size,8);
            b[16]=1;b[21]=!node->file;n=24;break;
        case 9:putle(b,cli_attrs(node),4);n=8;break;
        case 18:b[0]=1;putle(b+8,h->node+1,4);n=24;break;
        default:return cli_file_error(s,result,0,87);
        }
        if((unsigned)a[3]<n)return cli_file_error(s,result,0,122);
        out=a[2];
    }else return CW_UNIMPLEMENTED;
    if(!transfer(s,out,b,n,CW_W))return CW_MEMORY;
    return CW_OK;
}
