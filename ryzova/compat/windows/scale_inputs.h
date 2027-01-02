/* SPDX-License-Identifier: GPL-3.0-only */
/* Only the launcher resolves host paths. Guest names index this fixed tree.
 * A snapshot owns bytes. A paged source owns one pinned, read-only fd. */
enum { CliMaxFiles=32, CliNodes=1+16*CliMaxFiles, CliDisk=1, CliFind, CliMapping,
       CliViews=16, CliFrames=64, CliGranularity=65536, CliReadLimit=64*1024*1024 };
enum { CliSnapshot, CliPaged, CliCow, CliOutputFile, CliMappedOutput, CliStdoutFile, CliStderrFile,
       CliMaxOutputs=8, CliResultLimit=1024*1024 };
enum { CliBuckets=64, CliDirtyLimit=256, CliCopyLimit=1024 };
typedef struct CliPrivate CliPrivate;
typedef struct CliGrant CliGrant;
typedef struct CliSource CliSource;
typedef struct CliFrame CliFrame;
typedef struct CliView CliView;
struct CliGrant {
    CwInputFile input;
    int kind;
};
struct CliSource {
    uint64_t size;
    int fd;
    unsigned char *copy;
    /* Only output grants own copy. Moving bytes never transfers rights. */
    const char *dest;
    unsigned node,created,stream,mappable,cow,attributes,capacity;
    uint64_t times[3];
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
    unsigned writable,cow;
    CliPrivate *pages[CliBuckets];
};
typedef struct CliNode CliNode;
typedef struct CliOpen CliOpen;
struct CliNode {
    uint16_t path[CW_PATH_LIMIT+1];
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
    unsigned kind,node,readable,writable,share,next;
};
enum { CliRanges=64 };
typedef struct CliRange CliRange;
struct CliRange {
    CliCursor *owner;
    uint64_t start,end;
    unsigned node,exclusive;
};
struct CliInputs {
    CliRange ranges[CliRanges];
    unsigned locks,unlocks,offset_reads,offset_writes;
    InputCopy *copies;
    CliSource sources[CliMaxFiles];
    CliFrame *frames;
    CliView views[CliViews];
    uint64_t next_base;
    unsigned paged,maps,views_created,active,peak,unmapped,loads,fetched,view_bytes,copy_bytes;
    unsigned private_views,dirty,dirty_peak,allocated,stored;
    int fault;
    CliNode nodes[CliNodes];
    CliOpen handles[CW_FILE_HANDLES];
    CliCursor cursors[CW_FILE_HANDLES];
    unsigned count,used,serial,reads,bytes,listed;
    unsigned workspace,cwd;
    unsigned outputs,grouped,writes,written,charged,file_limit,write_limit,reserved;
    const char *target;
};

static void cli_drop_private(CliInputs *,CliView *);

static void
cli_release_files(CliInputs *fs)
{
    unsigned i;
    if(!fs)return;
    for(i=0;i<CliViews;i++)cli_drop_private(fs,&fs->views[i]);
    for(i=0;i<fs->count;i++){
        if(fs->sources[i].fd>=0)close(fs->sources[i].fd);
        if(fs->sources[i].dest)free(fs->sources[i].copy);
    }
    free(fs->frames);
    free(fs->copies);
    free(fs);
}

static int cli_file_error(Scale *,uint64_t *,uint64_t,unsigned);
#include "scale_paths.h"

static int cli_destination(const char *);
static int cli_pin(CliSource *,const char *);

static int
cli_attach_files(Scale *s,CliGrant *inputs,unsigned count,const char *workdir,const char *directory)
{
    unsigned copies=0;
    uint64_t total=0;
    unsigned i,required=(1U<<CW_CREATE_FILE)|(1U<<CW_READ_FILE)|
        (1U<<CW_CLOSE_HANDLE)|(1U<<CW_GET_FILE_SIZE);
    CliInputs *fs;
    if(!s->cli || (s->masks[0]&required)!=required)return CW_API;
    fs=calloc(1,sizeof *fs);
    if(!fs)return CW_MEMORY;
    s->cli->files=fs;
    fs->file_limit=s->cli->large?32U*1024*1024:CliResultLimit;
    fs->write_limit=s->cli->large?64U*1024*1024:CW_STREAM_LIMIT;
    for(i=0;i<count;i++)fs->sources[i].fd=-1;
    fs->count=count;
    if(directory && !cli_destination(directory))return CW_API;
    fs->grouped=directory!=NULL;
    fs->target=directory;
    fs->workspace=workdir!=NULL;
    fs->next_base=CliViewBase;
    fs->used=1; /* C:\ */
    for(i=0;i<count;i++){
        unsigned j,parent=0,leaf=0;
        uint16_t path[CW_PATH_LIMIT+1];
        if(cli_alias(fs,&inputs[i].input,path))return CW_API;
        if(inputs[i].kind==CliSnapshot && ++copies>CW_INPUT_FILES)return CW_API;
        if(inputs[i].kind>=CliOutputFile){
            const char *dest=inputs[i].input.source;
            if(inputs[i].kind==CliMappedOutput && !directory)return CW_API;
            if(!(s->masks[0]&(1U<<CW_WRITE_FILE)) || !cli_destination(dest) ||
               fs->outputs>=(directory?CliMaxOutputs:1))return CW_API;
            for(j=0;j<i;j++){
                const char *previous=fs->sources[j].dest;
                if(previous && !strcasecmp(previous,dest))return CW_API;
                if(inputs[i].kind>=CliStdoutFile && inputs[j].kind==inputs[i].kind)return CW_API;
            }
            if(!directory)fs->target=dest;
            fs->sources[i].dest=dest;
            fs->sources[i].mappable=inputs[i].kind==CliMappedOutput;
            fs->outputs++;
        }
        for(j=0;;j++){
            unsigned id;
            uint16_t end=path[j];
            if(end && end!='/')continue;
            path[j]=0;
            id=cli_lookup(fs,path);
            if(id==CliNodes){
                CliNode *node;
                if(fs->used==CliNodes)return CW_BOUNDS;
                id=fs->used++;
                node=&fs->nodes[id];
                memcpy(node->path,path,(j+1)*sizeof *path);
                node->parent=parent;
                node->leaf=leaf;
            }else if(!end || fs->nodes[id].file)return CW_API;
            if(!end){
                fs->nodes[id].file=&fs->sources[i];
                fs->sources[i].node=id;
                break;
            }
            /* Reuse the first granted spelling of each shared directory. */
            if(fs->workspace)memcpy(path,fs->nodes[id].path,j*sizeof *path);
            path[j]=end;
            leaf=j+1;
            parent=id;
        }
    }
    if(directory && !fs->outputs)return CW_API;
    /* Validate the complete mixed namespace before opening any source. */
    if(workdir){
        uint16_t name[CW_PATH_LIMIT+1],path[CW_PATH_LIMIT+1];
        if(!cw_launch_text(workdir,name,CW_PATH_LIMIT+1))return CW_API;
        if(name[0]!='.' || name[1]){
            if(cli_resolve(fs,name,path,NULL,1))return CW_API;
            fs->cwd=cli_lookup(fs,path);
            if(fs->cwd==CliNodes || fs->nodes[fs->cwd].file)return CW_API;
        }
    }
    if(copies){
        fs->copies=calloc(copies,sizeof *fs->copies);
        if(!fs->copies)return CW_MEMORY;
    }
    copies=0;
    for(i=0;i<count;i++){
        CliSource *file=&fs->sources[i];
        if(inputs[i].kind>=CliOutputFile){
            if(inputs[i].kind>=CliStdoutFile){
                unsigned index=inputs[i].kind==CliStderrFile;
                CliOpen *h=&fs->handles[index];
                h->kind=CliDisk;
                h->node=file->node;
                h->writable=1;
                h->share=3;
                h->cursor=&fs->cursors[index];
                h->cursor->refs=1;
                h->token=UINT64_C(0x400000000)+ ++fs->serial;
                s->cli->redirected[index]=h->token;
                file->created=file->stream=1;
            }
        }else if(inputs[i].kind==CliPaged || inputs[i].kind==CliCow){
            file->cow=inputs[i].kind==CliCow;
            if(!cli_pin(file,inputs[i].input.source))return CW_API;
            total+=file->size;
            if(total>UINT64_C(34359738368))return CW_BOUNDS;
            fs->paged++;
        }else{
            if(cw_capture_snapshot(inputs[i].input.source,&fs->copies[copies]))return CW_API;
            file->size=fs->copies[copies].size;
            file->copy=fs->copies[copies++].data;
        }
    }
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

static int cli_resize(CliInputs *,CliSource *,uint64_t);
#include "scale_maps.h"
#include "scale_outputs.h"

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
    if(n && file->dest && at>=CliViewBase && at<CliViewEnd){
        /* Preserve overlapping ranges, including reads into this very file. */
        if(!transfer(s,at,file->copy+(unsigned)h->cursor->position,n,CW_W))return CW_MEMORY;
    }else if(n){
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
    if(!node->file)return 0x10;
    return node->file->attributes?node->file->attributes:0x80;
}

static uint64_t
cli_timestamp(CliNode *node,unsigned index)
{
    if(node->file && index<3 && node->file->times[index])return node->file->times[index];
    return UINT64_C(116444736000000000);
}

/* Synthetic timestamps and serials avoid exposing host metadata. */
static void
cli_info(CliNode *node,unsigned char *b,int byhandle)
{
    unsigned i;
    putle(b,cli_attrs(node),4);
    for(i=4;i<28;i+=8)putle(b+i,cli_timestamp(node,(i-4)/8),8);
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
    uint16_t *name;
    unsigned i=h->next,j;
    if(i){
        for(;i<fs->used;i++)
            if(fs->nodes[i].parent==h->node && cli_visible(fs->nodes[i].file))break;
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

#include "scale_ranges.h"

static int
cli_file_open(Scale *s,char *f,uint64_t *a,uint64_t *result,unsigned id,unsigned glob)
{
    CliInputs *fs=s->cli->files;
    unsigned i,find=f[0]=='F',access=(uint32_t)a[1],share=(uint32_t)a[2];
    unsigned readable=(access&0x80000001U)!=0,writable=0,mode=0;
    CliSource *file=fs->nodes[id].file;
    int output=file && file->dest;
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
        mode=(unsigned)x[0];
        if((share&~7U) || a[3] || ((unsigned)x[1]&~0x1a200080U) || x[2] ||
           (!fs->nodes[id].file && !((unsigned)x[1]&0x02000000U)))
            return cli_file_error(s,result,UINT64_MAX,5);
        if(output){
            if(!mode || mode>5)return cli_file_error(s,result,UINT64_MAX,87);
            writable=(access&0x40000002U)!=0;
            if((access&~0xc012008bU) || (!writable && mode!=3))
                return cli_file_error(s,result,UINT64_MAX,5);
            if(!file->created && (mode==3 || mode==5))return cli_file_error(s,result,UINT64_MAX,2);
            if(file->created && mode==1)return cli_file_error(s,result,UINT64_MAX,80);
            if((mode==2 || mode==5) && cli_section_live(fs,file))
                return cli_file_error(s,result,UINT64_MAX,1224);
        }else if((access&~0x80120089U) || mode!=3)
            return cli_file_error(s,result,UINT64_MAX,5);
    }
    for(i=0;i<CW_FILE_HANDLES;i++){
        CliOpen *other=&fs->handles[i];
        if(!other->kind)h=other;
        if(!find && other->kind==CliDisk && other->node==id &&
           ((readable && !(other->share&1)) || (other->readable && !(share&1)) ||
            (writable && !(other->share&2)) || (other->writable && !(share&2))))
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
        h->writable=writable;
        /* Truncate only after sharing and both allocation checks succeed. */
        if(output){
            if(mode==2 || mode==4)s->win.teb.last_error=file->created?183:0;
            if(mode==2 || mode==5)file->size=0;
            if(!file->created){
                memset(file->times,0,sizeof file->times);
                file->attributes=0;
            }
            file->created=1;
        }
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
    if(fs->workspace && (!strcmp(f,"GetCurrentDirectoryW") || !strcmp(f,"SetCurrentDirectoryW")))
        return cli_directory(s,a,result,f[0]=='S');
    if(fs->grouped && (!strcmp(f,"CopyFileW") || !strcmp(f,"MoveFileW") ||
       !strcmp(f,"MoveFileExW") || !strcmp(f,"DeleteFileW")))
        return cli_change_file(s,f,a,result);
    /* Metadata stays private to the grant. Never apply it to the host. */
    if(!strcmp(f,"SetFileTime")){
        unsigned i;
        h=cli_handle(fs,a[0],CliDisk);
        if(!h)return cli_file_error(s,result,0,6);
        if(!h->writable || !fs->nodes[h->node].file)return cli_file_error(s,result,0,5);
        for(i=0;i<3;i++)
            if(a[i+1] && !transfer(s,a[i+1],b+8*i,8,CW_R))return CW_MEMORY;
        for(i=0;i<3;i++){
            uint64_t t=rd_u64(b+8*i);
            if(t && t!=UINT64_MAX)fs->nodes[h->node].file->times[i]=t;
        }
        *result=1;
        return CW_OK;
    }
    if(!strcmp(f,"SetFileAttributesW")){
        uint16_t path[CW_PATH_LIMIT+1];
        unsigned id,attr=(unsigned)a[1];
        int rc=cli_path(s,a[0],path,NULL);
        CliSource *file;
        if(rc==CW_MEMORY)return rc;
        if(rc)return cli_file_error(s,result,0,123);
        id=cli_lookup(fs,path);
        if(id==CliNodes)return cli_file_error(s,result,0,2);
        file=fs->nodes[id].file;
        if(!file || !file->dest || !file->created || file->stream)return cli_file_error(s,result,0,5);
        /* Archive tools may attach a Unix mode above the 0x8000 marker.
         * Discard ordinary file permissions, never chmod a destination.
         * Do not interpret special files or privileged mode bits. */
        if(attr&0x8000U){
            unsigned mode=attr>>16;
            if(!(mode&0777U) || (mode&~0100777U))return cli_file_error(s,result,0,50);
            attr&=0x7fffU;
        }
        if(attr&~0xa6U)return cli_file_error(s,result,0,50);
        file->attributes=attr&0x26U;
        *result=1;
        return CW_OK;
    }
    if(!strcmp(f,"CreateDirectoryW")){
        uint16_t path[CW_PATH_LIMIT+1];
        unsigned id;
        int rc=cli_path(s,a[0],path,NULL);
        if(rc==CW_MEMORY)return rc;
        if(rc || a[1])return cli_file_error(s,result,0,5);
        id=cli_lookup(fs,path);
        return cli_file_error(s,result,0,id<CliNodes && cli_visible(fs->nodes[id].file)?183:5);
    }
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
        uint16_t path[CW_PATH_LIMIT+1];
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
                id=fs->workspace && !glob?cli_lookup(fs,path):CliNodes;
                putle(b,j==3 || (id!=CliNodes && !fs->nodes[id].file)?0:a[2]+2*leaf,8);
                if(a[3] && !transfer(s,a[3],b,8,CW_W))return CW_MEMORY;
                *result=j;
            }
            return CW_OK;
        }
        id=cli_lookup(fs,path);
        if(id==CliNodes || (f[0]!='C' && !cli_visible(fs->nodes[id].file)))
            return cli_file_error(s,result,error,2);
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
       !strcmp(f,"MapViewOfFile") || !strcmp(f,"MapViewOfFileEx") || !strcmp(f,"UnmapViewOfFile") ||
       !strcmp(f,"FlushViewOfFile") ||
       (!strcmp(f,"CloseHandle") && cli_handle(fs,a[0],CliMapping)))
        return cli_map_call(s,f,a,result);
    if(!strcmp(f,"LockFileEx") || !strcmp(f,"UnlockFileEx"))
        return cli_range_call(s,a,result,f[0]=='L');
    if(fs->outputs && (!strcmp(f,"SetEndOfFile") || !strcmp(f,"FlushFileBuffers"))){
        h=cli_handle(fs,a[0],CliDisk);
        if(!h)return cli_file_error(s,result,0,6);
        if(!h->writable)return cli_file_error(s,result,0,5);
        *result=1;
        if(f[0]=='S'){
            CliSource *file=fs->nodes[h->node].file;
            if(cli_section_live(fs,file))return cli_file_error(s,result,0,1224);
            return cli_resize(fs,file,h->cursor->position);
        }
        /* All writes are synchronous to the private byte array. */
        return s->masks[0]&(1U<<CW_FLUSH_FILE_BUFFERS)?CW_OK:CW_API;
    }
    if(a[0]>=SStdin && a[0]<=SStderr)return CW_UNIMPLEMENTED;
    h=cli_handle(fs,a[0],CliDisk);
    if(!h){
        if(!strcmp(f,"GetFileSize") || !strcmp(f,"SetFilePointer"))
            return cli_file_error(s,result,UINT32_MAX,6);
        if(!strcmp(f,"CloseHandle") || !strcmp(f,"ReadFile") || !strcmp(f,"GetFileSizeEx") ||
           !strcmp(f,"SetFilePointerEx"))return cli_file_error(s,result,0,6);
        return CW_UNIMPLEMENTED;
    }
    *result=1;
    node=&fs->nodes[h->node];
    size=node->file?node->file->size:0;
    out=a[1];
    if(!strcmp(f,"CloseHandle")){
        if(!--h->cursor->refs)cli_release_ranges(fs,h->cursor);
        h->kind=0;
        return CW_OK;
    }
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
        uint64_t extra;
        if(!cli_args(s,&extra,1))return CW_ABI;
        return cli_disk_io(s,h,a,extra,result,0);
    }else if(!strcmp(f,"GetFileSize")){
        if(!node->file)return cli_file_error(s,result,UINT32_MAX,5);
        if(a[1] && !storecount(s,a[1],(unsigned)(size>>32)))return CW_MEMORY;
        *result=(uint32_t)size;
        s->win.teb.last_error=0;
        return CW_OK;
    }else if(!strcmp(f,"GetFileSizeEx")){
        putle(b,size,8);n=8;
    }else if(!strcmp(f,"SetFilePointer") || !strcmp(f,"SetFilePointerEx")){
        int legacy=!strcmp(f,"SetFilePointer");
        unsigned bad=legacy?UINT32_MAX:0;
        uint64_t pos,distance=a[1];
        if(!(s->masks[0]&(1U<<CW_SET_FILE_POINTER)))return CW_API;
        if((!h->readable && !h->writable) || !node->file)return cli_file_error(s,result,bad,5);
        if((unsigned)a[3]>2)return cli_file_error(s,result,bad,87);
        if(legacy){
            distance=(uint64_t)(int64_t)(int32_t)a[1];
            if(a[2]){
                if(!transfer(s,a[2],b,4,CW_R))return CW_MEMORY;
                distance=((uint64_t)rd_u32(b)<<32)|(uint32_t)a[1];
            }
        }
        pos=(unsigned)a[3]==0?0:(unsigned)a[3]==1?h->cursor->position:size;
        pos+=distance;
        if(pos>>63)return cli_file_error(s,result,bad,131);
        if(legacy){
            if(!a[2] && pos>UINT32_MAX)return cli_file_error(s,result,bad,87);
            if(a[2] && !storecount(s,a[2],(unsigned)(pos>>32)))return CW_MEMORY;
            h->cursor->position=pos;
            *result=(uint32_t)pos;
            s->win.teb.last_error=0;
            return CW_OK;
        }
        h->cursor->position=pos;
        if(!a[2])return CW_OK;
        putle(b,pos,8);n=8;out=a[2];
    }else if(!strcmp(f,"GetFileInformationByHandle")){
        cli_info(node,b,1);putle(b+40,1,4);putle(b+48,h->node+1,4);n=52;
    }else if(!strcmp(f,"GetFileInformationByHandleEx")){
        unsigned i;
        switch((unsigned)a[1]){
        case 0:
            for(i=0;i<32;i+=8)putle(b+i,cli_timestamp(node,i/8),8);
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
