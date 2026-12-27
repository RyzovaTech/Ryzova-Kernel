/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef CW_PLAN9
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "api.h"
#include "files.h"
#ifndef CW_PLAN9
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#endif

static int can_attach_input(CwMachine *m) {
    return m && m->services && m->services->bound_machine==m &&
        !m->services->standard_input && !m->services->files && !m->instructions && !m->exited;
}

/* Capture only on explicit request, after PE and grants are checked. Publish
   at EOF so neither short reads nor a truncated prefix reach the guest. */
const char *cw_capture_stdin(CwMachine *m,int fd) {
    CwStdin *input;
    unsigned char extra;
    long n;
    if(!can_attach_input(m))return "invalid stdin attachment";
    input=malloc(sizeof(*input));
    if(!input)return "stdin allocation failed";
    memset(input,0,sizeof(*input));
    for(;;) {
        if(input->size==CW_STDIN_LIMIT)n=read(fd,&extra,1);
        else n=read(fd,input->data+input->size,CW_STDIN_LIMIT-input->size);
#ifndef CW_PLAN9
        if(n<0 && errno==EINTR)continue;
#endif
        if(n<0){free(input);return "stdin read failed";}
        if(!n)break;
        if(input->size==CW_STDIN_LIMIT){free(input);return "stdin exceeds 65536 bytes";}
        input->size+=(uint32_t)n;
    }
    m->services->standard_input=input;
    return NULL;
}

int cw_stdin_open(const CwServices *s) {
    return s->standard_input && !(s->console_closed&CW_STDIN_CLOSED);
}

/* Decimal only. Reject truncation and overflow on both native and host builds. */
uint32_t cw_stream_limit(const char *p) {
    uint32_t n=0,digit;
    for(;*p;p++){
        if(*p<'0' || *p>'9')return 0;
        digit=(uint32_t)(*p-'0');
        if(n>(CW_STREAM_LIMIT-digit)/10)return 0;
        n=10*n+digit;
    }
    return n;
}

const char *cw_stream_stdio(CwMachine *m,uint32_t limit) {
    CwStdin *in;
    int i;
    if(!limit || limit>CW_STREAM_LIMIT || !can_attach_input(m))return "invalid stream attachment";
    /* Validate before opening a provider or random source. A closed
       standard descriptor must never be recycled into a guest stream. */
    for(i=0;i<3;i++){
#ifdef CW_PLAN9
        Dir *d=dirfstat(i);
        if(!d)return "missing standard descriptor";
        free(d);
#else
        if(fcntl(i,F_GETFD)<0)return "missing standard descriptor";
#endif
    }
    in=malloc(sizeof(*in));
    if(!in)return "stream allocation failed";
    memset(in,0,sizeof(*in));
    in->stream_limit=limit;
    m->services->standard_input=in;
    return NULL;
}

/* Split raw bytes before CRT text conversion. Only the current group is
   visible to either input API. Keep the unused suffix in place. */
static void frame_lines(CwStdin *in) {
    uint32_t i;
    in->size=in->buffered;
    if(!in->lines_left)return;
    for(i=in->position;i<in->size;i++){
        if(in->data[i]=='\n' && !--in->lines_left){
            in->size=i+1;
            in->eof=1;
            return;
        }
    }
}

/* Preserve a partial UTF-8 scalar at the same shared byte cursor. Only
   newly received bytes consume quota or count towards slice progress. */
static int receive(CwStdin *in,uint32_t request,uint32_t keep) {
    uint32_t left;
    long n;
    if(keep)memmove(in->data,in->data+in->position,keep);
    left=in->stream_limit-in->received;
    if(request>CW_STDIN_LIMIT-keep)request=CW_STDIN_LIMIT-keep;
    /* Probe one byte only if a new read is requested at the quota. */
    if(request>left)request=left?left:1;
    for(;;){
        n=read(0,in->data+keep,request);
#ifndef CW_PLAN9
        if(n<0 && errno==EINTR)continue;
#endif
        break;
    }
    if(n<0){in->fault="stream read failed";return 0;}
    if(n && !left){in->fault="stream input limit";return 0;}
    in->buffered=keep+(uint32_t)n;
    in->position=0;
    in->received+=(uint32_t)n;
    if(!n)in->eof=1;
    frame_lines(in);
    return 1;
}

int cw_console_refill(CwStdin *in) {
    uint32_t keep=in->size-in->position;
    if(!in->console || !in->stream_limit || in->fault || in->eof ||
       !keep || keep>3 || in->size!=in->buffered)return 0;
    return receive(in,4096,keep);
}

/* A single transport read is enough for synchronous ReadFile. Never wait
   for a full request or EOF while the producer is waiting for a response. */
int cw_stdin_fill(CwStdin *in,uint32_t request) {
    if(in->fault)return 0;
    if(!in->stream_limit || !request || in->position<in->size || in->eof)return 1;
    if(in->position<in->buffered){frame_lines(in);return 1;}
    return receive(in,request,0);
}

/* A successful guest must consume its group. Never retry a fault, a
   nonzero exit or a partially processed group. The same transport owns
   input, output and bulk-work accounting over the entire job. */
int cw_run_batches(CwMachine *m,const CwInput *image,const CwLaunch *launch,
                   uint32_t budget,uint32_t lines) {
    CwServices *s;
    CwStdin *in;
    CwRandomRead random_read;
    void *random_context;
    uint32_t groups,profile;
    int status;
    if(!m || !image || !launch || !lines || lines>CW_STREAM_LIMIT || cw_present ||
       !(s=m->services) || s->bound_machine!=m || s->files || m->instructions ||
       m->status || m->exited || !(in=s->standard_input) || !in->stream_limit ||
       in->received || in->sent || in->fault || in->pool.limit || in->console)return CW_API;
    profile=m->plan.profile_flags;
    if(!budget || budget>CW_STEP_LIMIT(profile))return CW_BUDGET;
    random_read=s->random_read;
    random_context=s->random_context;
    for(groups=0;;groups++){
        in->lines_left=lines;
        in->eof=0;
        if(!cw_stdin_fill(in,4096))return CW_API;
        /* One launch on empty input, no phantom launch after a final LF. */
        if(groups && in->position==in->size)return CW_OK;
        if(groups==CW_MAX_BATCHES){in->fault="batch count limit";return CW_API;}
        if(groups){
            /* Load from the original immutable bytes, never a reopened
               path or the previous guest's writable image. Refresh all
               bindings, TLS, heap, handles and CRT state in the same arena. */
            status=cw_load_input(image,0,m->image,(size_t)m->plan.image_bytes+CW_STACK,m,profile);
            if(status)return status;
            s->bound_machine=NULL;
            status=cw_attach_services(m,s,launch,s->heap,s->heap_bytes);
            if(status)return status;
            s->standard_input=in;
            s->random_read=random_read;
            s->random_context=random_context;
        }
        status=cw_run(m,budget);
        if(status || !m->exited || m->exit_code || in->fault)return status;
        if(!cw_stdin_fill(in,1))return CW_API;
        if(in->position!=in->size){in->fault="batch input not consumed";return CW_API;}
        if(in->lines_left)return CW_OK; /* physical EOF in a short group */
    }
}

uint32_t cw_console_limit(const CwServices *s) {
    return s->standard_input && s->standard_input->stream_limit?CW_STREAM_LIMIT:CW_OUTPUT_LIMIT;
}

/* Only the private staging area reaches the descriptor. Short writes may
   split a CRLF pair, so retry from the exact physical byte offset. */
static int send_chunk(CwStdin *in,unsigned int index,const unsigned char *out,uint32_t n) {
    uint32_t i;
    long written;
    for(i=0;i<n;){
        written=write(index+1,out+i,n-i);
#ifndef CW_PLAN9
        if(written<0 && errno==EINTR)continue;
#endif
        if(written<=0){in->fault="stream write failed";return 5;}
        i+=(uint32_t)written;
        in->sent+=(uint32_t)written;
    }
    return 0;
}

/* Validate the complete translated call before publishing its first byte.
   Live requests can exceed the staging buffer. Capture stays single-buffer. */
int cw_console_write(CwServices *s,unsigned int index,const unsigned char *data,
                     uint32_t n,int text,int newline) {
    CwStdin *in=s->standard_input;
    int live=in && in->stream_limit;
    uint32_t bytes=n,i,pos,left;
    unsigned char *out;
    if(index>1 || !(s->launch.console_mask&(1U<<index)) || (s->console_closed&(1U<<index)))return 9;
    if(live && in->fault)return 5;
    if(n>cw_console_limit(s))return 28;
    left=live?in->stream_limit-in->sent:CW_OUTPUT_LIMIT-s->output_bytes[0]-s->output_bytes[1];
    if(newline)bytes+=text?2:1;
    if(text && bytes<=left)for(i=0;i<n;i++)if(data[i]=='\n')bytes++;
    if(bytes>left){
        if(live)in->fault="stream output limit";
        return 28;
    }
    out=s->output[index]+(live?0:s->output_bytes[index]);
    i=0;
    while(i<n || newline){
        if(!text){
            pos=n-i>CW_OUTPUT_LIMIT?CW_OUTPUT_LIMIT:n-i;
            if(pos)memcpy(out,data+i,pos);
            i+=pos;
        }else{
            pos=0;
            while(i<n && pos<CW_OUTPUT_LIMIT){
                if(data[i]=='\n'){
                    if(pos+2>CW_OUTPUT_LIMIT)break;
                    out[pos++]='\r';
                }
                out[pos++]=data[i++];
            }
        }
        if(i==n && newline && pos+(text?2U:1U)<=CW_OUTPUT_LIMIT){
            if(text)out[pos++]='\r';
            out[pos++]='\n';
            newline=0;
        }
        if(!live){s->output_bytes[index]+=pos;return 0;}
        if(send_chunk(in,index,out,pos))return 5;
    }
    return 0;
}

static uint64_t failed(CwServices *s,uint32_t error,int create) { s->last_error=error;return create?UINT64_MAX:0; }
static int overlap(const void *a,size_t an,const void *b,size_t bn) {
    uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
    return an && bn && (x<=y?y-x<an:x-y<bn);
}
static int reference(const char *s) {
    unsigned int i;
    for(i=0;i<64;i++) {
        unsigned char c=(unsigned char)s[i];
        if(!c)return i>0;
        if(!((c>='A' && c<='Z') || (c>='a' && c<='z') || (i && c>='0' && c<='9') || (i && (c=='_' || c=='-' || c=='.'))))return 0;
        if(c=='.' && i && s[i-1]=='.')return 0;
    }
    return 0;
}
/* Capture selected, small regular files once. Only the validated, canonical
   guest names and immutable contents survive the admission step. */
typedef struct InputOpen {
    InputCopy *file;
    uint32_t access,share;
} InputOpen;
typedef struct InputSet {
    CwFileNamespace ns;
    uint32_t count,read_bytes;
    InputOpen opened[CW_FILE_HANDLES];
    InputCopy *files;
} InputSet;

static uint32_t input_open(void *ctx,uint32_t mount,const char *path,uint32_t access,
    uint32_t share,uint32_t mode,uint32_t rights,uint64_t *token,uint32_t *notice) {
    InputSet *set=ctx;
    InputCopy *file;
    InputOpen *slot=NULL,*other;
    uint32_t i;
    if(mount || mode!=3 || (access&~CW_FILE_READ) ||
       rights!=(CW_GRANT_READ|CW_GRANT_METADATA))return 5;
    for(i=0;i<set->count;i++)if(!strcmp(set->files[i].path,path))break;
    if(i==set->count)return 2;
    file=&set->files[i];
    for(i=0;i<CW_FILE_HANDLES;i++){
        other=&set->opened[i];
        if(!other->file)slot=other;
        else if(other->file==file && ((access&~other->share) || (other->access&~share)))return 32;
    }
    if(!slot)return 4;
    slot->file=file;
    slot->access=access;
    slot->share=share;
    *token=(uint64_t)(slot-set->opened)+1;
    *notice=0;
    return 0;
}
static InputCopy *input_copy(InputSet *set,uint64_t token) {
    if(!token || token>CW_FILE_HANDLES)return NULL;
    return set->opened[token-1].file;
}
static uint32_t input_read(void *ctx,uint64_t token,uint64_t pos,unsigned char *dst,
    uint32_t n,uint32_t *actual) {
    InputSet *set=ctx;
    InputCopy *file=input_copy(set,token);
    if(!file)return 6;
    if(pos>=file->size)n=0;
    else if(n>file->size-pos)n=file->size-(uint32_t)pos;
    /* Seeking, reopening and CRT buffering cannot reset the total. */
    if(n>CW_STREAM_LIMIT-set->read_bytes)return 223;
    if(n)memcpy(dst,file->data+(size_t)pos,n);
    set->read_bytes+=n;
    *actual=n;
    return 0;
}
static uint32_t input_write(void *ctx,uint64_t token,uint64_t pos,const unsigned char *src,
    uint32_t n,uint32_t *actual) {
    (void)pos;(void)src;(void)n;
    *actual=0;
    return input_copy(ctx,token)?5:6;
}
static uint32_t input_size(void *ctx,uint64_t token,uint64_t *size) {
    InputCopy *file=input_copy(ctx,token);
    if(!file)return 6;
    *size=file->size;
    return 0;
}
static uint32_t input_flush(void *ctx,uint64_t token) {
    return input_copy(ctx,token)?5:6;
}
static uint32_t input_close(void *ctx,uint64_t token) {
    InputSet *set=ctx;
    if(!input_copy(set,token))return 6;
    set->opened[token-1].file=NULL;
    return 0;
}
static const CwFileOps input_ops={
    input_open,input_read,input_write,input_size,input_flush,input_close
};

const char *cw_capture_snapshot(const char *path,InputCopy *file) {
    int fd;
    long got;
    uint32_t expected=0;
    unsigned char extra;
    const char *error=NULL;
#ifdef CW_PLAN9
    Dir *d;
#endif
    file->size=0;
#ifdef CW_PLAN9
    fd=open((char *)path,OREAD);
    if(fd<0)return "input file open failed";
    d=dirfstat(fd);
    if(!d || (d->mode&DMDIR) || d->length<0)error="invalid input file";
    else if(d->length>CW_FILE_LIMIT)error="input file exceeds 65536 bytes";
    else expected=(uint32_t)d->length;
    free(d);
#else
    struct stat st;
    fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY);
    if(fd<0)return "input file open failed";
    if(fstat(fd,&st)<0 || !S_ISREG(st.st_mode) || st.st_size<0)error="invalid input file";
    else if(st.st_size>CW_FILE_LIMIT)error="input file exceeds 65536 bytes";
    else expected=(uint32_t)st.st_size;
#endif
    while(!error){
        if(file->size==CW_FILE_LIMIT)got=read(fd,&extra,1);
        else got=read(fd,file->data+file->size,CW_FILE_LIMIT-file->size);
#ifndef CW_PLAN9
        if(got<0 && errno==EINTR)continue;
#endif
        if(got<0){error="input file read failed";break;}
        if(!got)break;
        if(file->size==CW_FILE_LIMIT){error="input file exceeds 65536 bytes";break;}
        file->size+=(uint32_t)got;
    }
    close(fd);
    if(!error && file->size!=expected)return "input file length changed";
    return error;
}

static int name_conflict(const char *a,const char *b) {
    while(*a && *a==*b){a++;b++;}
    return (!*a && (!*b || *b=='/')) || (!*b && *a=='/');
}

int cw_input_name(const CwInputFile *input,char *path) {
    uint16_t name[CW_PATH_LIMIT+1];
    uint32_t drive;
    return input && input->name && input->source && *input->source &&
           !strchr(input->name,':') && cw_launch_text(input->name,name,CW_PATH_LIMIT+1) &&
           !cw_file_path(name,path,&drive) && drive=='C';
}

const char *cw_capture_inputs(const CwInputFile *inputs,uint32_t count,InputCopy **out) {
    InputCopy *files;
    uint32_t i,j;
    const char *error=NULL;
    if(!out || !inputs || !count || count>CW_INPUT_FILES)return "invalid input file attachment";
    *out=NULL;
    files=malloc(count*sizeof(InputCopy));
    if(!files)return "input file allocation failed";
    for(i=0;i<count;i++){
        InputCopy *copy=&files[i];
        if(!cw_input_name(&inputs[i],copy->path)){
            error="invalid input file name";break;
        }
        for(j=0;j<i;j++)if(name_conflict(copy->path,files[j].path))break;
        if(j<i){error="ambiguous input file name";break;}
    }
    for(i=0;i<count && !error;i++)error=cw_capture_snapshot(inputs[i].source,&files[i]);
    if(error)free(files);
    else *out=files;
    return error;
}

const char *cw_attach_inputs(CwMachine *m,const CwInputFile *inputs,uint32_t count) {
    InputSet *set;
    CwDirectoryGrant grant;
    const char *error;
    if(!m || !m->services || !m->services->standard_input ||
       !m->services->standard_input->stream_limit || m->services->files || m->instructions ||
       m->status || m->exited || cw_present || !inputs || !count || count>CW_INPUT_FILES)
        return "invalid input file attachment";
    set=malloc(sizeof(*set));
    if(!set)return "input file allocation failed";
    memset(set,0,sizeof(*set));
    error=cw_capture_inputs(inputs,count,&set->files);
    set->count=count;
    memset(&grant,0,sizeof(grant));
    strcpy(grant.ref,"inputs");
    grant.drive='C';
    grant.rights=CW_GRANT_READ|CW_GRANT_METADATA;
    if(!error && cw_attach_files(m,&set->ns,&grant,1,&input_ops,set))
        error="input file attachment failed";
    if(error){free(set->files);free(set);}
    return error;
}

int cw_inputs_attached(const CwMachine *m) {
    const CwFileNamespace *ns=m && m->services?m->services->files:NULL;
    return ns && ns->bound_machine==m && ns->ops==&input_ops;
}

void cw_release_inputs(CwMachine *m) {
    InputSet *set;
    if(!cw_inputs_attached(m))return;
    set=m->services->files->context;
    cw_files_close_all(m);
    m->services->files=NULL;
    free(set->files);
    free(set);
}

int cw_attach_files(CwMachine *m,CwFileNamespace *ns,const CwDirectoryGrant *grants,uint32_t count,const CwFileOps *ops,void *context) {
    CwDirectoryGrant copy[CW_DIRECTORY_GRANTS];uint32_t i,j;CwServices *s;
    if(!m || !(s=m->services) || s->bound_machine!=m || !ns || ns->bound_machine || s->files || m->instructions || m->exited || !count || count>CW_DIRECTORY_GRANTS || !grants || !ops || !context)return CW_API;
    if(ops!=&input_ops && s->standard_input &&
       (s->standard_input->pool.limit || s->standard_input->console))return CW_API;
    if(!ops->open || !ops->read || !ops->write || !ops->size || !ops->flush || !ops->close)return CW_API;
    if(overlap(ns,sizeof(*ns),m->image,(size_t)m->plan.image_bytes+CW_STACK) || overlap(ns,sizeof(*ns),s,sizeof(*s)) || overlap(ns,sizeof(*ns),s->heap,s->heap_bytes) || overlap(ns,sizeof(*ns),m,sizeof(*m)) || overlap(grants,count*sizeof(*grants),m->image,(size_t)m->plan.image_bytes+CW_STACK) || overlap(grants,count*sizeof(*grants),s->heap,s->heap_bytes) || overlap(ops,sizeof(*ops),m->image,(size_t)m->plan.image_bytes+CW_STACK) || overlap(ops,sizeof(*ops),s->heap,s->heap_bytes) || overlap(context,1,m->image,(size_t)m->plan.image_bytes+CW_STACK) || overlap(context,1,s->heap,s->heap_bytes))return CW_API;
    memcpy(copy,grants,count*sizeof(*grants));
    for(i=0;i<count;i++) {
        if(!reference(copy[i].ref) || !copy[i].rights || (copy[i].rights&~31U))return CW_API;
        if(copy[i].drive>='a' && copy[i].drive<='z')copy[i].drive-=32;
        if(copy[i].drive<'A' || copy[i].drive>'Z')return CW_API;
        for(j=0;j<i;j++)if(copy[i].drive==copy[j].drive || !strcmp(copy[i].ref,copy[j].ref))return CW_API;
    }
    memset(ns,0,sizeof(*ns));memcpy(ns->mounts,copy,count*sizeof(*grants));ns->mount_count=count;ns->ops=ops;ns->context=context;ns->bound_machine=m;s->files=ns;return CW_OK;
}
static int reserved(const char *s,unsigned int n) {
    unsigned int i=0;char stem[64];
    while(i<n && s[i]!='.'){stem[i]=s[i];i++;}stem[i]=0;
    if(!strcmp(stem,"con") || !strcmp(stem,"prn") || !strcmp(stem,"aux") || !strcmp(stem,"nul") || !strcmp(stem,"conin$") || !strcmp(stem,"conout$") || !strcmp(stem,"clock$"))return 1;
    return i==4 && (!memcmp(stem,"com",3) || !memcmp(stem,"lpt",3)) && stem[3]>='1' && stem[3]<='9';
}
/* Only device-name detection sees a folded stem. Never replace or
 * truncate units in the UTF-16 spelling used for lookup and enumeration. */
int cw_wide_component(const uint16_t *s,unsigned n) {
    char stem[64];
    unsigned i,k=0;
    if(!n || n>63 || s[n-1]==' ' || s[n-1]=='.')return 0;
    for(i=0;i<n;i++){
        unsigned c=s[i];
        if(c<32 || (c>=127 && c<=159) || c=='/' || c=='\\' || c==':' ||
           c=='<' || c=='>' || c=='"' || c=='|' || c=='?' || c=='*' || c=='~')return 0;
        if(c>=0xd800 && c<=0xdfff){
            if(c>=0xdc00 || i+1>=n || s[i+1]<0xdc00 || s[i+1]>0xdfff)return 0;
            i++;
        }
    }
    while(k<n && s[k]!='.'){
        unsigned c=s[k];
        if(c>='A' && c<='Z')c+=32;
        if(c==0xb9 || c==0xb2 || c==0xb3)c='1'; /* COM/LPT superscript digits */
        stem[k++]=(char)(c<128?c:'_');
    }
    while(k && stem[k-1]==' ')k--;
    return !reserved(stem,k);
}

int cw_file_path(const uint16_t *input,char *out,uint32_t *drive) {
    unsigned int i=0,n=0,component=0,parts=0;char current[64];
    *drive='C';
    if(!input || !input[0])return 123;
    if(input[0]=='/' || input[0]=='\\')return 123;
    if(input[1]==':') {
        if(!((input[0]>='a' && input[0]<='z') || (input[0]>='A' && input[0]<='Z')) || input[2]!='\\')return 123;
        *drive=input[0]>='a'?(uint32_t)input[0]-32:(uint32_t)input[0];i=3;
    }
    for(;i<=CW_PATH_LIMIT;i++) {
        uint16_t c=input[i];
        if(!c || c=='/' || c=='\\') {
            if(!component || current[component-1]==' ' || current[component-1]=='.' || reserved(current,component) || ++parts>16)return 123;
            if(n+component+(c?1U:0U)>CW_PATH_LIMIT)return 123;
            memcpy(out+n,current,component);n+=component;component=0;
            if(!c){out[n]=0;return 0;}
            out[n++]='/';continue;
        }
        if(c<32 || c>=127 || c==':' || c=='<' || c=='>' || c=='"' || c=='|' || c=='?' || c=='*' || c=='~' || component>=63)return 123;
        current[component++]=(char)(c>='A' && c<='Z'?c+32:c);
    }
    return 123;
}
static CwFileNamespace *namespace_for(CwMachine *m) {
    CwServices *s=m->services;
    if(!s || s->bound_machine!=m || !s->files || s->files->bound_machine!=m)return NULL;
    return s->files;
}
static CwFileHandle *handle(CwFileNamespace *ns,uint64_t token) {
    uint32_t i;if(!ns)return NULL;
    for(i=0;i<CW_FILE_HANDLES;i++)if(ns->handles[i].token==token && token)return &ns->handles[i];
    return NULL;
}
static void put(unsigned char *out,uint64_t value,unsigned int n) { unsigned int i;for(i=0;i<n;i++)out[i]=(unsigned char)(value>>(i*8)); }
static uint64_t open_path(CwMachine *m,const uint16_t *wide,uint32_t access,uint32_t share,uint32_t mode) {
    CwServices *s=m->services;
    CwFileNamespace *ns=namespace_for(m);
    char path[CW_PATH_LIMIT+1];
    uint32_t i,drive,rights,error,notice=0,slot,limit;
    uint64_t resource=0;
    if(!ns)return failed(s,5,1);
    error=(uint32_t)cw_file_path(wide,path,&drive);if(error)return failed(s,error,1);
    for(i=0;i<ns->mount_count;i++)if(ns->mounts[i].drive==drive)break;
    if(i==ns->mount_count)return failed(s,5,1);
    rights=ns->mounts[i].rights;
    if((access&~rights&3U) || (!access && !(rights&CW_GRANT_METADATA)) || ((mode==2 || mode==5) && !(rights&CW_GRANT_WRITE)))return failed(s,5,1);
    /* Keep the combined standard stream and provider handle limit at 32. */
    limit=CW_FILE_HANDLES-(s->standard_input?1U:0U);
    for(slot=0;slot<limit;slot++)if(!ns->handles[slot].token)break;
    if(slot==limit || ns->serial==UINT32_MAX)return failed(s,4,1);
    error=ns->ops->open(ns->context,i,path,access,share,mode,rights,&resource,&notice);
    if(error)return failed(s,error,1);
    ns->handles[slot].token=UINT64_C(0x0200000000000000)|((uint64_t)++ns->serial<<8)|slot;
    ns->handles[slot].resource=resource;ns->handles[slot].position=0;ns->handles[slot].access=access;ns->handles[slot].mount=i;
    if(mode==2 || mode==4)s->last_error=notice;
    return ns->handles[slot].token;
}

uint64_t cw_open_input(CwMachine *m,const uint16_t *wide) {
    if(!cw_inputs_attached(m))return failed(m->services,5,1);
    return open_path(m,wide,CW_FILE_READ,3,3);
}
uint32_t cw_input_size(CwMachine *m,uint64_t token,uint64_t *size) {
    CwFileNamespace *ns=namespace_for(m);
    CwFileHandle *h=handle(ns,token);
    if(!h || !cw_inputs_attached(m))return 6;
    if(!(ns->mounts[h->mount].rights&CW_GRANT_METADATA))return 5;
    return ns->ops->size(ns->context,h->resource,size);
}

static uint64_t create_file(CwMachine *m,const uint64_t *a) {
    CwServices *s=m->services;CwFileNamespace *ns=namespace_for(m);uint16_t wide[CW_PATH_LIMIT+1];
    uint32_t i,access=0,share=(uint32_t)a[2],mode=(uint32_t)a[4];
    if(!ns)return failed(s,5,1);
    if(((uint32_t)a[1]&~0xc0000000U) || share&~3U || a[3] || a[6] || ((uint32_t)a[5]!=0 && (uint32_t)a[5]!=0x80) || mode<1 || mode>5)return failed(s,87,1);
    if((uint32_t)a[1]&0x80000000U)access|=CW_FILE_READ;
    if((uint32_t)a[1]&0x40000000U)access|=CW_FILE_WRITE;
    if(mode!=3 && !(access&CW_FILE_WRITE))return failed(s,5,1); /* bounded creation/truncation profile */
    for(i=0;i<=CW_PATH_LIMIT;i++) {
        unsigned char *p;if(a[0]>UINT64_MAX-i*2)return failed(s,998,1);
        p=cw_memory(m,a[0]+i*2,2,CW_R);if(!p)return failed(s,998,1);
        wide[i]=(uint16_t)(p[0]|(uint16_t)p[1]<<8);if(!wide[i])break;
    }
    if(i>CW_PATH_LIMIT)return failed(s,123,1);
    return open_path(m,wide,access,share,mode);
}
uint32_t cw_file_read_bytes(CwMachine *m,uint64_t token,unsigned char *buffer,uint32_t n,uint32_t *actual) {
    CwFileNamespace *ns=namespace_for(m);
    CwFileHandle *h=handle(ns,token);
    uint32_t error,read=0;
    *actual=0;
    if(!h)return 6;
    if(!(h->access&CW_FILE_READ))return 5;
    if(n>CW_FILE_LIMIT)return 87;
    if(!n)return 0;
    error=ns->ops->read(ns->context,h->resource,h->position,ns->scratch,n,&read);
    if(error)return error;
    if(read>n || read>CW_FILE_LIMIT-h->position)return 13;
    if(read)memcpy(buffer,ns->scratch,read);
    h->position+=read;
    *actual=read;
    return 0;
}
uint64_t cw_file_call(CwMachine *m,unsigned int id,const uint64_t *a) {
    CwServices *s=m->services;CwFileNamespace *ns=namespace_for(m);CwFileHandle *h;
    unsigned char *count=NULL,*buffer=NULL,*result=NULL;uint32_t error=0,actual=0,n=(uint32_t)a[2];uint64_t value=0,base;
    if(id==CW_CREATE_FILE)return create_file(m,a);
    if(id==CW_CLOSE_HANDLE && (a[0]==0x10001 || a[0]==0x10002)) {
        uint32_t bit=a[0]==0x10001?1:2;
        if(!(s->launch.console_mask&bit) || (s->console_closed&bit))return failed(s,6,0);
        s->console_closed|=bit;return 1;
    }
    if(id==CW_READ_FILE || id==CW_WRITE_FILE) {
        count=cw_memory(m,a[3],4,CW_W);if(!count)return failed(s,a[3]?998:87,0);
        put(count,0,4);
    }
    if(a[0]==CW_STDIN_HANDLE) {
        CwStdin *in=s->standard_input;
        if(!cw_stdin_open(s))return failed(s,6,0);
        if(id==CW_CLOSE_HANDLE){s->console_closed|=CW_STDIN_CLOSED;return 1;}
        if(id==CW_WRITE_FILE)return failed(s,5,0);
        if(id!=CW_READ_FILE || a[4])return failed(s,50,0);
        if(n>(in->stream_limit?CW_STREAM_LIMIT:CW_STDIN_LIMIT))return failed(s,87,0);
        if(n && !(buffer=cw_memory(m,a[1],n,CW_W)))return failed(s,998,0);
        while(actual<n){
            uint32_t take;
            if(!cw_stdin_fill(in,n-actual))return failed(s,1117,0);
            take=in->size-in->position;
            if(!take)break;
            if(take>n-actual)take=n-actual;
            if(in->line_mode){
                unsigned char *lf=memchr(in->data+in->position,'\n',take);
                if(lf)take=(uint32_t)(lf-(in->data+in->position))+1;
            }
            memcpy(buffer+actual,in->data+in->position,take);
            actual+=take;
            in->position+=take;
            if(!in->line_mode || buffer[actual-1]=='\n')break;
        }
        put(count,actual,4);
        return 1;
    }
    h=handle(ns,a[0]);if(!h)return failed(s,6,0);
    if(id==CW_CLOSE_HANDLE) {
        uint64_t resource=h->resource;memset(h,0,sizeof(*h));error=ns->ops->close(ns->context,resource);return error?failed(s,error,0):1;
    }
    if(id==CW_READ_FILE || id==CW_WRITE_FILE) {
        uint32_t right=id==CW_READ_FILE?CW_FILE_READ:CW_FILE_WRITE;
        if(!(h->access&right))return failed(s,5,0);
        if(a[4])return failed(s,50,0);
        if(n>CW_FILE_LIMIT)return failed(s,87,0);
        if(id==CW_WRITE_FILE && n>CW_FILE_LIMIT-h->position)return failed(s,223,0);
        if(n && !(buffer=cw_memory(m,a[1],n,id==CW_READ_FILE?CW_W:CW_R)))return failed(s,998,0);
        if(!n)return 1;
        if(id==CW_READ_FILE){
            error=cw_file_read_bytes(m,h->token,buffer,n,&actual);
            if(error)return failed(s,error,0);
            put(count,actual,4);return 1;
        }
        memcpy(ns->scratch,buffer,n);
        error=ns->ops->write(ns->context,h->resource,h->position,ns->scratch,n,&actual);
        if(error)return failed(s,error,0);
        if(actual>n || actual>CW_FILE_LIMIT-h->position)return failed(s,13,0);
        h->position+=actual;put(count,actual,4);return 1;
    }
    if(id==CW_GET_FILE_SIZE) {
        if(!(ns->mounts[h->mount].rights&CW_GRANT_METADATA))return failed(s,5,0);
        result=cw_memory(m,a[1],8,CW_W);if(!result)return failed(s,998,0);
        error=ns->ops->size(ns->context,h->resource,&value);
    }else if(id==CW_SET_FILE_POINTER) {
        if(!h->access)return failed(s,5,0);
        if(a[2] && !(result=cw_memory(m,a[2],8,CW_W)))return failed(s,998,0);
        switch((uint32_t)a[3]) {
        case 0:base=0;break;
        case 1:base=h->position;break;
        case 2:
            if(!(ns->mounts[h->mount].rights&CW_GRANT_METADATA))return failed(s,5,0);
            error=ns->ops->size(ns->context,h->resource,&base);if(error)return failed(s,error,0);break;
        default:return failed(s,87,0);
        }
        if(base>CW_FILE_LIMIT)return failed(s,223,0);
        if(a[1]>>63){uint64_t magnitude=(~a[1])+1;if(magnitude>base)return failed(s,131,0);value=base-magnitude;}
        else {if(a[1]>CW_FILE_LIMIT-base)return failed(s,223,0);value=base+a[1];}
        h->position=value;
    }else if(id==CW_FLUSH_FILE_BUFFERS) {
        if(!(h->access&CW_FILE_WRITE))return failed(s,5,0);
        error=ns->ops->flush(ns->context,h->resource);
    }else return failed(s,6,0);
    if(error)return failed(s,error,0);
    if(value>CW_FILE_LIMIT)return failed(s,223,0);
    if(result)put(result,value,8);
    return 1;
}
void cw_files_close_all(CwMachine *m) {
    CwFileNamespace *ns;uint32_t i;
    if(!m || !(ns=namespace_for(m)))return;
    for(i=0;i<CW_FILE_HANDLES;i++)if(ns->handles[i].token) {
        uint64_t resource=ns->handles[i].resource;memset(&ns->handles[i],0,sizeof(ns->handles[i]));
        (void)ns->ops->close(ns->context,resource);
    }
}
