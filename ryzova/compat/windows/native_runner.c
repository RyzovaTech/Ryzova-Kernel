/* SPDX-License-Identifier: GPL-3.0-only */
#include "api.h"
#include <ryzdisplay.h>
#include "demand.h"
#include "files_native.h"
static int random_bytes(void *context,unsigned char *out,size_t n) {
    int fd=*(int *)context;size_t at=0;long got;
    while(at<n){got=read(fd,out+at,n-at);if(got<=0)return 0;at+=got;}
    return 1;
}
static void readimage(char *path,int mode,CwInput *input,int library) {
    int fd,status;
    fd=open(path,OREAD);if(fd<0)sysfatal("executable capability: %r");
    /* Terminal app launches use -argv. Keep the legacy W6 receipt file cap. */
    status=cw_read_image(fd,mode,input);
    close(fd);
    if(status){
        if(library || mode!=CW_INPUT_LEGACY || status<0 || status==CW_MEMORY)sysfatal("Windows PE input: %s",input->error);
        print("CW_NATIVE status=%d executed=0 admission=1\n",status);
        exits("image size");
    }
}
static void reportadmission(const unsigned char *file,size_t size,int status) {
    uint32_t pe;
    unsigned machine;
    if(size<2 || file[0]!='M' || file[1]!='Z')sysfatal("expected Windows PE executable");
    if(size<64)sysfatal("truncated Windows DOS header");
    pe=(uint32_t)file[60] | (uint32_t)file[61]<<8 | (uint32_t)file[62]<<16 | (uint32_t)file[63]<<24;
    if(pe>size || size-pe<24)sysfatal("truncated Windows PE header");
    if(memcmp(file+pe,"PE\0\0",4))sysfatal("invalid Windows PE signature");
    machine=file[pe+4] | (unsigned)file[pe+5]<<8;
    if(machine!=0x8664)sysfatal("unsupported PE machine 0x%ux: expected AMD64",machine);
    sysfatal("Windows PE admission: %s",cw_status_name(status));
}
int cw_scale(int,char **);
void main(int argc,char **argv) {
    CwMachine *m;CwServices *s;CwLaunch *launch;CwFileNamespace *ns=nil;CwFileNative *provider=nil;
    CwDirectoryGrant grant;CwPlan plan;CwInput input;unsigned char *arena,*heap;size_t owned;
    int mode=CW_INPUT_LEGACY,capture=0,mib=0,console=0,records=0;
    RyzMemBudget memory;
    uint32_t stream=0;
    uint32_t batch=0,slices=0,pool=0;
    CwInputFile inputs[CW_INPUT_FILES];
    uint32_t input_count=0;
    int bindings,cert=0;
    char *dllpath=nil,*linkpaths[CW_LINK_LIMIT];
    CwLinks *links=nil;
    uint32_t linkcount=0;
    CwDll *dll=nil;
    CwInput library;
    unsigned char *dllimage=nil;
    uint32_t dllbytes=0;
    uint32_t budget=CW_MAX_STEPS,rights=31,apis=CW_LEGACY_APIS,api_hi=0,api_words[CW_API_WORDS-1]={0},profile=0,heap_limit,word,committed=0;int imagearg,useargv=0,stdio=0,status,syncfd=-1,randomfd=-1,i=1;char *root=nil,*syncpath=nil,*end,*command="flex.exe --w3-test two words",capability[512];
    char *names[CW_ENV_COUNT],*values[CW_ENV_COUNT],*p;
    unsigned int envc=0,j;
    if(argc>3 && !strcmp(argv[1],"-G") && !strcmp(argv[2],"-scale")){
        cw_present=ryzdisplay;
        i=2;
    }
    if(argc>i && !strcmp(argv[i],"-scale")){
        if(rfork(RFNAMEG|RFENVG)<0)sysfatal("private namespace: %r");
        if(cw_scale(argc-i-1,argv+i+1))exits("Windows scale");
        exits(nil);
    }
    if(argc>=2 && !strcmp(argv[1],"--demand")){
        if(argc<4)sysfatal("expected --demand MIB [--swap MIB] [--dll PATH ...] IMAGE");
        if(dm_run(0,argc-2,argv+2))exits("demand");
        exits(nil);
    }
    if(argc>2 && !strcmp(argv[1],"-G")){cw_present=ryzdisplay;i++;}
    while(i<argc && argv[i][0]=='-') {
        if(!strcmp(argv[i],"-b") && i+1<argc){budget=strtoul(argv[++i],&end,0);if(*end || !budget || budget>CW_TRACE_MAX_STEPS)sysfatal("instruction limit");}
        else if(!strcmp(argv[i],"--memory") && i+1<argc){
            if(mib || !(mib=ryzmem_mib(argv[++i])))sysfatal("invalid guest memory limit");
        }
        else if(!strcmp(argv[i],"-env") && i+2<argc){
            if(envc==CW_ENV_COUNT)sysfatal("too many environment entries");
            names[envc]=p=argv[++i];
            if(!*p || (*p>='0' && *p<='9'))sysfatal("invalid environment name");
            for(;*p;p++)
                if(!((*p>='a' && *p<='z') || (*p>='A' && *p<='Z') ||
                     (*p>='0' && *p<='9') || *p=='_'))sysfatal("invalid environment name");
            values[envc++]=argv[++i];
        }
        else if(!strcmp(argv[i],"-link")){
            if(linkcount==CW_LINK_LIMIT || i+1>=argc)sysfatal("expected up to four -link sources");
            linkpaths[linkcount++]=argv[++i];
        }
        else if(!strcmp(argv[i],"-dll")){
            if(dllpath || i+1>=argc)sysfatal("expected one -dll source");
            dllpath=argv[++i];
        }
        else if(!strcmp(argv[i],"-cert-table")){
            if(cert)sysfatal("duplicate -cert-table");
            cert=1;
        }
        else if(!strcmp(argv[i],"-sections"))mode=CW_INPUT_SECTIONS;
        else if(!strcmp(argv[i],"-argv")){useargv=1;i++;break;}
        else if(!strcmp(argv[i],"-stdio"))stdio=1;
        else if(!strcmp(argv[i],"-stdin"))capture=1;
        else if(!strcmp(argv[i],"-input-file")){
            if(i+2>=argc || input_count==CW_INPUT_FILES)sysfatal("expected up to eight -input-file name source pairs");
            inputs[input_count].name=argv[++i];
            inputs[input_count++].source=argv[++i];
        }
        else if(!strcmp(argv[i],"-large-records")){
            if(records)sysfatal("duplicate -large-records");
            records=1;
        }
        else if(!strcmp(argv[i],"-console")){
            if(console)sysfatal("duplicate -console");
            console=1;
        }
        else if(!strcmp(argv[i],"-crt-pool")){
            if(i+1>=argc || pool || !(pool=cw_stream_limit(argv[++i])) || pool>CW_CRT_POOL_MAX_MIB)
                sysfatal("invalid CRT pool, use -crt-pool 1..8 (MiB)");
            pool*=CW_CRT_POOL_UNIT;
        }
        else if(!strcmp(argv[i],"-slices")){
            if(i+1>=argc || slices || !(slices=cw_stream_limit(argv[++i])) || slices>CW_MAX_SLICES)
                sysfatal("invalid slice count, use -stream bytes -slices 1..8");
        }
        else if(!strcmp(argv[i],"-batch")){
            if(i+1>=argc || batch || !(batch=cw_stream_limit(argv[++i])))
                sysfatal("invalid batch size, use -stream bytes -batch lines");
        }
        else if(!strcmp(argv[i],"-stream") && i+1<argc){
            if(stream || !(stream=cw_stream_limit(argv[++i])))sysfatal("invalid stream limit");
            stdio=1;
        }
        else if(!strcmp(argv[i],"-c") && i+1<argc)command=argv[++i];
        else if(!strcmp(argv[i],"-P") && i+1<argc){if(strcmp(argv[++i],"trace"))sysfatal("execution profile");profile=CW_PROFILE_TRACE;}
        else if(!strcmp(argv[i],"-g") && i+1<argc){
            word=strtoul(argv[++i],&end,0);if(*end!=':' || !end[1] || word<2 || word>=CW_API_WORDS)sysfatal("API grant word");
            api_words[word-1]=strtoul(end+1,&end,0);if(*end || (api_words[word-1]&~cw_api_word_mask(word)))sysfatal("API grant mask");
        }
        else if(!strcmp(argv[i],"-r") && i+1<argc)root=argv[++i];
        else if(!strcmp(argv[i],"-s") && i+1<argc)syncpath=argv[++i];
        else if(!strcmp(argv[i],"-R") && i+1<argc){rights=strtoul(argv[++i],&end,0);if(*end || !rights || rights>31)sysfatal("rights");}
        else if(!strcmp(argv[i],"-a") && i+1<argc){apis=strtoul(argv[++i],&end,0);if(*end || apis>CW_LOW_API_MASK)sysfatal("API mask");}
        else if(!strcmp(argv[i],"-A") && i+1<argc){api_hi=strtoul(argv[++i],&end,0);if(*end || (api_hi&~cw_api_word_mask(1)))sysfatal("high API mask");}
        else sysfatal("usage: compact-windows [--memory MIB] [-env NAME VALUE] [-stdio] [-stdin | -stream bytes [-input-file name source ...] [-console] [-large-records | -batch lines | [-slices count] [-crt-pool MIB]]] [-b steps] [-r root [-s cw-hjfs-control] [-R rights]] [-a API-mask] [-A high-API-mask] [-g word:mask] [-P trace] [-c UTF-8-command-line] [-dll source | -link source ...] [PE | [-sections | -cert-table] -argv PE [args...]]");
        i++;
    }
    heap_limit=CW_HEAP_LIMIT_FOR(profile);
    if(budget>CW_STEP_LIMIT(profile))sysfatal("instruction limit");
    if(i>=argc || (!useargv && i!=argc-1) || (syncpath && !root))sysfatal("executable or grant arguments");
    if(input_count && (!stream || batch || root))
        sysfatal("-input-file requires -stream without -batch or directory grants");
    if(linkcount && (!useargv || profile || batch || cw_present || dllpath))
        sysfatal("-link requires strict -argv without -dll, -batch or -G");
    if((dllpath || cert) && (!useargv || batch || cw_present))
        sysfatal("-dll and -cert-table require -argv without -batch or -G");
    if(cert && mode==CW_INPUT_SECTIONS)sysfatal("-cert-table includes section reads");
    if(cert)mode=CW_INPUT_CERTIFICATE;
    bindings=(dllpath?CW_BIND_DLL:0)|(cert?CW_BIND_CERTIFICATE:0)|
             (console?CW_BIND_CONSOLE:0)|(input_count?CW_BIND_INPUT_FILES:0);
    if(console && (!stream || batch || root))
        sysfatal("-console requires -stream without -batch or directory grants");
    if(slices && (!stream || batch || root))sysfatal("-slices requires -stream without -batch or directory grants");
    if(records){
        if(!stream || batch || slices || pool || profile!=CW_PROFILE_TRACE || root)
            sysfatal("-large-records requires -P trace -stream without -batch, -slices, -crt-pool or directory grants");
        pool=cw_record_pool_bytes(stream);
        slices=CW_RECORD_SLICES;
    }
    if(pool && (!stream || batch || root || profile!=CW_PROFILE_TRACE))
        sysfatal("-crt-pool requires -P trace -stream without -batch or directory grants");
    if(batch && (!stream || root))sysfatal("-batch requires -stream without directory grants");
    if(stream && (capture || !useargv || cw_present))sysfatal("-stream requires -argv without -stdin or -G");
    if(mode==CW_INPUT_SECTIONS && !useargv)sysfatal("-sections requires -argv");
    if(useargv && mode==CW_INPUT_LEGACY)mode=CW_INPUT_PREFIX;
    imagearg=i;
    if(rfork(RFNAMEG|RFENVG)<0)sysfatal("private namespace: %r");
    readimage(argv[i],mode,&input,0);
    api_words[0]=api_hi;
    if(linkcount){
        links=mallocz(sizeof(*links),1);
        if(!links)sysfatal("DLL link state");
        links->count=linkcount;
        for(j=0;j<linkcount;j++)readimage(linkpaths[j],CW_INPUT_LEGACY,&links->files[j],1);
        status=cw_plan_linked(&input,&plan,bindings,links);
        if(!status)dllbytes=links->bytes;
    }else status=cw_plan_app(&input,0,&plan,profile,bindings);
    if(!status){
        if(plan.api_mask&~apis)status=CW_API;
        for(i=0;i<CW_API_WORDS-1;i++)if(plan.api_mask_high[i]&~api_words[i])status=CW_API;
    }
    if(status) {
        if(useargv)reportadmission(input.bytes,input.size,status);
        print("CW_NATIVE status=%d executed=0 admission=1\n",status);free(input.bytes);exits("admission");
    }
    if(dllpath){
        dll=mallocz(sizeof(*dll),1);
        if(!dll)sysfatal("DLL state");
        readimage(dllpath,CW_INPUT_LEGACY,&library,1);
        status=cw_plan_dll(&library,&plan,dll);
        if(status)sysfatal("Windows DLL admission: %s",cw_status_name(status));
        dllbytes=dll->plan.image_bytes;
    }
    ryzmem_init(&memory,mib && ryzmem_bytes(mib)<CW_MAX_MEMORY ? ryzmem_bytes(mib) : CW_MAX_MEMORY);
    if(!ryzmem_charge(&memory,plan.image_bytes) ||
       !ryzmem_charge(&memory,CW_STACK+4096) ||
       !ryzmem_charge(&memory,heap_limit) ||
       (dllbytes && !ryzmem_charge(&memory,dllbytes)) ||
       (input_count && !ryzmem_charge(&memory,input_count*CW_FILE_LIMIT)) ||
       (pool && !ryzmem_charge(&memory,pool)))sysfatal("guest memory admission");
    m=mallocz(sizeof(*m),1);s=mallocz(sizeof(*s),1);launch=mallocz(sizeof(*launch),1);
    arena=malloc((size_t)plan.image_bytes+CW_STACK+(links?dllbytes:0));heap=malloc(heap_limit);
    if(!m || !s || !launch || !arena || !heap)sysfatal("bounded runtime allocation");
    launch->api_mask=apis;launch->profile_flags=profile;for(i=0;i<CW_API_WORDS-1;i++)launch->api_mask_high[i]=api_words[i];launch->console_mask=3;
    if(useargv){
        if(!cw_launch_argv(launch->command_line,argc-imagearg,argv+imagearg))
            sysfatal("invalid UTF-8, unquotable path or Windows command line too long");
    }else if(!cw_launch_text(command,launch->command_line,CW_COMMAND_UNITS))
        sysfatal("invalid UTF-8 or Windows command line too long");
    if(!envc){
        names[0]="FLEX_W3_PROBE";
        values[0]="ready";
        envc=1;
    }
    launch->environment_count=envc;
    for(j=0;j<envc;j++){
        if(!cw_launch_text(names[j],launch->environment[j].name,64) ||
           !cw_launch_text(values[j],launch->environment[j].value,256))
            sysfatal("invalid UTF-8 or Windows environment entry too long");
    }
    if(links){
        status=cw_start_linked(&input,bindings,links,arena,(size_t)plan.image_bytes+CW_STACK+dllbytes,
                               m,s,launch,heap,heap_limit);
        for(j=0;j<linkcount;j++)free(links->files[j].bytes);
    }else{
        status=cw_load_app(&input,0,arena,(size_t)plan.image_bytes+CW_STACK,m,profile,bindings);
        if(!status)status=cw_attach_services(m,s,launch,heap,heap_limit);
    }
    if(!status && dll){
        dllimage=malloc(dllbytes);
        status=cw_attach_dll(m,&library,dll,dllimage,dllbytes);
        free(library.bytes);
    }
    if(!status && (capture || stream)) {
        const char *error=stream?cw_stream_stdio(m,stream):cw_capture_stdin(m,0);
        if(error)sysfatal("%s",error);
    }
    if(!status && console)s->standard_input->console=1;
    if(!status && pool)status=records?cw_crt_record_open(m):cw_crt_pool_open(m,pool);
    if(!status && input_count){
        const char *error=cw_attach_inputs(m,inputs,input_count);
        if(error)sysfatal("%s",error);
    }
    if(root && !status) {
        ns=mallocz(sizeof(*ns),1);if(!ns)sysfatal("namespace state");
        if(syncpath) {
            snprint(capability,sizeof capability,"%s/.ryzova-sync-v1",root);
            if(strcmp(capability,syncpath))sysfatal("sync capability must belong to grant root");
            syncfd=open(syncpath,ORDWR);if(syncfd<0)sysfatal("storage barrier capability: %r");
        }
        provider=cw_file_native_new(root,syncfd);if(syncfd>=0)close(syncfd);
        if(!provider)sysfatal("directory capability: %r");
        memset(&grant,0,sizeof grant);strcpy(grant.ref,"work");grant.drive='C';grant.rights=rights;
        status=cw_attach_files(m,ns,&grant,1,cw_file_native_ops(),provider);
    }
    owned=input.size+dllbytes+(links?sizeof(*links):0)+(dll?sizeof(*dll):0)+plan.image_bytes+CW_STACK+heap_limit+sizeof(*m)+sizeof(*s)+sizeof(*launch)+(ns?sizeof(*ns):0)
        +(s->standard_input?sizeof(*s->standard_input):0);
    if(!status && profile){randomfd=open("/dev/random",OREAD);if(randomfd>=0){s->random_read=random_bytes;s->random_context=&randomfd;}}
    if(!status){
        if(slices)status=cw_run_slices(m,budget,slices);
        else if(batch)status=cw_run_batches(m,&input,launch,budget,batch);
        else status=cw_run(m,budget);
    }
    if(randomfd>=0)close(randomfd);
    if(input_count)cw_release_inputs(m);
    if(pool)cw_crt_pool_close(s);
    if(stream && s->standard_input && s->standard_input->fault)
        sysfatal("%s",s->standard_input->fault);
    for(i=0;i<heap_limit/4096;i++)if(s->protection[i]&128)committed+=4096;
    if(stdio){
        if(cw_present && status)
            exits(smprint("Windows status=%d pc=%llux import=%ud",status,m->last_guest_ip,m->stop_import));
        if(useargv && status==CW_UNIMPLEMENTED){
            char module[64],symbol[128];
            if(cw_import_label(input.bytes,&plan,m->stop_import,module,symbol))
                sysfatal("unimplemented Windows import %s!%s (slot %ud)",module,symbol,m->stop_import);
            sysfatal("unimplemented Windows import at slot %ud",m->stop_import);
        }
        if(slices && status==CW_BUDGET)
            sysfatal("guest stopped: instruction-budget after %ud steps",m->instructions);
        if(status || !m->exited)sysfatal("guest stopped: %s",cw_status_name(status));
        for(i=0;i<2;i++)
            if(s->output_bytes[i] && write(i+1,s->output[i],s->output_bytes[i])!=s->output_bytes[i])
                sysfatal("write guest stream: %r");
        exits(m->exit_code ? smprint("guest exit %ud",m->exit_code) : nil);
    }
    print("CW_NATIVE status=%d executed=%d exited=%d code=%ud steps=%ud stop=%s ip=%llud owned=%llud guest=%ud open=%ud peak_handles=%ud heap=%ud error=%ud flushes=%ud rights=%ud read_bytes=%llud write_bytes=%llud profile=%ud stop_import=%ud\n",status,m->instructions!=0,m->exited,m->exit_code,m->instructions,cw_status_name(status),m->last_guest_ip,(uvlong)owned,plan.image_bytes+CW_STACK+4096+heap_limit+dllbytes,provider?cw_file_native_open_count(provider):0,provider?cw_file_native_peak_count(provider):0,committed,s->last_error,provider?cw_file_native_sync_count(provider):0,
          s->files?ns->mounts[0].rights:0,
          (uvlong)(provider?cw_file_native_read_bytes(provider):0),
          (uvlong)(provider?cw_file_native_write_bytes(provider):0),
          m->plan.profile_flags,m->stop_import);
    print("CW_PROFILE flags=%ud unresolved=%ud stop_import=%ud\n",profile,plan.unresolved_imports,m->stop_import);
    print("CW_OUT ");for(i=0;i<(int)s->output_bytes[0];i++)print("%02ux",s->output[0][i]);print("\nCW_ERR ");for(i=0;i<(int)s->output_bytes[1];i++)print("%02ux",s->output[1][i]);print("\n");
    for(i=0;i<CW_API_COUNT;i++)if(s->calls[i])print("CW_CALL %s %ud\n",cw_api_name(i),s->calls[i]);
    if(links && links->active)print("CW_LINK modules=%ud bytes=%ud\n",links->count,links->bytes);
    free(links);free(dllimage);free(dll);
    cw_files_close_all(m);cw_file_native_destroy(provider);free(ns);free(heap);free(arena);free(launch);free(s->standard_input);free(s);free(m);free(input.bytes);
    exits(status?"guest stopped":nil);
}
