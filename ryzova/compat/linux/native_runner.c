/* SPDX-License-Identifier: GPL-3.0-only */
/* Native Plan 9 user-space application; interprets a bounded Linux ELF subset. */
#include "jobs.h"
#include <ryzdisplay.h>
#include "x11.h"
#include "segment_io.h"
#include "paged_runner.h"
#include <libsec.h>
#include "network_plan9.h"
#include "resource_plan9.h"
#include "resource_cli.h"
#include "resource_hjfs.h"
#include "console.h"
/* Release only whole interior pages. Never touch malloc metadata. */
static void
discard_pages(unsigned char *p,size_t bytes)
{
    size_t skip=(RYZ_PAGE-(uintptr)p%RYZ_PAGE)%RYZ_PAGE;
    if(bytes>=skip+RYZ_PAGE)
        segfree(p+skip,(bytes-skip)&~(size_t)(RYZ_PAGE-1));
}
#define IMAGE_LIMIT (1024U * 1024U)

static unsigned char *
readbuffer(int fd,size_t limit,size_t *size)
{
    unsigned char *bytes;long n;
    bytes=malloc(limit+1);if(bytes==nil)sysfatal("allocate image: %r");
    *size=0;
    while(*size<limit+1){n=read(fd,bytes+*size,limit+1-*size);if(n<0)sysfatal("read executable grant: %r");if(!n)break;*size+=n;}
    close(fd);if(*size==0 || *size>limit)sysfatal("executable grant exceeds image limit");return bytes;
}

static unsigned char *
readimage(char *path,size_t limit,size_t *size)
{
    int fd=open(path,OREAD);
    if(fd<0)sysfatal("open executable grant: %r");
    return readbuffer(fd,limit,size);
}

static int64_t
output(void *context, int fd, const unsigned char *bytes, size_t size)
{
    USED(context);
    if(fd>=0 && fd<3 && !network_stdio[fd])return -1;
    return write(fd, bytes, size);
}

static int64_t entropy(void *context,unsigned char *bytes,size_t size)
{
    (void)context;genrandom(bytes,(int)size);return (int64_t)size;
}
void
main(int argc, char **argv)
{
    int fd, status, filemode, processmode, jobsmode, argi;
    const char *env[RYZ_PROCESS_ARGS];
    char *grant_text[RYZ_PROCESS_ARGS],*eq;
    RyzLinuxExec grants[RYZ_PROCESS_ARGS];
    int drive=0, imagefd,profile,hjfs=0,syncfd=-1;
    Dir *info;
    RyzElf64Source backing;
    size_t gi;
    ResourceCLI *resources;
    RyzJobConfig config;RyzFilesystemResources filesystem;char *stateinpath=nil,*stateoutpath=nil;unsigned char *statein=nil,*stateout=nil;
    RyzNetworkResources network;RyzNetworkGrant network_grants[RYZ_NETWORK_GRANTS];NetworkHost network_hosts[RYZ_NETWORK_GRANTS];
    RyzProcessArgs args;
    long n;
    size_t used, image_limit, arena_limit;
    unsigned char *image, *arena, *input, *fileout;
    char *imagepath, *inputpath;
    RyzLinuxFiles files;
    RyzVmResult result;

    if(argc>2 && !strcmp(argv[1],"-G")){ryz_linux_present=ryzdisplay;x11enable();argc--;argv++;}
    if(argc>=2 && (!strcmp(argv[1],"--demand") || !strcmp(argv[1],"--paged") || !strcmp(argv[1],"--paged-stdin"))){
        if(ryz_linux_present && !strcmp(argv[1],"--demand"))sysfatal("demand requires terminal mode");
        if(ryz_linux_present && !strcmp(argv[1],"--paged-stdin"))sysfatal("stdin requires terminal mode");
        if(paged_run(argc,argv,output))exits("paged");
        exits(nil);
    }
    memset(&network,0,sizeof network);memset(network_grants,0,sizeof network_grants);network.grants=network_grants;network.now_ns=network_now;network.wait=network_wait;
    resources=malloc(sizeof(*resources));if(!resources)sysfatal("allocate resource configuration");memset(resources,0,sizeof(*resources));
    memset(&filesystem,0,sizeof filesystem);
    filemode=processmode=jobsmode=0;
    memset(&config,0,sizeof(config));config.random=entropy;config.execs=grants;memset(grants,0,sizeof(grants)); inputpath=nil; argi=1;
    memset(&args,0,sizeof args);
    while(argi<argc){
        if(strcmp(argv[argi],"--drive")==0){drive=1;argi++;}
        else if(strcmp(argv[argi],"-M")==0 && argi+1<argc && resources->resources.count<RYZ_FS_MOUNTS){resources->mounts_text[resources->resources.count++]=argv[argi+1];argi+=2;}
        else if(strcmp(argv[argi],"-A")==0 && argi+1<argc && resources->resources.view_count<16){resources->views_text[resources->resources.view_count++]=argv[argi+1];argi+=2;}
        else if(strcmp(argv[argi],"-K")==0 && argi+1<argc && !resources->control){resources->control=argv[argi+1];argi+=2;}
        else if(!strcmp(argv[argi],"--store-lock")){
            if(resources->store_path || argi+1>=argc || argv[argi+1][0]!='/')sysfatal("invalid store lock");
            resources->store_path=argv[argi+1];argi+=2;
        }
        else if(!strcmp(argv[argi],"--volume-cache")){
            if(resources->cache_volume)sysfatal("duplicate volume cache");
            resources->cache_volume=1;argi++;
        }
        else if(!strcmp(argv[argi],"--volume-wait") || !strcmp(argv[argi],"--volume-retry")){
            if(resources->wait_volume)sysfatal("duplicate wait option");
            resources->wait_volume=!strcmp(argv[argi],"--volume-retry")?2:1;argi++;
        }
        else if(!strcmp(argv[argi],"--volume")){
            if(resources->volume)sysfatal("duplicate volume");
            resources->volume=1;argi++;
        }
        else if(!strcmp(argv[argi],"--wal-index")){
            if(argi+1>=argc || resources->resources.wal_index)sysfatal("invalid wal index");
            resources->resources.wal_index=argv[argi+1];argi+=2;
        }
        else if(!strcmp(argv[argi],"--store-mib")){
            if(argi+1>=argc || !resource_cli_mib(resources,argv[argi+1]))sysfatal("invalid store MiB");
            argi+=2;
        }
        else if(!strcmp(argv[argi],"--hjfs-sync")){
            if(hjfs)sysfatal("duplicate hjfs sync option");
            hjfs=1;argi++;
        }
        else if(!strcmp(argv[argi],"--job-locks")){
            if(config.job_locks)sysfatal("invalid job locks option");
            config.job_locks=1;argi++;
        }
        else if(!strcmp(argv[argi],"--console")){
            if(config.terminal)sysfatal("duplicate console option");
            config.terminal=&console_port;config.console_echoed=1;argi++;
        }
        else if(strcmp(argv[argi],"-r")==0){config.root_tree=1;jobsmode=processmode=1;argi++;}
        else if(strcmp(argv[argi],"-j")==0){jobsmode=processmode=1;argi++;}
        else if(strcmp(argv[argi],"-B")==0 && argi+1<argc){if(!ryz_job_arena(&config,argv[argi+1]))sysfatal("invalid aggregate arena budget");argi+=2;}
        else if(argi+1<argc && (profile=ryz_job_profile(argv[argi]))>=0){
            if(!ryz_job_budget(&config,argv[argi+1],(unsigned int)profile))sysfatal("invalid instruction budget");
            argi+=2;
        }else if(strcmp(argv[argi],"-n")==0 && argi+1<argc && network.count<RYZ_NETWORK_GRANTS){
            if(!network_parse(argv[argi+1],&network_grants[network.count],&network_hosts[network.count]))sysfatal("invalid TCP resource grant");
            network.count++;argi+=2;
        }else if(strcmp(argv[argi],"-t")==0 && argi+1<argc){char *end;ulong value=strtoul(argv[argi+1],&end,10);if(*end || !value || value>10000)sysfatal("invalid network time budget");network.wall_milliseconds=(unsigned int)value;argi+=2;
        }else if(strcmp(argv[argi],"-R")==0 && argi+1<argc && !stateinpath){stateinpath=argv[argi+1];argi+=2;
        }else if(strcmp(argv[argi],"-W")==0 && argi+1<argc && !stateoutpath){stateoutpath=argv[argi+1];argi+=2;
        }else if(strcmp(argv[argi],"-x")==0 && argi+1<argc && config.exec_count<RYZ_PROCESS_ARGS){grant_text[config.exec_count++]=argv[argi+1];argi+=2;}
        else if(strcmp(argv[argi],"-p")==0){ processmode=1; argi++; }
        else if(strcmp(argv[argi],"-i")==0 && argi+1<argc && !filemode){
            filemode=1; inputpath=argv[argi+1]; argi+=2;
        }else if(strcmp(argv[argi],"-e")==0 && argi+1<argc && args.envc<RYZ_PROCESS_ARGS){
            env[args.envc++]=argv[argi+1]; argi+=2;
        }else if(strcmp(argv[argi],"--")==0){ argi++; break; }
        else break;
    }
    if(config.arena_bytes_max>(config.large>=RYZ_VM_PROFILE?RYZ_PROFILE_SPAN(config.large):150994944U))sysfatal("invalid aggregate arena budget");
    if(resources->resources.wal_index && !resources->resources.store_mib)sysfatal("wal index requires --store-mib");
    if(resources->resources.store_mib && (!resources->store_path || config.large!=RYZ_COW_PROFILE))
        sysfatal("store MiB requires --store-lock and --vm-cow");
    if(!resource_cli_volume_valid(resources) || (resources->volume && hjfs))
        sysfatal("volume requires --store-mib 16, 160, 576, 1152, 2304, 4608, 9216 or 18432 and excludes --hjfs-sync");
    if(hjfs && !resources->store_path)sysfatal("hjfs sync requires --store-lock");
    if(config.large>=RYZ_VM_PROFILE)config.release=discard_pages;
    if(argi>=argc || (config.terminal && (!config.large || network.count || ryz_linux_present)) ||
       (network.wall_milliseconds && !network.count) ||
       ((config.exec_count || config.max_steps || config.arena_bytes_max || stateinpath ||
         stateoutpath || network.count || network.wall_milliseconds) && !jobsmode) ||
       (!processmode && (argc-argi!=1 || args.envc!=0))){
        fprint(2, "usage: compact-linux [--drive] [-b steps | (--large | --app | --vm | --vm-fork | --vm-cow) steps [--console]] [-r [-M rights:guest=host-dir] [-A guest-exec:read-mask:write-mask] [-K revoke-control] [--job-locks [--store-lock guest-mount [--store-mib 2..8|16|160|576|1152|2304|4608|9216|18432 [--volume [--volume-wait|--volume-retry] [--volume-cache]] [--wal-index name-shm]] [--hjfs-sync]]]] [-p | -j [-x guest-path[=host-ELF]] [-B arena-bytes]] [-n guest-IP:port=tcp!host!port] [-t network-ms] [-R snapshot-in] [-W new-snapshot-out] [-e KEY=VALUE] [-i input-file] ELF [args...]\n");
        exits("usage");
    }
    if(rfork(RFNAMEG|RFENVG) < 0)
        sysfatal("private process namespace: %r");
    /* The guest scalar SSE subset uses round-to-nearest and masked exceptions. */
    setfcr(FPRNR);
    if(network.count){network_prepare();config.network=&network;}
    if(stateinpath || stateoutpath)config.filesystem=&filesystem;
    if(stateinpath){statein=readimage(stateinpath,RYZ_FS_SNAPSHOT_MAX,&filesystem.input_size);filesystem.input=statein;}
    if(stateoutpath){stateout=malloc(RYZ_FS_SNAPSHOT_MAX);if(!stateout)sysfatal("allocate filesystem export: %r");filesystem.output=stateout;filesystem.output_capacity=RYZ_FS_SNAPSHOT_MAX;}
    imagepath=argv[argi];
    args.argv=(const char *const *)(argv+argi); args.argc=argc-argi;
    args.envp=env;
    input = fileout = nil;
    memset(&files, 0, sizeof files);
    image_limit=processmode?RYZ_PROCESS_IMAGE_MAX:IMAGE_LIMIT;
    arena_limit=processmode?ryz_job_span(&config):RYZ_VM_MAX_SPAN;
    imagefd=open(imagepath,OREAD);
    if(imagefd<0)sysfatal("open executable grant: %r");
    info=drive && jobsmode?dirfstat(imagefd):nil;
    if(info && info->length>image_limit && info->length>0){
        for(gi=0;gi<config.exec_count;gi++)
            if(config.large<RYZ_APP_PROFILE || !strchr(grant_text[gi],'='))
                sysfatal("large ELF cannot be reused as an exec grant");
        backing.length=info->length;
        backing.context=&imagefd;
        backing.read=read_segment;
        config.source=&backing;
        used=RYZ_PAGE;
        image=malloc(used);
        if(!image || !read_segment(&imagefd,0,image,used))sysfatal("read ELF header page");
    }else
        image=readbuffer(imagefd,image_limit,&used);
    free(info);
    if(drive){
        if(used<4 || memcmp(image,"\177ELF",4))sysfatal("expected Linux ELF executable");
        if(used<64)sysfatal("truncated ELF64 header");
        if(image[4]!=2 || image[5]!=1)
            sysfatal("expected little-endian AMD64 ELF64");
        if(image[18]!=62 || image[19]!=0)sysfatal("unsupported ELF machine: expected AMD64");
    }
    arena=config.large>=RYZ_VM_PROFILE?mallocalign(arena_limit,RYZ_PAGE,0,0):malloc(arena_limit);
    if(arena==nil)sysfatal("allocate bounded runtime: %r");
    for(gi=0;gi<config.exec_count;gi++){
        grants[gi].path=grant_text[gi];eq=strchr(grant_text[gi],'=');
        if(eq){
            *eq=0;if(eq[1]==0)sysfatal("empty executable grant path");
            grants[gi].image=readimage(eq+1,RYZ_PROCESS_IMAGE_MAX,&grants[gi].size);
        }else{grants[gi].image=image;grants[gi].size=used;}
    }
    if(resources->store_path && !config.job_locks)sysfatal("store lock requires --job-locks");
    if(config.job_locks && !resources->resources.count)sysfatal("invalid job locks option");
    if(resources->resources.count && !config.root_tree)sysfatal("mounts require -r");
    if(resources->resources.count){if(!resource_cli_prepare(resources)){resource_cli_close(resources);sysfatal(resources->store_path ? "store lock unavailable or invalid grant" : "invalid filesystem resource grant");}config.resources=&resources->resources;}
    else if(resources->resources.view_count || resources->control)sysfatal("filesystem options require a mount");
    if(hjfs){
        /* Only the trusted launcher can select this local service. */
        if(!(resources->mounts[resources->resources.store-1].rights&RYZ_FS_WRITE))
            sysfatal("hjfs sync requires a writable store");
        syncfd=open("/srv/hjfs.cmd",OWRITE);
        if(syncfd<0)sysfatal("open hjfs sync service: %r");
    }
    if(filemode){
        input = malloc(RYZ_LINUX_FILE_MAX + 1);
        fileout = malloc(RYZ_LINUX_FILE_MAX);
        if(input == nil || fileout == nil)
            sysfatal("allocate file resources: %r");
        fd = open(inputpath, OREAD);
        if(fd < 0)
            sysfatal("open input grant: %r");
        files.input_size = 0;
        while(files.input_size < RYZ_LINUX_FILE_MAX + 1){
            n = read(fd, input + files.input_size, RYZ_LINUX_FILE_MAX + 1 - files.input_size);
            if(n < 0)
                sysfatal("read input grant: %r");
            if(n == 0)
                break;
            files.input_size += n;
        }
        close(fd);
        if(files.input_size > RYZ_LINUX_FILE_MAX)
            sysfatal("input resource exceeds 65536 bytes");
        files.input = input;
        files.output = fileout;
        files.output_capacity = RYZ_LINUX_FILE_MAX;
        if(jobsmode)
            status=ryz_vm_run_jobs_elf(image,used,arena,arena_limit,&files,&args,&config,output,nil,&result);
        else if(processmode)
            status=ryz_vm_run_process_elf(image,used,arena,arena_limit,&files,&args,output,nil,&result);
        else
            status = ryz_vm_run_file_elf(image, used, arena, RYZ_VM_MAX_SPAN,
                                         &files, output, nil, &result);
        if(status == RYZ_VM_OK && result.exited && result.exit_status == 0){
            used = 0;
            while(used < files.output_size){
                n = write(1, fileout + used, files.output_size - used);
                if(n <= 0)
                    sysfatal("export output: %r");
                used += n;
            }
        }
        fprint(2, "COMPACT_FILES_RESULT bytes=%ud profile=files-v1\n", (uint)files.output_size);
    }else if(jobsmode)
        status=ryz_vm_run_jobs_elf(image,used,arena,arena_limit,nil,&args,&config,output,nil,&result);
    else if(processmode)
        status=ryz_vm_run_process_elf(image,used,arena,arena_limit,nil,&args,output,nil,&result);
    else
        status = ryz_vm_run_static_elf(image, used, arena, RYZ_VM_MAX_SPAN,
                                      output, nil, &result);
    if(config.source)close(imagefd);
    fprint(2, "COMPACT_LINUX_RESULT status=%d exited=%d exit=%ud steps=%ud syscalls=%ud\n",
        status, result.exited, (uint)result.exit_status,
        (uint)result.executed_steps, (uint)result.syscall_count);
    if(jobsmode)fprint(2,"COMPACT_JOBS_STATS forks=%ud execs=%ud peak=%ud blocked=%ud pipebytes=%llud\n",(uint)result.forks,(uint)result.execs,(uint)result.peak_tasks,(uint)result.blocked_syscalls,(uvlong)result.pipe_bytes);
    if(jobsmode)fprint(2,"COMPACT_RESOURCE_STATS arena_peak=%llud shared_peak=%ud\n",(uvlong)result.arena_peak_bytes,(uint)result.shared_peak_pages);
    if(jobsmode && config.large>=RYZ_APP_PROFILE)
        fprint(2,"COMPACT_APP_STATS span=%llud mapped_peak=%llud unmapped=%llud\n",
            (uvlong)arena_limit,(uvlong)result.mapped_peak,(uvlong)result.unmapped_bytes);
    if(jobsmode && config.large>=RYZ_VM_PROFILE)
        fprint(2,"COMPACT_VM_STATS faults=%llud elf=%llud grants=%llud peak_pages=%llud discarded=%llud file_bytes=%llud copied_pages=%llud\n",
            (uvlong)result.vm_faults,(uvlong)result.vm_elf,(uvlong)result.vm_grants,
            (uvlong)result.vm_peak,(uvlong)result.vm_discarded,(uvlong)result.vm_reads,(uvlong)result.vm_copied);
    if(config.large==RYZ_COW_PROFILE)
        fprint(2,"COMPACT_COW_STATS shared_pages=%llud write_copies=%llud read_copies=%llud handoffs=%llud\n",
            (uvlong)result.vm_shared,(uvlong)result.vm_write_copies,
            (uvlong)result.vm_read_copies,(uvlong)result.vm_handoffs);
    if(processmode && status != RYZ_VM_OK)
        fprint(2,"COMPACT_PROCESS_FAULT rip=%llux\n",result.last_rip);
    if(status==RYZ_VM_OK && result.exited && !result.exit_status && !resource_cli_finish(resources))
        sysfatal("volume commit failed");
    if(hjfs && status==RYZ_VM_OK && result.exited && !result.exit_status){
        /* Queue the data flush under the lock. The second request also
         * covers removal of the ORCLOSE marker. The command pipe has
         * no completion reply and must never implement guest fsync. */
        if(write(syncfd,"sync\n",5)!=5)sysfatal("request hjfs data sync");
        if(!hjfs_release(resources->marker,resources->marker_path))
            sysfatal("could not verify store marker release, inspect store before retrying");
        resources->resources.store=0;
        resource_cli_close(resources);
        if(write(syncfd,"sync\n",5)!=5 || close(syncfd)<0)sysfatal("request hjfs directory sync");
        fprint(2,"COMPACT_STORE_SYNC hjfs=requested acknowledged=0 marker_released=1\n");
    }else{
        if(syncfd>=0)close(syncfd);
        resource_cli_close(resources);
    }
    free(resources);
    if(stateoutpath && filesystem.output_size){
        fd=create(stateoutpath,OWRITE|OEXCL,0600);if(fd<0)sysfatal("create new filesystem snapshot (never overwrite): %r");
        used=0;while(used<filesystem.output_size){
            n=write(fd,stateout+used,filesystem.output_size-used);
            if(n<=0){close(fd);remove(stateoutpath);sysfatal("write filesystem snapshot: %r");}
            used+=(size_t)n;
        }
        if(close(fd)<0){remove(stateoutpath);sysfatal("close filesystem snapshot: %r");}
    }
    if(network.count)network_finish();
    free(statein);free(stateout);
    for(gi=0;gi<config.exec_count;gi++)if(grants[gi].image!=image)free((void *)grants[gi].image);
    free(input);
    free(fileout);
    free(arena);
    free(image);
    if(ryz_linux_present && status!=RYZ_VM_OK)
        exits(smprint("Linux status=%d pc=%llux steps=%ud",status,result.last_rip,(uint)result.executed_steps));
    if(drive && status==RYZ_VM_OK && result.exited && result.exit_status)
        exits(smprint("guest exit %ud",(uint)result.exit_status));
    exits(status == RYZ_VM_OK && result.exited && result.exit_status == 0
          ? nil : "guest execution failed");
}
