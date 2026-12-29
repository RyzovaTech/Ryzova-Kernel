/* SPDX-License-Identifier: GPL-3.0-only */
/* Linux-host differential test harness, not native-kernel evidence. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "jobs.h"
#ifdef __linux__
#include <sys/mman.h>
#include <unistd.h>
static void discard_pages(unsigned char *p,size_t bytes)
{
    long page=sysconf(_SC_PAGESIZE);
    size_t skip;
    if(page<=0)return;
    skip=((size_t)page-(size_t)p%(size_t)page)%(size_t)page;
    if(bytes>=skip+(size_t)page)
        (void)madvise(p+skip,(bytes-skip)/(size_t)page*(size_t)page,MADV_DONTNEED);
}
#endif
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include "network_posix.h"
#include "resource_posix.h"
#include "resource_cli.h"
#include "console.h"
#include "segment_io.h"
#include "paged_runner.h"
static int64_t sink(void *context,int fd,const unsigned char *bytes,size_t size)
{
    ssize_t n;(void)context;n=write(fd==2?2:1,bytes,size);return n<0?-1:(int64_t)n;
}
static int64_t entropy(void *context,unsigned char *bytes,size_t size)
{
    FILE *file;size_t n;(void)context;
    file=fopen("/dev/urandom","rb");if(!file)return -1;
    n=fread(bytes,1,size,file);fclose(file);return n==size?(int64_t)n:-1;
}
static int read_grant(RyzLinuxExec *grant,const char *path)
{
    FILE *file=fopen(path,"rb");
    unsigned char *bytes=NULL;
    long length;
    if(!file)return 0;
    if(fseek(file,0,SEEK_END))goto fail;
    length=ftell(file);
    if(length<=0 || length>RYZ_PROCESS_IMAGE_MAX || fseek(file,0,SEEK_SET))goto fail;
    bytes=malloc((size_t)length);
    if(!bytes || fread(bytes,1,(size_t)length,file)!=(size_t)length)goto fail;
    fclose(file);
    grant->image=bytes;grant->size=(size_t)length;
    return 1;
fail:
    fclose(file);free(bytes);
    return 0;
}

int main(int argc,char **argv)
{
    ResourceCLI resources;
    RyzElf64Source backing;
    int imagefd,profile;
    FILE *source_file=NULL;
    const char *input_path=NULL;
    RyzFilesystemResources fs;char *stateinpath=NULL,*stateoutpath=NULL;unsigned char *statein=NULL,*stateout=NULL;
    RyzNetworkResources network;RyzNetworkGrant network_grants[RYZ_NETWORK_GRANTS];NetworkHost network_hosts[RYZ_NETWORK_GRANTS];
    RyzProcessArgs args;RyzJobConfig config;RyzLinuxFiles files;RyzVmResult result;
    char *texts[RYZ_PROCESS_ARGS],*eq;RyzLinuxExec grants[RYZ_PROCESS_ARGS];size_t gi;
    const char *env[]={"FLEX_MODE=test","PATH=/bin"};
    unsigned char *image,*arena,*input=NULL,*out=NULL;FILE *file;long n;int first=1,status,rc=65;
    if(argc>=2 && (!strcmp(argv[1],"--demand") || !strcmp(argv[1],"--paged") || !strcmp(argv[1],"--paged-stdin")))
        return paged_run(argc,argv,sink);
    memset(&network,0,sizeof network);memset(network_grants,0,sizeof network_grants);network.grants=network_grants;network.now_ns=network_now;network.wait=network_wait;
    memset(&resources,0,sizeof resources);
    umask(077);memset(&fs,0,sizeof fs);
    memset(&files,0,sizeof(files));memset(&config,0,sizeof(config));config.random=entropy;
    while(first<argc){
        if(strcmp(argv[first],"-M")==0 && first+1<argc && resources.resources.count<RYZ_FS_MOUNTS){resources.mounts_text[resources.resources.count++]=argv[first+1];first+=2;}
        else if(strcmp(argv[first],"-A")==0 && first+1<argc && resources.resources.view_count<16){resources.views_text[resources.resources.view_count++]=argv[first+1];first+=2;}
        else if(strcmp(argv[first],"-K")==0 && first+1<argc && !resources.control){resources.control=argv[first+1];first+=2;}
        else if(!strcmp(argv[first],"--store-lock")){
            if(resources.store_path || first+1>=argc || argv[first+1][0]!='/')return 64;
            resources.store_path=argv[first+1];first+=2;
        }
        else if(!strcmp(argv[first],"--volume-cache")){
            if(resources.cache_volume)return 64;
            resources.cache_volume=1;first++;
        }
        else if(!strcmp(argv[first],"--volume-wait") || !strcmp(argv[first],"--volume-retry")){
            if(resources.wait_volume)return 64;
            resources.wait_volume=!strcmp(argv[first],"--volume-retry")?2:1;first++;
        }
        else if(!strcmp(argv[first],"--volume")){
            if(resources.volume)return 64;
            resources.volume=1;first++;
        }
        else if(!strcmp(argv[first],"--wal-index")){
            if(first+1>=argc || resources.resources.wal_index)return 64;
            resources.resources.wal_index=argv[first+1];first+=2;
        }
        else if(!strcmp(argv[first],"--store-mib")){
            if(first+1>=argc || !resource_cli_mib(&resources,argv[first+1]))return 64;
            first+=2;
        }
        else if(!strcmp(argv[first],"--job-locks")){
            if(config.job_locks)return 64;
            config.job_locks=1;first++;
        }
        else if(!strcmp(argv[first],"--console")){
            if(config.terminal)return 64;
            config.terminal=&console_port;config.console_echoed=1;first++;
        }
        else if(strcmp(argv[first],"-r")==0){config.root_tree=1;first++;}
        else if(strcmp(argv[first],"-B")==0 && first+1<argc){if(!ryz_job_arena(&config,argv[first+1]))return 64;first+=2;}
        else if(first+1<argc && (profile=ryz_job_profile(argv[first]))>=0){
            if(!ryz_job_budget(&config,argv[first+1],(unsigned int)profile))return 64;
            first+=2;
        }else if(strcmp(argv[first],"-n")==0 && first+1<argc && network.count<RYZ_NETWORK_GRANTS){
            if(!network_parse(argv[first+1],&network_grants[network.count],&network_hosts[network.count]))return 64;
            network.count++;first+=2;
        }else if(strcmp(argv[first],"-t")==0 && first+1<argc){char *end;unsigned long value=strtoul(argv[first+1],&end,10);if(*end || !value || value>10000)return 64;network.wall_milliseconds=(unsigned int)value;first+=2;
        }else if(strcmp(argv[first],"-R")==0 && first+1<argc && !stateinpath){stateinpath=argv[first+1];first+=2;
        }else if(strcmp(argv[first],"-W")==0 && first+1<argc && !stateoutpath){stateoutpath=argv[first+1];first+=2;
        }else if(strcmp(argv[first],"-x")==0 && first+1<argc && config.exec_count<RYZ_PROCESS_ARGS){texts[config.exec_count++]=argv[first+1];first+=2;}
        else if(strcmp(argv[first],"-i")==0 && first+1<argc && !input_path){
            input_path=argv[first+1];first+=2;
        }else break;
    }
    /* Reject contradictory grants before opening inputs or allocating the
     * ELF and arena. Usage errors must also be clean under leak checking. */
    if(!resource_cli_volume_valid(&resources))return 64;
    if(resources.resources.wal_index && !resources.resources.store_mib)return 64;
    if(resources.resources.store_mib && (!resources.store_path || config.large!=RYZ_COW_PROFILE))return 64;
    if(resources.store_path && !config.job_locks)return 64;
    if(!resources.resources.count && (config.job_locks || resources.resources.view_count || resources.control))return 64;
    if(resources.resources.count && !config.root_tree)return 64;
    if(first>=argc || (config.terminal && (!config.large || network.count)) || (network.wall_milliseconds && !network.count))return 64;
    if(config.arena_bytes_max>(config.large>=RYZ_VM_PROFILE?RYZ_PROFILE_SPAN(config.large):150994944U))return 64;
#ifdef __linux__
    if(config.large>=RYZ_VM_PROFILE)config.release=discard_pages;
#endif
    if(resources.store_path && !resource_cli_prepare(&resources)){
        resource_cli_close(&resources);
        fprintf(stderr,"store lock unavailable or invalid grant\n");
        return 75;
    }
    if(input_path){
        file=fopen(input_path,"rb");if(!file)return 65;
        input=malloc(RYZ_LINUX_FILE_MAX+1);out=malloc(RYZ_LINUX_FILE_MAX);
        if(!input || !out){free(input);free(out);fclose(file);return 65;}
        files.input_size=fread(input,1,RYZ_LINUX_FILE_MAX+1,file);
        if(ferror(file) || files.input_size>RYZ_LINUX_FILE_MAX){
            free(input);free(out);fclose(file);return 65;
        }
        fclose(file);files.input=input;files.output=out;files.output_capacity=RYZ_LINUX_FILE_MAX;
    }
    if(network.count)config.network=&network;
    if(stateinpath || stateoutpath)config.filesystem=&fs;
    if(stateinpath){
        file=fopen(stateinpath,"rb");if(!file || fseek(file,0,SEEK_END))return 65;
        n=ftell(file);if(n<=0 || n>RYZ_FS_SNAPSHOT_MAX || fseek(file,0,SEEK_SET))return 65;
        statein=malloc((size_t)n);if(!statein || fread(statein,1,(size_t)n,file)!=(size_t)n)return 65;
        fclose(file);fs.input=statein;fs.input_size=(size_t)n;
    }
    if(stateoutpath){stateout=malloc(RYZ_FS_SNAPSHOT_MAX);if(!stateout)return 65;fs.output=stateout;fs.output_capacity=RYZ_FS_SNAPSHOT_MAX;}
    config.execs=grants;file=fopen(argv[first],"rb");if(!file || fseek(file,0,SEEK_END))return 65;
    n=ftell(file);if(n<=0 || fseek(file,0,SEEK_SET))return 65;
    if(n>RYZ_PROCESS_IMAGE_MAX){
        for(gi=0;gi<config.exec_count;gi++){
            if(config.large<RYZ_APP_PROFILE || !strchr(texts[gi],'=')){
                fclose(file);return 65;
            }
        }
        source_file=file;
        imagefd=fileno(file);
        backing.length=(uint64_t)n;
        backing.context=&imagefd;
        backing.read=read_segment;
        config.source=&backing;
        n=RYZ_PAGE;
    }
    image=malloc((size_t)n);
    if(config.large>=RYZ_VM_PROFILE){
        if(posix_memalign((void **)&arena,RYZ_PAGE,ryz_job_span(&config)))return 65;
    }else arena=malloc(ryz_job_span(&config));
    if(!image || !arena)return 65;
    if(fread(image,1,(size_t)n,file)!=(size_t)n)return 65;
    if(!config.source)fclose(file);
    args.argv=(const char *const *)(argv+first);args.argc=(size_t)(argc-first);args.envp=env;args.envc=2;
    for(gi=0;gi<config.exec_count;gi++){
        grants[gi].path=texts[gi];eq=strchr(texts[gi],'=');
        if(eq){
            *eq=0;
            if(!read_grant(&grants[gi],eq+1)){
                config.exec_count=gi;
                goto cleanup;
            }
        }else{grants[gi].image=image;grants[gi].size=(size_t)n;}
    }
    if(resources.resources.count){if(!resources.store_path && !resource_cli_prepare(&resources)){resource_cli_close(&resources);return 65;}config.resources=&resources.resources;}
    status=ryz_vm_run_jobs_elf(image,(size_t)n,arena,ryz_job_span(&config),input?&files:NULL,&args,&config,sink,NULL,&result);
    fprintf(stderr,"COMPACT_JOBS_RESULT status=%d exited=%d exit=%u steps=%u syscalls=%u forks=%u execs=%u peak=%u blocked=%u pipebytes=%llu rip=%llx\n",status,result.exited,(unsigned)result.exit_status,(unsigned)result.executed_steps,(unsigned)result.syscall_count,(unsigned)result.forks,(unsigned)result.execs,(unsigned)result.peak_tasks,(unsigned)result.blocked_syscalls,(unsigned long long)result.pipe_bytes,(unsigned long long)result.last_rip);
    fprintf(stderr,"COMPACT_RESOURCE_STATS arena_peak=%llu shared_peak=%u\n",(unsigned long long)result.arena_peak_bytes,(unsigned)result.shared_peak_pages);
    if(config.large>=RYZ_APP_PROFILE)
        fprintf(stderr,"COMPACT_APP_STATS span=%llu mapped_peak=%llu unmapped=%llu\n",
                (unsigned long long)ryz_job_span(&config),(unsigned long long)result.mapped_peak,
                (unsigned long long)result.unmapped_bytes);
    if(config.large>=RYZ_VM_PROFILE)
        fprintf(stderr,"COMPACT_VM_STATS faults=%llu elf=%llu grants=%llu peak_pages=%llu discarded=%llu file_bytes=%llu copied_pages=%llu\n",
                (unsigned long long)result.vm_faults,(unsigned long long)result.vm_elf,
                (unsigned long long)result.vm_grants,(unsigned long long)result.vm_peak,
                (unsigned long long)result.vm_discarded,(unsigned long long)result.vm_reads,(unsigned long long)result.vm_copied);
    if(config.large==RYZ_COW_PROFILE)
        fprintf(stderr,"COMPACT_COW_STATS shared_pages=%llu write_copies=%llu read_copies=%llu handoffs=%llu\n",
            (unsigned long long)result.vm_shared,(unsigned long long)result.vm_write_copies,
            (unsigned long long)result.vm_read_copies,(unsigned long long)result.vm_handoffs);
    if(status==RYZ_VM_OK && result.exited && result.exit_status==0 && files.output_size)fwrite(out,1,files.output_size,stdout);
    if(stateoutpath && fs.output_size){
        file=fopen(stateoutpath,"wx");if(!file)return 65;
        if(fwrite(fs.output,1,fs.output_size,file)!=fs.output_size){fclose(file);remove(stateoutpath);return 65;}
        if(fclose(file)){remove(stateoutpath);return 65;}
    }
    rc=status==RYZ_VM_OK && result.exited && result.exit_status==0?0:2;
    if(!rc && !resource_cli_finish(&resources))rc=74;
cleanup:
    if(source_file)fclose(source_file);
    resource_cli_close(&resources);
    free(statein);free(stateout);
    for(gi=0;gi<config.exec_count;gi++)if(grants[gi].image!=image)free((void *)grants[gi].image);
    free(image);free(arena);free(input);free(out);return rc;
}
