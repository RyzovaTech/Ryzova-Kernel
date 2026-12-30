/* SPDX-License-Identifier: GPL-3.0-only */
#define M33_SHELL 1
#include "m20_demand.h"
#include "m8_start.h"
#include "m8_stdin.h"
#include "grant.h"
#include <ryzdisplay.h>
#include "universal.h"
#include "bundle.h"
#include "m8_parallel.h"

static unsigned char *
read_file(char *path, unsigned int *size, unsigned int limit, int empty_ok)
{
    int fd;
    long bytes;
    unsigned char *data;
    Dir *d;
    FatOffset base,size64;
    int selected;
    fd = open(path, OREAD);
    if(fd<0)
        sysfatal("open %s: %r", path);
    data = malloc(limit+1);
    if(!data)
        sysfatal("allocate bounded file buffer");
    if(!empty_ok){
        d=dirfstat(fd);
        if(d && (d->mode&DMDIR)){
            mac_bundle_select(path, fd, d);
            free(d);
            d=dirfstat(fd);
        }
        if(!d || d->length<0 || (d->mode&DMDIR))sysfatal("invalid Mach-O file");
        selected=fat_select(fd,d->length,limit,&base,&size64);
        free(d);
        if(selected<0)sysfatal("invalid or unsupported universal Mach-O");
        if(selected){
            if(!fat_read(fd,base,data,size64))sysfatal("short universal Mach-O slice");
            close(fd);
            *size=size64;
            return data;
        }
    }
    bytes = readn(fd, data, limit+1);
    close(fd);
    if(bytes<0 || (!bytes && !empty_ok) || bytes>limit)
        sysfatal("read bounded file %s: %r", path);
    *size = bytes;
    return data;
}

void
main(int argc, char **argv)
{
    static const char *query[] = {
        "jq", "-c", "{count: (.items | length), sum: (.items | add)}", "input.json"
    };
    static const Mac9Journal journal = {
        mac_grant_journal_open, mac_grant_journal_close,
        mac_grant_journal_remove, mac_grant_journal_sync
    };
    int barrier = -1, mib;
    char *barrier_path = nil;
    int fd, status, version = 0, redirected = 0, live = 0, at, guest_argc = 0;
    unsigned int image_bytes, input_bytes = 0;
    unsigned char *image, *arena, *input = nil;
    const char *alias = nil, *error;
    char *image_path = nil, *input_path = nil;
    const char *const *guest_argv = nil;
    int workers = 0, objc = 0;
    Mac14Input libs[Mac14Libraries];
    unsigned int count = 0, i, remaining;
    char *library[Mac14Libraries];
    uvlong guard;
    Mac8Stop result;
    Mac9Stream io;
    Mac9Database database;
    char *database_dir = nil;

    if(argc>2 && !strcmp(argv[1],"-G")){cw_present=ryzdisplay;argc--;argv++;}
    if(argc>=2 && !strcmp(argv[1],"--demand")){
        if(m20_run(argc-2,argv+2))exits("demand");
        exits(nil);
    }
    if(argc>2 && !strcmp(argv[1],"--memory")){
        mib = ryzmem_mib(argv[2]);
        if(!mib || ryzmem_bytes(mib)<Mac8ArenaBytes)
            sysfatal("guest memory admission");
        argc -= 2;
        argv += 2;
    }
    if(argc==3 && !strcmp(argv[1], "--version")){
        version = 1;
        image_path = argv[2];
    }else if(argc==4 && !strcmp(argv[1], "--query")){
        image_path = argv[2];
        alias = "input.json";
        input_path = argv[3];
        guest_argc = nelem(query);
        guest_argv = query;
    }else if(argc>=5 && (!strcmp(argv[1], "--objc") || !strcmp(argv[1], "--run") || !strcmp(argv[1], "--stdin") ||
                          !strcmp(argv[1], "--stream") || !strcmp(argv[1], "--parallel"))){
        if(!strcmp(argv[1], "--parallel")){
            if(argc<7 || argv[2][0]<'2' || argv[2][0]>'4' || argv[2][1] || strcmp(argv[3], "--stdin"))
                sysfatal("expected --parallel 2|3|4 --stdin IMAGE -- ARGV0 [ARG ...]");
            workers = argv[2][0]-'0';
            argc -= 2;
            argv += 2;
        }
        at = 2;
        live = !strcmp(argv[1], "--stream");
        objc = !strcmp(argv[1], "--objc");
        if(objc && cw_present)sysfatal("objc requires terminal mode");
        if(live || !strcmp(argv[1], "--stdin")){
            if(cw_present)
                sysfatal("stdin requires terminal mode");
            redirected = !live;
        }
        else if(objc || !strcmp(argv[at], "--dylib")){
            while(at<argc && !strcmp(argv[at], "--dylib")){
                if(cw_present || count>=Mac14Libraries || at+1>=argc)
                    sysfatal("dyld: expected one or two libraries in terminal mode");
                library[count++] = argv[at+1];
                at += 2;
            }
            if(objc && at<argc && !strcmp(argv[at],"--stdin")){
                redirected=1;
                at++;
            }
        }
        else if(argc>=8 && !strcmp(argv[at], "--read-only")){
            alias = argv[at+1];
            input_path = argv[at+2];
            if(!mac9_grant_name(alias))
                sysfatal("invalid read-only guest basename");
            at += 3;
        }
        else if(argc>=8 && !strcmp(argv[at], "--database")){
            database.name = argv[at+1];
            database_dir = argv[at+2];
            at += 3;
        }
        else if(argc>=9 && !strcmp(argv[at], "--database-journal")){
            database.name = argv[at+1];
            database_dir = argv[at+2];
            barrier_path = argv[at+3];
            at += 4;
        }
        if(argc-at<3 || strcmp(argv[at+1], "--") || !argv[at+2][0])
            sysfatal("expected MACH-O|BUNDLE.app -- ARGV0 [ARG ...]");
        image_path = argv[at];
        guest_argc = argc-at-2;
        guest_argv = (const char *const *)(argv+at+2);
    }else
        sysfatal("usage: compact-macos-m8 [--memory MIB] (--stream | --stdin | --objc [--dylib FILE ...] [--stdin] | --run [--dylib FILE ... | --read-only NAME FILE | --database NAME DIR | --database-journal NAME DIR BARRIER]) MACH-O|BUNDLE.app -- ARGV0 [ARG ...]");
    image = read_file(image_path, &image_bytes, Mac8Limit, 0);
    if(image_bytes<4 || memcmp(image,"\xcf\xfa\xed\xfe",4))
        sysfatal("expected 64-bit little-endian Mach-O");
    if(image_bytes<32)sysfatal("truncated Mach-O64 header");
    if(memcmp(image+4,"\x07\x00\x00\x01",4) && memcmp(image+4,"\x0c\x00\x00\x01",4))
        sysfatal("unsupported Mach-O CPU (expected x86-64 or arm64)");
    remaining = Mac8Limit-image_bytes;
    for(i=0;i<count;i++){
        libs[i].bytes = read_file(library[i], &libs[i].size, remaining, 0);
        remaining -= libs[i].size;
    }
    if(input_path)
        input = read_file(input_path, &input_bytes, Mac8InputLimit, 1);
    if(redirected){
        error = stdin_snapshot(&input, &input_bytes);
        if(error)
            sysfatal("%s", error);
    }
    arena = malloc(Mac8ArenaBytes);
    if(!arena)
        sysfatal("allocate guest arena");

    fd = open("/dev/random", OREAD);
    if(fd<0 || readn(fd, &guard, sizeof guard)!=sizeof guard || !guard)
        sysfatal("initialize guest stack guard: %r");
    close(fd);
    /* Match the guest profile's initial IEEE rounding and exception masks. */
    setfcr(FPRNR);
    setfsr(0);
    memset(&result, 0, sizeof result);
    if(database_dir){
        if(barrier_path){
            barrier = open(barrier_path, ORDWR);
            if(barrier<0)
                sysfatal("open database barrier: %r");
        }
        if(!mac9_grant_name(database.name) ||
           !(barrier>=0 ? mac_grant_init_journal_root(database_dir) : mac_grant_init(database_dir)))
            sysfatal("invalid database grant");
        database.fd = mac_grant_open_database(database.name);
        if(database.fd<0)
            sysfatal("open granted database: %r");
        database.exclusive = 1;
        database.journal = nil;
        if(barrier>=0){
            if(!mac_grant_journal_init(database.name, barrier))
                sysfatal("database journal grant: %r");
            database.journal = &journal;
        }
        database.size = mac_grant_size;
        database.read_at = mac_grant_read;
        database.write_at = mac_grant_write;
    }
    if(workers){
        status = batch_run(workers, image, image_bytes, arena, guard, guest_argc,
                           guest_argv, input, input_bytes);
        if(status)
            sysfatal("parallel batch stopped (%d)", status);
        exits(nil);
    }
    if(objc){
        status = mac19_run(image, image_bytes, arena, Mac8ArenaBytes, guard,
                           guest_argc, guest_argv, Mac8MaxBudget, libs, count,
                           input, input_bytes, &error, &result);
        if(error)
            sysfatal("%s", error);
    }else if(count){
        status = mac14_run(image, image_bytes, arena, Mac8ArenaBytes, guard, guest_argc,
                           guest_argv, Mac8MaxBudget, libs, count, &error, &result);
        if(error)
            sysfatal("%s", error);
    }else if(version)
        status = mac8_start(image, image_bytes, arena, Mac8ArenaBytes, guard, &result);
    else if(live){
        io.context = nil;
        io.pull = terminal_pull;
        io.push = terminal_push;
        status = mac9_run_stream(image, image_bytes, arena, Mac8ArenaBytes, guard,
                                guest_argc, guest_argv, Mac8MaxBudget, &io, &result);
        if(io.error)
            sysfatal("%s", io.error);
    }else if(redirected)
        status = mac9_run_stdin(image, image_bytes, arena, Mac8ArenaBytes, guard,
                          guest_argc, guest_argv, Mac8MaxBudget, input, input_bytes, &result);
    else
        status = mac9_run_database(image, image_bytes, arena, Mac8ArenaBytes, guard,
                          guest_argc, guest_argv, Mac8MaxBudget, alias, input, input_bytes, database_dir ? &database : nil, &result);
    if(database_dir)
        mac_grant_close(database.fd);
    if(barrier>=0)
        close(barrier);
    if(cw_present && status!=2)
        exits(smprint("macOS status=%d pc=%llux steps=%ud",status,result.last_pc,result.steps));
    if(status==1 && result.name && result.name<image_bytes){
        char symbol[128];
        unsigned int n;
        for(n=0;n+1<sizeof symbol && n<image_bytes-result.name && image[result.name+n];n++){
            unsigned char c=image[result.name+n];
            symbol[n]=(c>=32 && c<127)?c:'?';
        }
        symbol[n]=0;
        sysfatal("unimplemented Mach-O import %s",symbol);
    }
    if(status!=2){
        fprint(2, "M8 fault pc=%llux token=%llux link=%llux args=%llux,%llux,%llux,%llux output=%ud,%ud\n",
               result.last_pc, result.pc, result.link, result.arg0, result.arg1,
               result.arg2, result.arg3, result.stdout_bytes, result.stderr_bytes);
        sysfatal("M8 stopped after %ud steps (%d)", result.steps, status);
    }
    if(!live && (write(1, result.stdout_data, result.stdout_bytes)!=result.stdout_bytes ||
       write(2, result.stderr_data, result.stderr_bytes)!=result.stderr_bytes))
        sysfatal("write guest output: %r");
    if(result.exit_code)
        exits(smprint("guest exit %ud", result.exit_code));
    exits(nil);
}
