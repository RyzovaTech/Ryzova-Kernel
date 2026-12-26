/* SPDX-License-Identifier: GPL-3.0-only */
/* Portable host proof of M8 admission and execution without file grants. */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "bundle.h"
#include "m8_start.h"
#include "m8_stdin.h"
#include "m8_parallel.h"
#include "universal.h"

static unsigned char image[Mac8Limit], arena[Mac8ArenaBytes];

static int
terminal_ready(void *ctx, unsigned int channel)
{
    struct pollfd p;
    int n, mask = 0;
    (void)ctx;
    if(channel>2)
        return -1;
    p.fd = channel;
    p.events = channel ? POLLOUT : POLLIN;
    do {
        n = poll(&p, 1, 0);
    } while(n<0 && errno==EINTR);
    if(n<0)
        return -1;
    if(p.revents&POLLIN) mask |= 1|64;
    if(p.revents&POLLOUT) mask |= 4;
    if(p.revents&POLLERR) mask |= 8;
    if(p.revents&POLLHUP) mask |= 16;
    if(p.revents&POLLNVAL) mask |= 32;
    return mask;
}

static int
terminal_wait(void *ctx, unsigned int channels, unsigned int ms)
{
    struct pollfd list[3];
    unsigned int i, count = 0;
    (void)ctx;
    for(i=0; i<3; i++){
        if(channels & (1U<<i)){
            list[count].fd = i;
            list[count++].events = i ? POLLOUT : POLLIN;
        }
    }
    return poll(list, count, ms);
}

static const char *
read_image(int fd, unsigned char *target, unsigned *bytes, unsigned limit)
{
    struct stat st;
    FatOffset base, size;

    if(fstat(fd, &st) || st.st_size < 0)
        return "cannot measure Mach-O image";
    if(fat_select(fd, st.st_size, limit, &base, &size) < 0)
        return "invalid or unsupported universal Mach-O";
    if(size < 32 || size > limit)
        return "invalid Mach-O size (32 bytes to 4 MiB)";
    if(!fat_read(fd, base, target, size))
        return "short Mach-O read";
    if(memcmp(target, "\xcf\xfa\xed\xfe", 4))
        return "expected 64-bit little-endian Mach-O";
    if(memcmp(target+4, "\x07\x00\x00\x01", 4) && memcmp(target+4, "\x0c\x00\x00\x01", 4))
        return "unsupported Mach-O CPU (expected x86-64 or arm64)";
    *bytes = size;
    return NULL;
}

int
main(int argc, char **argv)
{
    const char *error;
    unsigned bytes = 0, input_bytes = 0;
    unsigned char *input = NULL;
    int fd, status, at = 1;
    Mac8Stop result = {0};
    Mac9Stream io = {0};
    int live = 0, workers = 0, objc = 0, snapshot = 0;
    unsigned count = 0, i, used;
    Mac14Input libs[Mac14Libraries];
    unsigned char *storage = NULL;

    if(argc>2 && !strcmp(argv[1], "--parallel") && strcmp(argv[2], "--")){
        if(argc<7 || argv[2][0]<'2' || argv[2][0]>'4' || argv[2][1] || strcmp(argv[3], "--stdin")){
            fputs("expected --parallel 2|3|4 --stdin IMAGE -- ARGV0 [ARG ...]\n", stderr);
            return 64;
        }
        workers = argv[2][0]-'0';
        argc -= 2;
        argv += 2;
    }

    if(argc>2 && strcmp(argv[2], "--")){
        live = !strcmp(argv[1], "--stream");
        objc = !workers && !strcmp(argv[1], "--objc");
        snapshot = !strcmp(argv[1], "--stdin");
        if(objc || live || snapshot)
            at++;
    }
    while(!live && !workers && at+1<argc && !strcmp(argv[at], "--dylib") &&
          strcmp(argv[at+1], "--")){
        if(at!=1+objc+(int)count*2 || count>=Mac14Libraries){
            fputs("dyld: expected one or two libraries in terminal mode\n", stderr);
            return 64;
        }
        count++;
        at+=2;
    }
    if(objc && at+1<argc && !strcmp(argv[at],"--stdin") && strcmp(argv[at+1],"--")){
        snapshot=1;
        at++;
    }
    if(argc-at < 3 || strcmp(argv[at+1], "--") || !argv[at+2][0]){
        fputs("usage: bundle-runner [--stdin|--stream|--objc [--dylib FILE ...] [--stdin]|--dylib FILE ...] IMAGE|BUNDLE.app -- ARGV0 [ARG ...]\n", stderr);
        return 64;
    }
    fd = mac_bundle_open(argv[at], &error);
    if(fd >= 0){
        error = read_image(fd, image, &bytes, Mac8Limit);
        close(fd);
    }
    if(fd < 0 || error){
        fprintf(stderr, "%s\n", error);
        return 125;
    }
    if(count){
        storage = malloc(Mac8Limit-bytes);
        if(!storage)
            return 125;
        used = 0;
        for(i=0;i<count;i++){
            fd = mac_bundle_open(argv[2+objc+2*i], &error);
            if(fd>=0){
                libs[i].bytes = storage+used;
                error = read_image(fd, storage+used, &libs[i].size, Mac8Limit-bytes-used);
                close(fd);
            }
            if(error){
                fprintf(stderr, "dyld: %s\n", error);
                free(storage);
                return 125;
            }
            used += libs[i].size;
        }
    }
    if(snapshot){
        error=stdin_snapshot(&input,&input_bytes);
        if(error){
            fprintf(stderr,"%s\n",error);
            free(storage);
            return 125;
        }
    }
    /* Same deterministic guest guard as the hosted M8 loader checks. */
    at += 2;
    if(workers){
        if(signal(SIGPIPE, SIG_IGN)==SIG_ERR){
            free(input);
            return 125;
        }
        status = batch_run(workers, image, bytes, arena, 0x1234567800000000ULL,
                           argc-at, (const char *const *)(argv+at), input, input_bytes);
        free(input);
        if(status)
            fprintf(stderr, "parallel batch stopped (%d)\n", status);
        return status;
    }
    if(objc || count){
        if(objc)
            status = mac19_run(image, bytes, arena, sizeof arena, 0x1234567800000000ULL,
                     argc-at, (const char *const *)(argv+at), Mac8MaxBudget,
                     libs, count, input, input_bytes, &error, &result);
        else
            status = mac14_run(image, bytes, arena, sizeof arena, 0x1234567800000000ULL,
                     argc-at, (const char *const *)(argv+at), Mac8MaxBudget, libs, count, &error, &result);
        free(storage);
        if(error){
            free(input);
            fprintf(stderr, "%s\n", error);
            return 125;
        }
    }else if(live){
        if(signal(SIGPIPE, SIG_IGN)==SIG_ERR)
            return 125;
        io.pull = terminal_pull;
        io.push = terminal_push;
        status = mac9_run_loop(image, bytes, arena, sizeof arena, 0x1234567800000000ULL,
                 argc-at, (const char *const *)(argv+at), Mac8MaxBudget, &io, terminal_ready, terminal_wait, &result);
        if(io.error){
            fprintf(stderr, "%s\n", io.error);
            return 125;
        }
    }else
        status = (input ? mac9_run_stdin : mac8_run)(
            image, bytes, arena, sizeof arena, 0x1234567800000000ULL,
            argc-at, (const char *const *)(argv+at), Mac8MaxBudget, input, input_bytes, &result);
    free(input);
    if(status != 2){
        fputs(status == 1 ? "unimplemented Mach-O import\n" : "M8 rejected image or execution stopped\n", stderr);
        return 125;
    }
    if(live)
        return result.exit_code & 255;
    if(fwrite(result.stdout_data, 1, result.stdout_bytes, stdout) != result.stdout_bytes ||
       fwrite(result.stderr_data, 1, result.stderr_bytes, stderr) != result.stderr_bytes ||
       fflush(stdout) || fflush(stderr))
        return 125;
    return result.exit_code & 255;
}
