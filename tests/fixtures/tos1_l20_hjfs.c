/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise the native release loop with deterministic Plan 9 callbacks. */
#include <assert.h>
#include <stdlib.h>
#include <string.h>

typedef struct Dir {
    struct { unsigned long long path; } qid;
    unsigned int dev, type;
} Dir;

static int probes, waits, closes, delay, lookup_error, close_error, no_stat, other_device;
static unsigned long long successor;

static Dir *entry(unsigned long long path)
{
    Dir *d=calloc(1,sizeof *d);
    assert(d);
    d->qid.path=path;
    d->dev=23;
    return d;
}

static Dir *dirfstat(int fd)
{
    assert(fd==7 && !closes);
    return no_stat?NULL:entry(42);
}

static int close(int fd)
{
    assert(fd==7 && !closes);
    closes++;
    return close_error;
}

static Dir *dirstat(char *path)
{
    Dir *d;
    assert(closes==1 && !strcmp(path,"/store/.ryz-store-lock"));
    if(probes++<delay)return entry(42);
    if(!successor)return NULL;
    d=entry(successor);
    d->dev+=other_device;
    return d;
}

static void sleep(int ms)
{
    assert(ms==10);
    waits++;
}

static int host_error(void)
{
    return lookup_error;
}

#include "resource_hjfs.h"

static void check(int success,int calls,int sleeps)
{
    probes=waits=closes=0;
    assert(hjfs_release(7,"/store/.ryz-store-lock")==success);
    assert(probes==calls && waits==sleeps && closes==1);
}

int main(void)
{
    lookup_error=-2;
    check(1,1,0);
    delay=4;
    check(1,5,4);
    delay=1000;
    check(0,100,99);
    delay=0;
    lookup_error=-13;
    check(0,1,0);
    successor=42+(1ULL<<32);
    check(1,1,0);
    other_device=1;
    check(0,1,0);
    close_error=-1;
    check(0,0,0);
    close_error=0;
    no_stat=1;
    check(0,0,0);
    return 0;
}
