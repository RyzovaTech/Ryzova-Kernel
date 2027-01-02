/* SPDX-License-Identifier: GPL-3.0-only */
/* Test the COW family limit independently of scheduler and arena checks. */
#include <assert.h>
#include <stdlib.h>
#include "process.h"

#if defined(L28)
#define COUNT 32
#define STORE RYZ_STORE_MIB_V8
#elif defined(L27)
#define COUNT 16
#define STORE RYZ_STORE_MIB_V7
#elif defined(L26)
#define COUNT 8
#define STORE RYZ_STORE_MIB_V6
#else
#define COUNT 4
#define STORE RYZ_STORE_MIB_V5
#endif

static RyzLinuxWorld world;
static RyzFsResources resources;
static RyzLinuxMemory family[COUNT+1];
static unsigned char bytes[COUNT+1][RYZ_PAGE];

int main(void)
{
    RyzLinuxMemory *root=&family[0];
    unsigned int i;
    uint64_t maximum=RYZ_COW_SPAN/COUNT;
    resources.store_mib=STORE;
    assert(ryz_memory_slots(RYZ_COW_PROFILE,&resources,maximum)==COUNT);
    assert(ryz_memory_slots(RYZ_COW_PROFILE,&resources,maximum+RYZ_PAGE)==3);
    assert(ryz_memory_slots(RYZ_FORK_PROFILE,&resources,maximum)==3);
    assert(ryz_memory_slots(RYZ_COW_PROFILE,NULL,maximum)==3);

    world.large_jobs=RYZ_COW_PROFILE;
    world.resources=&resources;
    root->world=&world;
    root->size=RYZ_PAGE;
    root->vm=calloc(1,sizeof *root->vm);
    assert(root->vm);
    root->vm->cow_bytes=root->bytes=bytes[0];
    root->vm->pages[0]=RYZ_MAP|RYZ_READ|RYZ_WRITE;
    root->vm->state[0]=RYZ_READY;
    root->bytes[0]=42;
    for(i=1;i<COUNT;i++)
        assert(ryz_memory_fork(&family[i],&family[i-1],bytes[i]));
    assert(!ryz_memory_fork(&family[COUNT],&family[COUNT-1],bytes[COUNT]));
    /* Ownership must reach the last slot as the older peers exit. */
    for(i=0;i<COUNT-1;i++){
        ryz_memory_drop(&family[i]);
        free(family[i].vm);
    }
    assert(family[COUNT-1].vm->state[0]==RYZ_READY && bytes[COUNT-1][0]==42);
    ryz_memory_drop(&family[COUNT-1]);
    free(family[COUNT-1].vm);
    return 0;
}
