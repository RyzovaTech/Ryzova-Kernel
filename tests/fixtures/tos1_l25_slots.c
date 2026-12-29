/* SPDX-License-Identifier: GPL-3.0-only */
/* Test the COW family limit independently of scheduler and arena checks. */
#include <assert.h>
#include <stdlib.h>
#include "process.h"

static RyzLinuxWorld world;
static RyzFsResources resources;
static RyzLinuxMemory family[5];
static unsigned char bytes[5][RYZ_PAGE];

int main(void)
{
    RyzLinuxMemory *root=&family[0];
    unsigned int i;
    uint64_t maximum=RYZ_COW_SPAN/4;
    resources.store_mib=RYZ_STORE_MIB_V5;
    assert(ryz_memory_slots(RYZ_COW_PROFILE,&resources,maximum)==4);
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
    for(i=1;i<4;i++)
        assert(ryz_memory_fork(&family[i],&family[i-1],bytes[i]));
    assert(!ryz_memory_fork(&family[4],&family[3],bytes[4]));
    /* Ownership must reach the fourth slot as the older peers exit. */
    for(i=0;i<3;i++){
        ryz_memory_drop(&family[i]);
        free(family[i].vm);
    }
    assert(family[3].vm->state[0]==RYZ_READY && bytes[3][0]==42);
    ryz_memory_drop(&family[3]);
    free(family[3].vm);
    return 0;
}
