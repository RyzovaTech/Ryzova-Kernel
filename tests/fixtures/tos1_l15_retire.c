/* SPDX-License-Identifier: GPL-3.0-only */
/* Check the exact native discard contract independently of host page size. */
#include <assert.h>
#include "process.h"
#include "app_pages.h"

static RyzAppSpace vm;
static RyzLinuxMemory memory;
static unsigned char arena[16*RYZ_PAGE];
static unsigned calls;
static const unsigned first[]={0,5,8,13},length[]={2,1,2,1};

static void release(unsigned char *p,size_t n)
{
    assert(calls<4);
    assert(p==arena+first[calls]*RYZ_PAGE);
    assert(n==length[calls]*RYZ_PAGE);
    memset(p,0xa5,n);
    calls++;
}

int main(void)
{
    memory.bytes=arena;
    memory.vm=&vm;
    vm.release=release;
    assert(app_fault(&memory,0));
    assert(app_fault(&memory,1));
    assert(app_fault(&memory,5));
    assert(app_fault(&memory,6));
    arena[RYZ_PAGE]=19;
    arena[5*RYZ_PAGE]=23;
    arena[6*RYZ_PAGE]=71;
    app_move(&memory,0,8*RYZ_PAGE,6*RYZ_PAGE);
    assert(calls==2 && vm.live==4 && !vm.discarded);
    assert(arena[9*RYZ_PAGE]==19 && arena[13*RYZ_PAGE]==23);
    assert(!vm.state[10] && !vm.state[12]);
    app_reset(&memory,8*RYZ_PAGE,14*RYZ_PAGE);
    assert(calls==4 && vm.live==1 && vm.discarded==3);
    assert(arena[6*RYZ_PAGE]==71 && vm.state[6]==RYZ_READY);
    assert(app_fault(&memory,9) && !arena[9*RYZ_PAGE]);
    return 0;
}
