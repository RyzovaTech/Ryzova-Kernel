/* SPDX-License-Identifier: GPL-3.0-only */
/* Pure C Blocks, built and run by both Mac reference jobs. */
#include <Block.h>
#include <dispatch/dispatch.h>
#include <string.h>
#include <unistd.h>

static unsigned value, hits;
static dispatch_once_t predicate;

static void
add(void *p)
{
    value+=*(unsigned *)p;
}

static void
apply(void *p,size_t i)
{
    ((unsigned *)p)[i]=(unsigned)i+1;
}

/* The submitted literal must survive the end of this stack frame. */
static void
submit(dispatch_group_t group,dispatch_queue_t queue,unsigned delta)
{
    dispatch_group_async(group,queue,^{ value+=delta; });
}

static int
work(void)
{
    dispatch_queue_t q=dispatch_queue_create("org.ryzova.work",DISPATCH_QUEUE_SERIAL);
    dispatch_group_t g=dispatch_group_create();
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    unsigned delta=4,items[3]={0};
    void (^copy)(void)=Block_copy(^{ value+=delta; });
    dispatch_suspend(q);
    dispatch_group_enter(g);
    submit(g,q,7);
    dispatch_group_async_f(g,q,&delta,add);
    dispatch_group_notify(g,q,^{ value*=2; dispatch_semaphore_signal(done); });
    if(!dispatch_group_wait(g,DISPATCH_TIME_NOW))return 11;
    dispatch_group_leave(g);
    dispatch_resume(q);
    if(dispatch_group_wait(g,DISPATCH_TIME_FOREVER) ||
       dispatch_semaphore_wait(done,DISPATCH_TIME_FOREVER) || value!=22)return 12;
    dispatch_async(q,copy);
    Block_release(copy);
    dispatch_sync(q,^{ value++; });
    if(value!=27)return 13;
    dispatch_once(&predicate,^{ hits++; });
    dispatch_once(&predicate,^{ hits++; });
    dispatch_apply_f(3,q,items,apply);
    if(hits!=1 || items[0]!=1 || items[1]!=2 || items[2]!=3)return 14;
    dispatch_release(g);
    dispatch_release(done);
    dispatch_release(q);
    return write(1,"Blocks+GCD\n",11)==11?0:15;
}

static int
timer(void)
{
    dispatch_queue_t q=dispatch_queue_create("org.ryzova.timer",DISPATCH_QUEUE_SERIAL);
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    dispatch_source_t t=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,q);
    dispatch_source_set_event_handler(t,^{
        if(dispatch_source_get_data(t))hits++;
        dispatch_source_cancel(t);
    });
    dispatch_source_set_cancel_handler(t,^{ dispatch_semaphore_signal(done); });
    dispatch_source_set_timer(t,dispatch_time(DISPATCH_TIME_NOW,1000000),DISPATCH_TIME_FOREVER,0);
    dispatch_resume(t);
    if(dispatch_semaphore_wait(done,DISPATCH_TIME_FOREVER) ||
       !dispatch_source_testcancel(t) || hits!=1)return 21;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,1000000),q,^{
        hits++;
        dispatch_semaphore_signal(done);
    });
    if(dispatch_semaphore_wait(done,DISPATCH_TIME_FOREVER) || hits!=2)return 22;
    dispatch_release(t);
    dispatch_release(done);
    dispatch_release(q);
    return write(1,"Timer+After\n",12)==12?0:23;
}

int
main(int argc,char **argv)
{
    if(argc!=2)return 1;
    if(!strcmp(argv[1],"work"))return work();
    if(!strcmp(argv[1],"timer"))return timer();
    return 2;
}
