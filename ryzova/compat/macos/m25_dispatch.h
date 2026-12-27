/* SPDX-License-Identifier: GPL-3.0-only */
#include "m25_blocks.h"
#include "m25_schedule.h"

static uint64_t
m25_handle(Mac25 *d,M25Object *o)
{
    return o==d->objects?M25Main:M25Handle+16*(o-d->objects);
}

static M25Object *
m25_get(Mac25 *d,uint64_t name,unsigned kind)
{
    M25Object *o;
    if(name==M25Main)o=d->objects;
    else{
        if(name<=M25Handle || name-M25Handle>=16*d->used || name%16)return NULL;
        o=&d->objects[(name-M25Handle)/16];
    }
    return o->refs && (!kind || kind==o->kind)?o:NULL;
}

/* Stable descriptors stay alive for enqueued work after the caller releases
 * its handle. No descriptor is ever reused during the same launch. */
static M25Object *
m25_create(Mac25 *d,unsigned kind,Mac21Word *r)
{
    M25Object *o;
    if(d->used==M25Objects)return NULL;
    o=&d->objects[d->used++];
    o->kind=kind;
    o->refs=1;
    *r=m25_handle(d,o);
    return o;
}

static int
m25_label(M20Graph *g,M25Object *q,const char *label)
{
    Mac25 *d=g->posix->dispatch;
    q->label=d->base+M25Copies*M25Bytes+(q-d->objects)*M25Label;
    return m22_copy(g,q->label,(unsigned char *)label,strlen(label)+1,PgW);
}

static int
m25_start(M20Graph *g)
{
    Mac22 *p=g->posix;
    Mac25 *d=malloc(sizeof *d);
    Mac21Word ignored;
    if(!d)return 0;
    memset(d,0,sizeof *d);
    p->dispatch=d;
    d->base=p->base+M22Storage+M23DirBytes+M24Storage;
    d->now=1;
    m25_create(d,M25Queue,&ignored);
    m25_create(d,M25Queue,&ignored);
    d->objects[1].concurrent=1;
    return m25_label(g,d->objects,"com.apple.main-thread") &&
           m25_label(g,d->objects+1,"com.apple.root.default-qos");
}

static int
m25_cancel(Mac25 *d,M25Object *o)
{
    M25Work *w;
    if(o->cancelled)return 1;
    if(o->cancel.pc){
        w=m25_enqueue(d,o->queue);
        if(!w)return 0;
        w->call=o->cancel;
        if(!w->call.block)w->call.arg=o->context;
        memset(&o->cancel,0,sizeof o->cancel);
    }
    o->cancelled=1;
    d->cancelled++;
    m25_clear(d,&o->event);
    return 1;
}

static int
m25_source(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r,int function)
{
    Mac25 *d=g->posix->dispatch;
    M25Object *o,*q;
    M25Call *call;
    if(!strcmp(op,"create")){
        if(a[0]!=M25TimerType || a[1] || a[2])return 0;
        q=a[3]?m25_get(d,a[3],M25Queue):d->objects+1;
        if(!q || !(o=m25_create(d,M25Timer,r)))return 0;
        o->queue=q;
        o->paused=1;
        o->due=UINT64_MAX;
        return 1;
    }
    o=m25_get(d,a[0],M25Timer);
    if(!o)return 0;
    if(!strcmp(op,"cancel"))return m25_cancel(d,o);
    if(!strcmp(op,"testcancel")){*r=o->cancelled;return 1;}
    if(!strcmp(op,"get_data")){*r=o->count;return 1;}
    if(o->cancelled)return 0;
    if(!strcmp(op,"set_timer")){
        o->due=a[1]?a[1]:d->now;
        o->interval=a[2];
        return 1;
    }
    if(!strncmp(op,"set_event_handler",17))call=&o->event;
    else if(!strncmp(op,"set_cancel_handler",18))call=&o->cancel;
    else return 0;
    m25_clear(d,call);
    return !a[1] || m25_call(g,call,function,a[1],a[1]);
}

static int
m25_submit(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r,int function)
{
    Mac25 *d=g->posix->dispatch;
    M25Object *q,*group=NULL;
    M25Frame *f;
    M25Work *w;
    unsigned i=0;
    int sync,notify=0,after=0;
    if(!strncmp(op,"group_",6)){
        group=m25_get(d,a[i++],M25Group);
        if(!group)return 0;
        notify=!strncmp(op+6,"notify",6);
    }else if(!strncmp(op,"after",5)){
        i++;
        after=1;
    }
    q=m25_get(d,a[i++],M25Queue);
    if(!q)return 0;
    sync=!strncmp(op,"sync",4) || !strncmp(op,"barrier_sync",12);
    w=m25_enqueue(d,q);
    if(!w){g->error="dispatch-queue-full";return 0;}
    if(!m25_call(g,&w->call,function,a[i],a[i+1]))return 0;
    if(after && a[0]>d->now)w->due=a[0];
    if(notify){
        if(group->count)w->notify=group;
    }else if(group){
        w->group=group;
        group->count++;
    }
    w->barrier=!strncmp(op,"barrier_",8);
    if(!sync)return Mac21Return;
    f=m25_wait(g,M25Sync);
    if(!f)return 0;
    w->owner=f;
    return m25_pump(g,f,a,r);
}

static int
m25_service(M20Graph *g,const char *name,Mac21Word *a,Mac21Word *r)
{
    Mac25 *d=g->posix->dispatch;
    M25Object *o,*q;
    M25Frame *f;
    M25Call call;
    M25Work *w;
    unsigned char bytes[8];
    char label[M25Label];
    const char *op;
    int function;
    unsigned i;
    uint64_t t;
    if(!strcmp(name,"__Block_copy")){
        if(!a[0])return 1;
        if(!m25_block(g,&call,a[0]))return 0;
        *r=call.arg;
        return 1;
    }
    if(!strcmp(name,"__Block_release"))return m25_release(d,a[0]);
    op=name+10; /* _dispatch_ */
    function=!strcmp(op+strlen(op)-2,"_f");
    if(!strcmp(op,"queue_create")){
        if(a[1] && a[1]!=M25Concurrent)return 0;
        label[0]=0;
        if(a[0] && m23_string(g,a[0],label,sizeof label))return 0;
        q=m25_create(d,M25Queue,r);
        if(!q)return 0;
        q->concurrent=a[1]!=0;
        return m25_label(g,q,label);
    }
    if(!strcmp(op,"get_main_queue")){*r=M25Main;return 1;}
    if(!strcmp(op,"get_global_queue")){
        if(a[1])return 0;
        *r=m25_handle(d,d->objects+1);
        return 1;
    }
    if(!strcmp(op,"queue_get_label")){
        q=d->objects;
        if(a[0])q=m25_get(d,a[0],M25Queue);
        else for(i=d->depth;i;i--){
            if(d->frames[i-1].job.queue){q=d->frames[i-1].job.queue;break;}
        }
        if(!q)return 0;
        *r=q->label;
        return 1;
    }
    if(!strcmp(op,"time")){
        t=a[0]?a[0]:d->now;
        if(t==UINT64_MAX)*r=t;
        else if(a[1]>>63)*r=t<=0-a[1]?1:t+a[1];
        else *r=m25_add(t,a[1]);
        return 1;
    }
    if(!strcmp(op,"main")){
        if(d->depth || !(f=m25_wait(g,M25MainLoop)))return 0;
        return m25_pump(g,f,a,r);
    }
    if(!strncmp(op,"once",4)){
        if(a[0]%8 || !m22_span(g,a[0],8,PgW) || !m22_copy(g,a[0],bytes,8,PgR))return 0;
        if(dm64(bytes)==UINT64_MAX)return 1;
        if(dm64(bytes) || !(f=m25_wait(g,M25Once)))return 0;
        f->once=a[0];
        if(!m25_call(g,&f->job.call,function,a[1],a[2]) || !m22_store(g,a[0],1,8))return 0;
        return m25_pump(g,f,a,r);
    }
    if(!strncmp(op,"apply",5)){
        if(!a[0])return 1;
        q=a[1]?m25_get(d,a[1],M25Queue):d->objects+1;
        if(!q || a[0]>M25Budget-d->invoked || !(w=m25_enqueue(d,q)) ||
           !(f=m25_wait(g,M25Sync)))return 0;
        w->owner=f;
        w->iterations=a[0];
        if(!m25_call(g,&w->call,function,a[2],a[3]))return 0;
        return m25_pump(g,f,a,r);
    }
    if(!strcmp(op,"group_create"))return m25_create(d,M25Group,r)!=NULL;
    if(!strcmp(op,"semaphore_create")){
        if(a[0]>>63 || !(o=m25_create(d,M25Semaphore,r)))return 0;
        o->count=a[0];
        return 1;
    }
    if(!strncmp(op,"source_",7))return m25_source(g,op+7,a,r,function);
    if(!strcmp(op,"group_wait") || !strcmp(op,"semaphore_wait")){
        o=m25_get(d,a[0],op[0]=='g'?M25Group:M25Semaphore);
        if(!o || !(f=m25_wait(g,o->kind)))return 0;
        f->wait=o;
        f->deadline=a[1];
        return m25_pump(g,f,a,r);
    }
    if(!strncmp(op,"async",5) || !strncmp(op,"sync",4) || !strncmp(op,"after",5) ||
       !strncmp(op,"barrier_",8) || !strncmp(op,"group_async",11) ||
       !strncmp(op,"group_notify",12))return m25_submit(g,op,a,r,function);
    o=m25_get(d,a[0],0);
    if(!o)return 0;
    if(!strcmp(op,"group_enter") && o->kind==M25Group)o->count++;
    else if(!strcmp(op,"group_leave") && o->kind==M25Group)return m25_leave(d,o);
    else if(!strcmp(op,"semaphore_signal") && o->kind==M25Semaphore){
        if(o->count==UINT64_MAX/2)return 0;
        if(!o->count)for(i=d->depth;i;i--)
            if(d->frames[i-1].wait==o){*r=1;break;}
        o->count++;
    }else if(!strcmp(op,"get_context"))*r=o->context;
    else if(!strcmp(op,"set_context"))o->context=a[1];
    else if(!strcmp(op,"retain")){if(o>=d->objects+2)o->refs++;}
    else if(!strcmp(op,"release")){
        if(o>=d->objects+2 && !--o->refs && o->kind==M25Timer)return m25_cancel(d,o);
    }else if(o<d->objects+2 || (o->kind!=M25Queue && o->kind!=M25Timer))return 0;
    else if(!strcmp(op,"suspend"))o->paused++;
    else if(!strcmp(op,"resume") && o->paused)o->paused--;
    else if(!strcmp(op,"activate") && o->kind==M25Timer){if(o->paused)o->paused--;}
    else return 0;
    return 1;
}

static void
m25_finish(Mac22 *p)
{
    Mac25 *d=p->dispatch;
    if(!p->task){
#ifdef CW_PLAN9
        fprint(2,"M25_DISPATCH invoked=%ud completed=%ud queue_high=%ud queued=%ud depth=%ud copies=%ud held=%ud timers=%ud cancelled=%ud timeouts=%ud\n",
#else
        fprintf(stderr,"M25_DISPATCH invoked=%u completed=%u queue_high=%u queued=%u depth=%u copies=%u held=%u timers=%u cancelled=%u timeouts=%u\n",
#endif
                d->invoked,d->completed,d->high,d->queued,d->deepest,d->copies,d->held,d->fired,d->cancelled,d->timeouts);
    }
    free(d);
}
