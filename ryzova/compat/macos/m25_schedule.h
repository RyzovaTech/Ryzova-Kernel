/* SPDX-License-Identifier: GPL-3.0-only */
/* Cooperative execution. A wait stores its continuation and returns control
 * to the existing guest instruction loop. No recursive CPU or host callbacks. */
static uint64_t
m25_add(uint64_t t,uint64_t delta)
{
    return delta>=UINT64_MAX-t?UINT64_MAX:t+delta;
}

static M25Work *
m25_enqueue(Mac25 *d,M25Object *q)
{
    M25Work *w;
    unsigned i;
    if(!q || d->queued==M25Jobs)return NULL;
    for(i=0;i<M25Jobs;i++){
        w=&d->jobs[i];
        if(w->ticket)continue;
        w->ticket=++d->serial;
        w->queue=q;
        w->due=d->now;
        if(++d->queued>d->high)d->high=d->queued;
        return w;
    }
    return NULL;
}

/* Detach notifications at the transition to zero. A later group_enter
 * starts a new generation and cannot hold back an earlier notification. */
static int
m25_leave(Mac25 *d,M25Object *o)
{
    unsigned i;
    M25Work *w;
    if(!o->count)return 0;
    if(--o->count)return 1;
    for(i=0;i<M25Jobs;i++){
        w=&d->jobs[i];
        if(w->notify!=o)continue;
        w->notify=NULL;
        w->due=d->now;
        w->ticket=++d->serial;
    }
    return 1;
}

static int
m25_ready(Mac25 *d,M25Object *q)
{
    if(q==d->objects && (!d->depth || d->frames[0].kind!=M25MainLoop))return 0;
    return !q->paused && !q->barrier && (!q->busy || q->concurrent);
}

/* Earliest eligible deadline, FIFO for equal deadlines. Timers live outside
 * the job array and hold a separate reference while the handler runs. */
static int
m25_next(Mac25 *d,M25Frame *f)
{
    M25Work *best=NULL,*w;
    M25Object *timer=NULL,*o;
    unsigned i,j;
    uint64_t due=UINT64_MAX;
    int slot;
    for(i=0;i<M25Jobs;i++){
        w=&d->jobs[i];
        if(!w->ticket || w->notify || !m25_ready(d,w->queue) || w->due==UINT64_MAX)continue;
        if(w->queue->busy && w->barrier)continue;
        if(w->queue->concurrent && w->queue->busy){
            /* A pending barrier fences subsequent work during nested waits. */
            for(j=0;j<M25Jobs;j++)if(d->jobs[j].queue==w->queue && d->jobs[j].barrier &&
                d->jobs[j].ticket<w->ticket)break;
            if(j<M25Jobs)continue;
        }
        if(w->due<due || (w->due==due && best && w->ticket<best->ticket)){
            due=w->due;
            best=w;
        }
    }
    for(i=2;i<d->used;i++){
        o=&d->objects[i];
        if(o->kind!=M25Timer || o->cancelled || o->paused || o->busy ||
           !o->event.pc || o->due>=due || !m25_ready(d,o->queue))continue;
        timer=o;
        due=o->due;
    }
    if(due==UINT64_MAX || due>f->deadline)return 0;
    if(d->now<due)d->now=due;
    if(timer){
        w=&f->job;
        memset(w,0,sizeof *w);
        w->timer=timer;
        w->queue=timer->queue;
        w->call=timer->event;
        if(!w->call.block)w->call.arg=timer->context;
        else{
            slot=m25_slot(d,w->call.arg);
            if(slot>=0)d->refs[slot]++;
        }
        timer->busy=1;
        timer->count=1;
        if(!timer->interval || timer->interval==UINT64_MAX)timer->due=UINT64_MAX;
        else{
            timer->count+=(d->now-due)/timer->interval;
            timer->due=m25_add(d->now,timer->interval-(d->now-due)%timer->interval);
        }
        d->fired++;
    }else{
        if(!best)return 0;
        f->job=*best;
        memset(best,0,sizeof *best);
        d->queued--;
    }
    return 1;
}

static int
m25_pump(M20Graph *g,M25Frame *f,Mac21Word *a,Mac21Word *r)
{
    Mac25 *d=g->posix->dispatch;
    M25Work *w=&f->job;
    int direct=f->kind==M25Once || f->index!=0;
    *r=0;
    if(f->kind==M25Semaphore && f->wait->count){
        f->wait->count--;
        f->done=1;
    }
    if(f->kind==M25Group && !f->wait->count)f->done=1;
    if(!f->done && !direct && (!f->deadline || !m25_next(d,f))){
        if(f->deadline==UINT64_MAX){g->error="dispatch-deadlock";return 0;}
        if(d->now<f->deadline)d->now=f->deadline;
        d->timeouts++;
        *r=1;
        f->done=1;
    }
    if(f->done){
        g->io.link=f->link;
        d->depth--;
        g->io.callback_sp=d->depth?d->frames[d->depth-1].sp:0;
        return Mac21Return;
    }
    if(d->invoked>=M25Budget){g->error="dispatch-budget";return 0;}
    d->invoked++;
    if(w->queue){
        w->queue->busy++;
        if(w->barrier)w->queue->barrier=1;
    }
    g->io.callback_sp=f->sp;
    a[0]=w->call.arg;
    a[1]=f->index;
    *r=w->call.pc;
    return Mac25Invoke;
}

static M25Frame *
m25_wait(M20Graph *g,unsigned kind)
{
    Mac25 *d=g->posix->dispatch;
    M25Frame *f;
    if(d->depth==M25Depth){g->error="dispatch-depth";return NULL;}
    f=&d->frames[d->depth++];
    if(d->depth>d->deepest)d->deepest=d->depth;
    memset(f,0,sizeof *f);
    f->kind=kind;
    f->sp=g->io.sp;
    f->link=g->io.link;
    f->deadline=UINT64_MAX;
    return f;
}

static int
m25_resume(M20Graph *g,Mac21Word *a,Mac21Word *r)
{
    Mac25 *d=g->posix?g->posix->dispatch:NULL;
    M25Frame *f;
    M25Work *w;
    if(!d || !d->depth || g->io.callback_sp!=g->io.sp){
        g->error="dispatch-return";
        return 0;
    }
    f=&d->frames[d->depth-1];
    w=&f->job;
    if(w->queue){
        w->queue->busy--;
        if(w->barrier)w->queue->barrier=0;
    }
    if(w->timer)w->timer->busy=0;
    if(w->group && !m25_leave(d,w->group)){g->error="dispatch-group";return 0;}
    if(f->kind==M25Once){
        if(!m22_store(g,f->once,UINT64_MAX,8))return 0;
        f->done=1;
    }
    if(!w->iterations || ++f->index==w->iterations){
        if(w->owner)w->owner->done=1;
        f->index=0;
        m25_clear(d,&w->call);
    }
    d->completed++;
    return m25_pump(g,f,a,r);
}
