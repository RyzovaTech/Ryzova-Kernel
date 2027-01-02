/* SPDX-License-Identifier: GPL-3.0-only */
/* Unlike a fixed M32 workspace, the screen belongs to the broker even
 * when the last application has exited. Each launch gets fresh pipes. */
#include "m33_state.h"
#include "m33_input.h"

static int
s33_wait(B32Server *s,unsigned id)
{
    B32Peer *c=s->peer+id;
#ifdef CW_PLAN9
    unsigned i;
    Waitmsg *msg;
    while(!c->reaped){
        msg=wait();
        if(!msg)return 0;
        for(i=1;i<=s->count;i++)if(s->peer[i].pid==msg->pid){
            s->peer[i].reaped=msg->msg[0]?2:1;
            break;
        }
        free(msg);
    }
    return c->reaped==1;
#else
    int status,pid;
    do pid=waitpid(c->pid,&status,0);while(pid<0 && errno==EINTR);
    return pid==c->pid && WIFEXITED(status) && !WEXITSTATUS(status);
#endif
}

static void
s33_depart(B32Server *s,unsigned id,int clean)
{
    S33Shell *d=s->shell;
    B32Peer *c=s->peer+id;
    S33App *a=d->app+id;
    unsigned *plane=c->plane,bit=b32_bit(id);
    close(c->rx);close(c->tx);
    if(!s33_wait(s,id) || !clean){
        d->failures++;d->notice="Application stopped";d->finder=1;
    }else d->quits++;
    memset(c,0,sizeof *c);c->plane=plane;
    s->live&=~bit;s->hidden&=~bit;s->closing&=~bit;
    if(s->capture==id)s->capture=0;
    a->first=a->used=a->current=0;
    b32_focus(s);
}

static int
s33_turns(B32Server *s,char *memory)
{
    S33Shell *d=s->shell;
    unsigned i,mask,bit;
    int ok;
    /* Finish exactly one turn for each live client. A client requesting
     * another app cannot cause an already submitted frame to be read twice. */
    mask=s->live;
    do{
        if(!s->closed){
            for(i=1;i<=s->count;i++){
                bit=b32_bit(i);
                if(!(d->pending&bit))continue;
                if(d->starts>=S33LaunchLimit || (s->live&bit))return 0;
                if(!b32_spawn(s,i,memory,d->app[i].path))return 0;
                d->starts++;
                mask|=bit;
            }
            d->pending=0;
            if(d->raise){b32_raise(s,d->raise);d->raise=0;}
            b32_focus(s);
        }
        for(i=1;i<=s->count;i++){
            bit=b32_bit(i);
            if(!(mask&bit))continue;
            ok=b32_turn(s,i);
            if(!ok || !(s->live&bit) || (s->closing&bit) || s->closed)
                s33_depart(s,i,ok && !(s->live&bit));
        }
        mask=0;
    }while(!s->closed && d->pending);
    return 1;
}

static int
s33_run(int argc,char **argv)
{
    S33Shell *d;
    B32Server *s;
    unsigned i,w,h;
    int event,rc=65;
#ifndef CW_PLAN9
    void (*prior)(int);
#endif
    if(argc!=6 || !cw_present || !ryzmem_mib(argv[0]) || ryzmem_mib(argv[0])>64)return 64;
    w=ryzmem_mib(argv[2]);h=ryzmem_mib(argv[3]);
    if(w<480 || h<320 || w>WsWidth || h>WsHeight)return 64;
    s=malloc(sizeof *s);d=malloc(sizeof *d);
    if(!s || !d){free(s);free(d);return 65;}
    memset(s,0,sizeof *s);memset(d,0,sizeof *d);
    s->shell=d;d->fd=-1;
    s->screen.width=d->w=w;s->screen.height=d->h=h;
    d->finder=1;s->x=w-24;s->y=h-86;
#ifndef CW_PLAN9
    prior=signal(SIGPIPE,SIG_IGN);
    if(prior==SIG_ERR){free(s);free(d);return 65;}
#endif
    if(!s33_catalog(s,argv[4]))goto done;
    if(d->volume && !strcmp(d->volume->path,argv[5]))goto done;
    if(!d34_open(d))goto done;
    for(i=1;i<=s->count;i++){
        s->order[i-1]=i;
        d->pinned|=b32_bit(i);
        s->peer[i].plane=malloc(4*w*h);
        if(!s->peer[i].plane)goto done;
    }
    s33_layout(s);
    d->fx=(w-d->fw)/2;d->fy=(h-d->fh-40)/2;
    if(!s33_state(s,argv[5]))goto done;
    s->screen.pixels=malloc(3*w*h);s->screen.packet=malloc(WsPacket);
    d->canvas=malloc(4*w*h);d->paper=malloc(4*w*h);
    if(!s->screen.pixels || !s->screen.packet || !d->canvas || !d->paper)goto done;
    s33_wallpaper(d);
    while(!s->closed){
        if(!s33_turns(s,argv[0]))goto done;
        s33_layout(s);
        if(!s33_save(s) || !b32_compose(s,&event))goto done;
        if(!b32_route(s,s33_input(s,(unsigned)event)))goto done;
    }
    /* Save the last visible desktop, not the shutdown of its workers. */
    if(!s33_turns(s,argv[0]))goto done;
    rc=0;
done:
    for(i=1;i<=s->count;i++){
        if(s->peer[i].pid>0)s33_depart(s,i,0);
        free(s->peer[i].plane);
    }
    if(d->fd>=0 && close(d->fd)<0)rc=65;
    if(d->volume){
        D34Volume *v=d->volume;
        if(v->fd>=0 && close(v->fd)<0)rc=65;
#ifndef CW_PLAN9
        fprintf(stderr,"M34_VOLUME version=%u commits=%u conflicts=%u blocked=%d\n",
#else
        fprint(2,"M34_VOLUME version=%ud commits=%ud conflicts=%ud blocked=%d\n",
#endif
            v->version,v->commits,v->conflicts,v->blocked);
        free(v);
    }
#ifndef CW_PLAN9
    signal(SIGPIPE,prior);
    fprintf(stderr,"M33_SHELL ok=%d apps=%u files=%u frames=%u launches=%u exits=%u failures=%u opens=%u delivered=%u reads=%u saved=%u restored=%u generation=%u pins=%u stars=%u theme=%u bytes=%u\n",
#else
    fprint(2,"M33_SHELL ok=%d apps=%ud files=%ud frames=%ud launches=%ud exits=%ud failures=%ud opens=%ud delivered=%ud reads=%ud saved=%ud restored=%ud generation=%ud pins=%ud stars=%ud theme=%ud bytes=%ud\n",
#endif
        rc==0,s->count,d->count,s->screen.frames,d->starts,d->quits,d->failures,d->opens,
        d->deliveries,d->reads,d->saved,d->restored,d->version,d->pinned,d->stars,d->theme,s->screen.bytes);
    for(i=1;i<=d->count;i++)free(d->file[i].picture);
    free(s->screen.pixels);free(s->screen.packet);free(d->canvas);free(d->paper);free(d->font);
    free(s);free(d);
    return rc;
}
