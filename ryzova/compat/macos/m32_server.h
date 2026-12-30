/* SPDX-License-Identifier: GPL-3.0-only */
#include "m32_broker.h"

static void
b32_child(B32Server *s,unsigned id,int rx,int tx,char *memory,char *image)
{
    char *av[15];
    B32Record end;
    int status,fd;
    unsigned i;
    for(i=1;i<=s->count;i++){
        if(i==id || s->peer[i].pid<=0)continue;
        close(s->peer[i].rx);
        close(s->peer[i].tx);
    }
#ifdef CW_PLAN9
    close(3);
    fd=open("/dev/null",ORDWR);
    if(fd<0 || dup(fd,0)<0 || dup(fd,1)<0)_exits("stdio");
#else
    fd=open("/dev/null",O_RDWR);
    if(fd<0 || dup2(fd,0)<0 || dup2(fd,1)<0)_exit(65);
#endif
    if(fd>2)close(fd);
#ifdef M33_SHELL
    if(s->shell){
        if(s->shell->fd>=0)close(s->shell->fd);
        b32_link.shell=m33_image=1;
    }
#endif
    cw_present=NULL;
    b32_link.rx=rx;b32_link.tx=tx;b32_link.id=id;b32_link.count=s->count;
    b32_link.w=s->screen.width;b32_link.h=s->screen.height;
    av[0]=memory;av[1]="--posix";av[2]="--vfs";av[3]="--ipc";av[4]="--dispatch";
    av[5]="--foundation";av[6]="--graphics";av[7]="--text";av[8]="--animation";
    av[9]="--appkit";av[10]="--desktop";av[11]=image;av[12]="--";av[13]="workspace";av[14]=NULL;
    status=m20_launch(14,av,NULL);
    end.op=B32Exit;end.a=status;end.b=end.n=0;
    if(!b32_io(tx,&end,sizeof end,1))status=65;
    close(rx);close(tx);
#ifdef CW_PLAN9
    _exits(status?"workspace child":nil);
#else
    _exit(status?65:0);
#endif
}

static int
b32_spawn(B32Server *s,unsigned id,char *memory,char *image)
{
    int up[2],down[2],pid;
    if(pipe(up)<0)return 0;
    if(pipe(down)<0){close(up[0]);close(up[1]);return 0;}
#ifdef CW_PLAN9
    pid=rfork(RFPROC|RFFDG|RFENVG|RFNAMEG);
#else
    pid=fork();
#endif
    if(pid==0){
        close(up[0]);close(down[1]);
        b32_child(s,id,down[0],up[1],memory,image);
    }
    close(up[1]);close(down[0]);
    if(pid<0){close(up[0]);close(down[1]);return 0;}
    s->peer[id].rx=up[0];s->peer[id].tx=down[1];s->peer[id].pid=pid;
    s->live|=b32_bit(id);
    return 1;
}

static int
b32_reap(B32Server *s,unsigned n)
{
    unsigned i;
    int ok=1;
#ifdef CW_PLAN9
    unsigned j;
    Waitmsg *msg;
#else
    int pid,status;
#endif
    for(i=1;i<=n;i++){
        close(s->peer[i].rx);
        close(s->peer[i].tx);
    }
    for(i=1;i<=n;i++){
#ifdef CW_PLAN9
        msg=wait();
        if(!msg)return 0;
        for(j=1;j<=n && s->peer[j].pid!=msg->pid;j++)
            ;
        if(j>n || msg->msg[0])ok=0;
        else s->peer[j].pid=-1;
        free(msg);
#else
        do pid=waitpid(s->peer[i].pid,&status,0);while(pid<0 && errno==EINTR);
        if(pid!=s->peer[i].pid || !WIFEXITED(status) || WEXITSTATUS(status))ok=0;
#endif
    }
    return ok;
}

static int
b32_run(int argc,char **argv)
{
    unsigned i,n,w,h,launched=0;
    B32Server *s;
    Mac31 *d;
    int event,ok=0;
#ifndef CW_PLAN9
    void (*previous)(int);
#endif
    if(!cw_present || argc<6 || argc>4+B32Max || !ryzmem_mib(argv[0]) || ryzmem_mib(argv[0])>64)return 64;
    w=ryzmem_mib(argv[2]);h=ryzmem_mib(argv[3]);n=argc-4;
    if(!w || !h || w>WsWidth || h>WsHeight)return 64;
    for(i=0;i<n;i++)if(!*argv[4+i] || argv[4+i][0]=='-')return 64;
    s=malloc(sizeof *s);
    if(!s)return 65;
    memset(s,0,sizeof *s);
    s->count=n;s->x=w/2;s->y=h/2;
    d=&s->screen;d->width=w;d->height=h;
#ifndef CW_PLAN9
    previous=signal(SIGPIPE,SIG_IGN);
    if(previous==SIG_ERR){free(s);return 65;}
#endif
    for(i=1;i<=n;i++){
        s->order[i-1]=i;
        if(!b32_spawn(s,i,argv[0],argv[i+3]))goto done;
        launched++;
    }
    /* Allocate large display buffers only in the parent, after all forks. */
    d->pixels=malloc(3*w*h);d->packet=malloc(WsPacket);
    if(!d->pixels || !d->packet)goto done;
    for(i=1;i<=n;i++){
        s->peer[i].plane=malloc(4*w*h);
        if(!s->peer[i].plane)goto done;
    }
    b32_focus(s);
    while(s->live){
        for(i=1;i<=n;i++)
            if((s->live&b32_bit(i)) && !b32_turn(s,i))goto done;
        if(!s->live)break;
        if(!b32_compose(s,&event) || !b32_route(s,(unsigned)event))goto done;
    }
    ok=d->frames!=0;
done:
    if(!b32_reap(s,launched))ok=0;
#ifdef CW_PLAN9
    fprint(2,"M32_WORKSPACE ok=%d clients=%ud frames=%ud routed=%ud raises=%ud names=%ud sent=%ud received=%ud revision=%ud writes=%ud reads=%ud layer_bytes=%ud display_bytes=%ud\n",
#else
    signal(SIGPIPE,previous);
    fprintf(stderr,"M32_WORKSPACE ok=%d clients=%u frames=%u routed=%u raises=%u names=%u sent=%u received=%u revision=%u writes=%u reads=%u layer_bytes=%u display_bytes=%u\n",
#endif
        ok,launched,d->frames,s->routed,s->raises,s->published,s->sequence,s->received,
        s->revision,s->writes,s->reads,s->traffic,d->bytes);
    for(i=1;i<=n;i++)free(s->peer[i].plane);
    free(d->pixels);free(d->packet);free(s);
    return ok?0:65;
}
