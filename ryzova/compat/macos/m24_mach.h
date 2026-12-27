/* SPDX-License-Identifier: GPL-3.0-only */
/* Inline Mach messages. Names are never reused during a launch. Rights
 * belong to tasks, including when both tasks know the same port name. */
enum {
    M24Move=17, M24MoveOnce=18, M24Copy=19, M24Make=20, M24MakeOnce=21,
    M24BadName=15, M24BadRight=17, M24NoSpace=3, M24BadArg=4,
    M24SendError=0x10000000, M24RecvError=0x10004000
};

static Mac24Port *
m24_port(Mac24Bus *bus,unsigned name)
{
    unsigned i;
    for(i=0;name && i<M24Ports;i++)
        if(bus->ports[i].name==name)return &bus->ports[i];
    return NULL;
}

static Mac24Once *
m24_once(Mac24 *ipc,unsigned name)
{
    Mac24Once *once;
    unsigned i;
    for(i=0;i<M24Ports;i++){
        once=&ipc->bus->once[i];
        if(once->name==name && (!name || once->owner==ipc->id))return once;
    }
    return NULL;
}

static void
m24_pop(Mac24Bus *bus,Mac24Port *port,int delivered)
{
    Mac24Msg *msg=port->head;
    port->head=msg->next;
    if(!port->head)port->tail=NULL;
    port->count--;
    bus->queued--;
    if(delivered)bus->receives++;
    else bus->dropped++;
    free(msg);
}

static void
m24_destroy(Mac24Bus *bus,Mac24Port *port)
{
    unsigned i;
    for(i=0;i<M24Ports;i++)
        if(bus->once[i].port==port->name)bus->once[i].name=0;
    while(port->head)m24_pop(bus,port,0);
    memset(port,0,sizeof *port);
    bus->live--;
}

static unsigned
m24_allocate(Mac24 *ipc)
{
    Mac24Bus *bus=ipc->bus;
    Mac24Port *port;
    unsigned i;
    for(i=0;i<M24Ports;i++){
        port=&bus->ports[i];
        if(port->name)continue;
        port->owner=ipc->id;
        port->name=0x1000+(++bus->serial);
        if(++bus->live>bus->peak)bus->peak=bus->live;
        return port->name;
    }
    return 0;
}

static unsigned
m24_send(M20Graph *g,uint64_t at,unsigned n)
{
    Mac24 *ipc=g->posix->ipc;
    Mac24Bus *bus=ipc->bus;
    Mac24Port *dest,*reply=NULL;
    Mac24Once *once=NULL;
    Mac24Msg *msg;
    unsigned char h[M24Header];
    unsigned bits,remote,local,id=ipc->id;
    if(n<M24Header)return M24SendError+8;
    if(n>PgSize)return M24SendError+14;
    if(n%4)return M24SendError+16;
    if(!m22_span(g,at,n,PgR) || !m22_copy(g,at,h,sizeof h,PgR))return M24SendError+2;
    bits=dm32(h);
    remote=bits&31;
    local=(bits>>8)&31;
    if((bits&~0x1f1fU) || dm32(h+16))return M24SendError+16;
    if(remote==M24MoveOnce && dm32(h+8))once=m24_once(ipc,dm32(h+8));
    dest=m24_port(bus,once?once->port:dm32(h+8));
    if(!dest)return M24SendError+3;
    if(remote==M24Make){
        if(dest->owner!=id)return M24SendError+3;
    }else if(remote==M24Copy || remote==M24Move){
        if(!dest->send[id])return M24SendError+3;
    }else if(!once)return M24SendError+10;
    if(local || dm32(h+12)){
        reply=m24_port(bus,dm32(h+12));
        if(!reply)return M24SendError+9;
        if(local==M24MakeOnce || local==M24Make){
            if(reply->owner!=id)return M24SendError+9;
        }else if(local!=M24Copy || !reply->send[id])return M24SendError+9;
    }
    if(dest->count==M24Depth || bus->queued==M24Messages)return M24SendError+4;
    msg=malloc(sizeof *msg);
    if(!msg)return M24SendError+13;
    if(!m22_copy(g,at,msg->bytes,n,PgR)){free(msg);return M24SendError+2;}
    msg->size=n;
    msg->reply=dm32(h+12);
    msg->once=local==M24MakeOnce;
    msg->next=NULL;
    /* A failed enqueue must leave MOVE rights reusable. */
    if(remote==M24Move)dest->send[id]--;
    if(once)once->name=0;
    if(dest->tail)dest->tail->next=msg;
    else dest->head=msg;
    dest->tail=msg;
    dest->count++;
    bus->sends++;
    if(++bus->queued>bus->high)bus->high=bus->queued;
    return 0;
}

static unsigned
m24_receive(M20Graph *g,uint64_t at,unsigned n,unsigned name,unsigned options)
{
    Mac24 *ipc=g->posix->ipc;
    Mac24Bus *bus=ipc->bus;
    Mac24Port *port=m24_port(bus,name),*reply;
    Mac24Once *once=NULL;
    Mac24Msg *msg;
    unsigned remote=0,bits=M24Move<<8;
    if(!port || port->owner!=ipc->id)return M24RecvError+2;
    msg=port->head;
    if(!msg)return M24RecvError+3;
    if(n<msg->size+8){
        if(options&4){
            if(n<8 || !m22_span(g,at,8,PgW) || !m22_store(g,at+4,msg->size,4))
                return M24RecvError+8;
        }else m24_pop(bus,port,0);
        return M24RecvError+4;
    }
    if(!m22_span(g,at,msg->size+8,PgW))return M24RecvError+8;
    reply=m24_port(bus,msg->reply);
    if(reply){
        if(msg->once){
            once=m24_once(ipc,0);
            if(!once)return M24RecvError+11;
            remote=0x1000+(++bus->serial);
            bits|=M24MoveOnce;
        }else{
            remote=reply->name;
            bits|=M24Move;
        }
    }else if(msg->reply)remote=UINT32_MAX;
    m23_put(msg->bytes,bits,4);
    m23_put(msg->bytes+4,msg->size,4);
    m23_put(msg->bytes+8,remote,4);
    m23_put(msg->bytes+12,name,4);
    m23_put(msg->bytes+msg->size,0,4);
    m23_put(msg->bytes+msg->size+4,8,4);
    if(!m22_copy(g,at,msg->bytes,msg->size+8,PgW))return M24RecvError+8;
    if(once){
        once->owner=ipc->id;
        once->port=reply->name;
        once->name=remote;
    }else if(reply)reply->send[ipc->id]++;
    m24_pop(bus,port,1);
    return 0;
}

static unsigned
m24_message(M20Graph *g,const char *name,Mac21Word *a)
{
    unsigned options=(unsigned)a[1],n=(unsigned)a[2],rc;
    unsigned char h[16];
    if(strcmp(name,"_mach_msg")){
        if(!m22_span(g,a[0],16,PgR) || !m22_copy(g,a[0],h,16,PgR))return M24SendError+2;
        if(!strcmp(name,"_mach_msg_send"))return m24_send(g,a[0],dm32(h+4));
        return m24_receive(g,a[0],dm32(h+4),dm32(h+12),0);
    }
    if(!(options&3) || (options&~0x117U) || ((options&0x110) && (unsigned)a[5]))
        return M24SendError+19;
    if(options&1){
        rc=m24_send(g,a[0],n);
        if(rc)return rc;
    }
    if(options&2)return m24_receive(g,a[0],(unsigned)a[3],(unsigned)a[4],options);
    return 0;
}

static unsigned
m24_out(M20Graph *g,uint64_t at,unsigned value)
{
    return m22_span(g,at,4,PgW) && m22_store(g,at,value,4)?0:M24BadArg;
}

static unsigned
m24_bootstrap(M20Graph *g,const char *name,Mac21Word *a)
{
    Mac24 *ipc=g->posix->ipc;
    Mac24Bus *bus=ipc->bus;
    Mac24Port *port;
    char key[128];
    unsigned i;
    if((unsigned)a[0]!=M24Bootstrap || m23_string(g,a[1],key,sizeof key) || !*key)
        return M24BadArg;
    for(i=0;i<M24Ports;i++){
        port=&bus->ports[i];
        if(strcmp(key,port->service))continue;
        if(!strcmp(name,"_bootstrap_register"))return 1101;
        if(m24_out(g,a[2],port->name))return M24BadArg;
        port->send[ipc->id]++;
        bus->lookups++;
        return 0;
    }
    if(!strcmp(name,"_bootstrap_look_up"))return 1102;
    port=m24_port(bus,(unsigned)a[2]);
    if(!port || port->owner!=ipc->id || !port->send[ipc->id])return M24BadRight;
    if(port->service[0])return 1101;
    memmove(port->service,key,strlen(key)+1);
    return 0;
}

static unsigned
m24_mach(M20Graph *g,const char *name,Mac21Word *a)
{
    Mac24 *ipc=g->posix->ipc;
    unsigned n=(unsigned)a[1],right=(unsigned)a[2],id=ipc->id,value,recv,send;
    Mac24Port *port;
    Mac24Once *once;
    int delta;
    if(!strncmp(name,"_mach_msg",9))return m24_message(g,name,a);
    if(!strncmp(name,"_bootstrap_",11))return m24_bootstrap(g,name,a);
    if(!strcmp(name,"_mach_task_self"))return M24Task;
    if(!strcmp(name,"_mach_reply_port"))return m24_allocate(ipc);
    if((unsigned)a[0]!=M24Task)return M24BadArg;
    if(!strcmp(name,"_task_get_bootstrap_port"))return m24_out(g,a[1],M24Bootstrap);
    if(!strcmp(name,"_mach_port_allocate")){
        if(n!=1 || !m22_span(g,a[2],4,PgW))return M24BadArg;
        value=m24_allocate(ipc);
        return value?m24_out(g,a[2],value):M24NoSpace;
    }
    port=m24_port(ipc->bus,n);
    once=n?m24_once(ipc,n):NULL;
    recv=port && port->owner==id;
    send=port?port->send[id]:0;
    if(!recv && !send && !once)return M24BadName;
    if(!strcmp(name,"_mach_port_type"))
        return m24_out(g,a[2],(send?0x10000:0)|(recv?0x20000:0)|(once?0x40000:0));
    if(!strcmp(name,"_mach_port_get_refs")){
        if(right>2)return M24BadArg;
        return m24_out(g,a[3],right==0?send:right==1?recv:once!=NULL);
    }
    if(!strcmp(name,"_mach_port_destroy")){
        if(recv)m24_destroy(ipc->bus,port);
        else if(once)once->name=0;
        else port->send[id]=0;
        return 0;
    }
    if(!strcmp(name,"_mach_port_deallocate")){
        if(once)once->name=0;
        else if(send)port->send[id]--;
        else return M24BadRight;
        return 0;
    }
    if(!strcmp(name,"_mach_port_insert_right")){
        if(!recv || right!=n || (unsigned)a[3]!=M24Make)return M24BadRight;
        port->send[id]++;
        return 0;
    }
    delta=(int)a[3];
    if(right==1 && recv && delta==-1){m24_destroy(ipc->bus,port);return 0;}
    if(right || !send)return M24BadRight;
    if(delta<-(int)send || delta>65535-(int)send)return M24BadArg;
    port->send[id]=send+delta;
    return 0;
}
