/* SPDX-License-Identifier: GPL-3.0-only */
#include "m24_mach.h"
#include "m24_objects.h"

static int
m24_start(M20Graph *g)
{
    Mac22 *p=g->posix;
    Mac24 *ipc=malloc(sizeof *ipc);
    if(!ipc)return 0;
    memset(ipc,0,sizeof *ipc);
    if(p->task)ipc->bus=p->task->parent->ipc->bus;
    else{
        ipc->bus=malloc(sizeof *ipc->bus);
        if(!ipc->bus){free(ipc);return 0;}
        memset(ipc->bus,0,sizeof *ipc->bus);
    }
    p->ipc=ipc;
    ipc->id=p->pid-1000;
    return m22_store(g,p->base+40,M24Task,4) && m22_store(g,p->base+44,M24Bootstrap,4);
}

static int
m24_field(Mac24 *ipc,Mac24Object *dict,const char *key,uint64_t value,const char *text)
{
    Mac24Object *v;
    int ok;
    if(text)v=m24_value(ipc,M24String,0,(const unsigned char *)text,strlen(text));
    else v=m24_value(ipc,M24Uint,value,NULL,0);
    if(!v)return 0;
    ok=m24_put(ipc,dict,key,dict->count,v);
    m24_drop(ipc,v);
    return ok;
}

/* The broker reports virtual process state only. Echo replies and system
 * replies both own their payload independently of the request. */
static Mac24Object *
m24_system(Mac22 *p,Mac24Object *request)
{
    Mac24 *ipc=p->ipc;
    Mac24Object *d=m24_new(ipc,M24Dict);
    unsigned i;
    if(!d)return NULL;
    i=m24_find(request,"request_id");
    if(!m24_field(ipc,d,"system",0,"Ryzova") ||
       !m24_field(ipc,d,"arch",0,p->cpu==16384?"arm64":"x86_64") ||
       !m24_field(ipc,d,"pid",p->pid,NULL) || !m24_field(ipc,d,"uid",501,NULL) ||
       !m24_field(ipc,d,"gid",20,NULL) || !m24_field(ipc,d,"page_size",p->cpu,NULL) ||
       !m24_field(ipc,d,"vfs_free_blocks",M23Pages-p->world->pages,NULL) ||
       !m24_field(ipc,d,"queued_messages",ipc->bus->queued,NULL) ||
       (i<request->count && request->entries[i].value->kind==M24Uint &&
        !m24_field(ipc,d,"request_id",request->entries[i].value->number,NULL))){
        m24_drop(ipc,d);
        return NULL;
    }
    return d;
}

static int
m24_connection(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac24 *ipc=g->posix->ipc;
    Mac24Object *c,*request,*response;
    const char *service;
    if(!strcmp(op,"create_mach_service")){
        if(a[1] || a[2])return 0;
        c=m24_scalar(g,M24Connection,a[0],0);
        if(!c)return 0;
        c->number=1;
        *r=m24_handle(ipc,c);
        return 1;
    }
    c=m24_get(ipc,a[0]);
    if(!c || c->kind!=M24Connection)return 0;
    if(!strcmp(op,"get_name"))return m24_readvalue(g,c,M24Connection,0,r);
    if(!strcmp(op,"cancel")){c->number=UINT64_MAX;return 1;}
    if(!strcmp(op,"send_message_with_reply_sync")){
        request=m24_get(ipc,a[1]);
        if(!request || request->kind!=M24Dict)return 0;
        ipc->bus->requests++;
        service=(const char *)c->bytes;
        *r=M24Global+16*M24Invalid;
        if(c->number)return 1;
        if(!strcmp(service,"org.ryzova.echo"))response=m24_snapshot(ipc,request);
        else if(!strcmp(service,"org.ryzova.system"))response=m24_system(g->posix,request);
        else return 1;
        if(!response)return 0;
        *r=m24_handle(ipc,response);
        ipc->bus->replies++;
        return 1;
    }
    if(c->number==UINT64_MAX)return 0;
    if(!strcmp(op,"suspend"))c->number++;
    else if(!strcmp(op,"activate")){if(c->number)c->number--;}
    else if(!strcmp(op,"resume") && c->number)c->number--;
    else return 0;
    return 1;
}

static int
m24_service(M20Graph *g,const char *name,Mac21Word *a,Mac21Word *r)
{
    Mac24 *ipc=g->posix->ipc;
    Mac24Object *o;
    const char *sep;
    unsigned kind;
    char type[16];
    if(strncmp(name,"_xpc_",5)){
        *r=m24_mach(g,name,a);
        return 1;
    }
    name+=5;
    if(!strncmp(name,"dictionary_",11))return m24_container(g,name+11,M24Dict,a,r);
    if(!strncmp(name,"array_",6))return m24_container(g,name+6,M24Array,a,r);
    if(!strncmp(name,"connection_",11))return m24_connection(g,name+11,a,r);
    if(!strcmp(name,"retain") || !strcmp(name,"release") ||
       !strcmp(name,"get_type") || !strcmp(name,"copy")){
        if(a[0]==M24Global+16*M24Invalid){
            *r=!strcmp(name,"get_type")?M24Global+16*M24Error:a[0];
            return 1;
        }
        o=m24_get(ipc,a[0]);
        if(!o)return 0;
        if(!strcmp(name,"release"))m24_drop(ipc,o);
        else if(!strcmp(name,"retain")){o->refs++;*r=a[0];}
        else if(!strcmp(name,"get_type"))*r=M24Global+16*o->kind;
        else{
            o=m24_snapshot(ipc,o);
            if(!o)return 0;
            *r=m24_handle(ipc,o);
        }
        return 1;
    }
    sep=strchr(name,'_');
    if(!sep || (unsigned)(sep-name)>=sizeof type)return 0;
    memmove(type,name,sep-name);
    type[sep-name]=0;
    kind=m24_kind(type);
    if(!kind)return 0;
    if(!strcmp(sep,"_create")){
        o=m24_scalar(g,kind,a[0],a[1]);
        if(!o)return 0;
        *r=m24_handle(ipc,o);
        return 1;
    }
    o=m24_get(ipc,a[0]);
    if(!o || o->kind!=kind)return 0;
    if(!strcmp(sep,"_get_length")){*r=o->count;return 1;}
    return m24_readvalue(g,o,kind,0,r);
}

static void
m24_finish(Mac22 *p)
{
    Mac24 *ipc=p->ipc;
    Mac24Bus *bus=ipc->bus;
    Mac24Port *port;
    Mac24Object *o;
    unsigned i;
    /* Every object is local. Sweep outstanding handles exactly once,
     * including leaked containers, without following guest references. */
    for(i=0;i<M24Objects;i++){
        o=&ipc->objects[i];
        if(!o->refs)continue;
        if(o->bytes)free(o->bytes);
        if(o->entries)free(o->entries);
        bus->reclaimed++;
        bus->objects--;
    }
    for(i=0;i<M24Ports;i++){
        port=&bus->ports[i];
        if(port->name && port->owner==ipc->id)m24_destroy(bus,port);
        else port->send[ipc->id]=0;
        if(bus->once[i].owner==ipc->id)bus->once[i].name=0;
    }
    free(ipc);
    if(p->task)return;
#ifdef CW_PLAN9
    fprint(2,"M24_MACH ports_peak=%ud ports_left=%ud queue_peak=%ud pending=%ud sent=%ud received=%ud dropped=%ud lookups=%ud\n",
#else
    fprintf(stderr,"M24_MACH ports_peak=%u ports_left=%u queue_peak=%u pending=%u sent=%u received=%u dropped=%u lookups=%u\n",
#endif
            bus->peak,bus->live,bus->high,bus->queued,bus->sends,bus->receives,bus->dropped,bus->lookups);
#ifdef CW_PLAN9
    fprint(2,"M24_XPC objects=%ud objects_peak=%ud objects_left=%ud reclaimed=%ud requests=%ud replies=%ud\n",
#else
    fprintf(stderr,"M24_XPC objects=%u objects_peak=%u objects_left=%u reclaimed=%u requests=%u replies=%u\n",
#endif
            bus->created,bus->maxobj,bus->objects,bus->reclaimed,bus->requests,bus->replies);
    free(bus);
}
