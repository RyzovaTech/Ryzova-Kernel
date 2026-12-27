/* SPDX-License-Identifier: GPL-3.0-only */
/* XPC values never contain host pointers visible to a guest. Handles are
 * generation checked. Containers own one reference per populated slot. */
static Mac24Object *
m24_new(Mac24 *ipc,unsigned kind)
{
    Mac24Object *o;
    Mac24Bus *bus=ipc->bus;
    unsigned i;
    for(i=0;i<M24Objects;i++){
        o=&ipc->objects[i];
        if(o->refs)continue;
        if(kind==M24Dict || kind==M24Array){
            o->entries=malloc(M24Items*sizeof *o->entries);
            if(!o->entries)return NULL;
            memset(o->entries,0,M24Items*sizeof *o->entries);
        }
        o->kind=kind;
        o->serial=++ipc->serial;
        o->refs=1;
        bus->created++;
        if(++bus->objects>bus->maxobj)bus->maxobj=bus->objects;
        return o;
    }
    return NULL;
}

static void
m24_drop(Mac24 *ipc,Mac24Object *o)
{
    unsigned i;
    if(!o || --o->refs)return;
    if(o->entries){
        for(i=0;i<o->count;i++)m24_drop(ipc,o->entries[i].value);
        free(o->entries);
    }
    if(o->bytes)free(o->bytes);
    ipc->bus->objects--;
    memset(o,0,sizeof *o);
}

static uint64_t
m24_handle(Mac24 *ipc,Mac24Object *o)
{
    if(!o)return 0;
    return M24Handle+((uint64_t)o->serial<<8)+(unsigned)(o-ipc->objects);
}

static Mac24Object *
m24_get(Mac24 *ipc,uint64_t token)
{
    unsigned i=(unsigned)(token-M24Handle)&255;
    Mac24Object *o;
    if(i>=M24Objects)return NULL;
    o=&ipc->objects[i];
    return o->refs && m24_handle(ipc,o)==token?o:NULL;
}

static Mac24Object *
m24_value(Mac24 *ipc,unsigned kind,uint64_t number,const unsigned char *bytes,unsigned n)
{
    Mac24Object *o=m24_new(ipc,kind);
    if(!o)return NULL;
    o->number=kind==M24Bool?((number&255)!=0):number;
    if(bytes){
        o->bytes=malloc(n+1);
        if(!o->bytes){m24_drop(ipc,o);return NULL;}
        if(n)memmove(o->bytes,bytes,n);
        o->bytes[n]=0;
        o->count=n;
    }
    return o;
}

static Mac24Object *
m24_scalar(M20Graph *g,unsigned kind,uint64_t val,uint64_t len)
{
    Mac22 *p=g->posix;
    if(kind==M24String || kind==M24Connection){
        if(m23_string(g,val,(char *)p->buf,M24Bytes))return NULL;
        return m24_value(p->ipc,kind,0,p->buf,strlen((char *)p->buf));
    }
    if(kind==M24Data){
        if(len>M24Bytes || !m22_span(g,val,len,PgR) ||
           !m22_copy(g,val,p->buf,(unsigned)len,PgR))return NULL;
        return m24_value(p->ipc,kind,0,p->buf,(unsigned)len);
    }
    return m24_value(p->ipc,kind,val,NULL,0);
}

/* Bound traversal by unique objects even with shared subgraphs. */
static int
m24_contains(Mac24 *ipc,Mac24Object *value,Mac24Object *target)
{
    unsigned char seen[M24Objects],queue[M24Objects];
    unsigned i,index,start=0,end=0;
    Mac24Object *o;
    memset(seen,0,sizeof seen);
    index=(unsigned)(value-ipc->objects);
    seen[index]=1;
    queue[end++]=(unsigned char)index;
    while(start<end){
        o=ipc->objects+queue[start++];
        if(o==target)return 1;
        if(!o->entries)continue;
        for(i=0;i<o->count;i++){
            index=(unsigned)(o->entries[i].value-ipc->objects);
            if(seen[index])continue;
            seen[index]=1;
            queue[end++]=(unsigned char)index;
        }
    }
    return 0;
}

static unsigned
m24_find(Mac24Object *o,const char *key)
{
    unsigned i;
    for(i=0;i<o->count;i++)if(!strcmp(o->entries[i].key,key))break;
    return i;
}

/* Replace, append, or remove a dictionary entry. Input is borrowed. */
static int
m24_put(Mac24 *ipc,Mac24Object *o,const char *key,unsigned i,Mac24Object *v)
{
    Mac24Entry *e;
    Mac24Object *old;
    if(i>o->count || (!key && !v))return 0;
    if(!v && i==o->count)return 1;
    if(i>=M24Items || (v && (v->kind==M24Connection || m24_contains(ipc,v,o))))return 0;
    e=&o->entries[i];
    old=e->value;
    if(v){
        if(key)memmove(e->key,key,strlen(key)+1);
        v->refs++;
        e->value=v;
        if(i==o->count)o->count++;
    }else{
        o->count--;
        if(i<o->count)memmove(e,e+1,(o->count-i)*sizeof *e);
        memset(o->entries+o->count,0,sizeof *e);
    }
    m24_drop(ipc,old);
    return 1;
}

/* Copy once per source object. On failure the new root owns everything
 * published so far, including any repeated references. */
static Mac24Object *
m24_clone(Mac24 *ipc,Mac24Object *src,Mac24Object **memo)
{
    Mac24Object *copy,*v;
    Mac24Entry *e;
    unsigned index=(unsigned)(src-ipc->objects),i;
    if(memo[index]){memo[index]->refs++;return memo[index];}
    if(src->kind==M24Connection)return NULL;
    copy=m24_value(ipc,src->kind,src->number,src->bytes,src->count);
    if(!copy)return NULL;
    memo[index]=copy;
    if(src->entries)for(i=0;i<src->count;i++){
        e=&src->entries[i];
        v=m24_clone(ipc,e->value,memo);
        if(!v){m24_drop(ipc,copy);return NULL;}
        copy->entries[i]=*e;
        copy->entries[i].value=v;
        copy->count++;
    }
    return copy;
}

static Mac24Object *
m24_snapshot(Mac24 *ipc,Mac24Object *o)
{
    Mac24Object *memo[M24Objects];
    memset(memo,0,sizeof memo);
    return m24_clone(ipc,o,memo);
}

static unsigned
m24_kind(const char *s)
{
    if(!strcmp(s,"string"))return M24String;
    if(!strcmp(s,"data"))return M24Data;
    if(!strcmp(s,"uint64"))return M24Uint;
    if(!strcmp(s,"int64"))return M24Int;
    if(!strcmp(s,"bool"))return M24Bool;
    if(!strcmp(s,"array"))return M24Array;
    if(!strcmp(s,"dictionary"))return M24Dict;
    return 0;
}

static int
m24_readvalue(M20Graph *g,Mac24Object *v,unsigned kind,uint64_t lenptr,Mac21Word *r)
{
    Mac22 *p=g->posix;
    if(!v || (kind && kind!=v->kind))return 1;
    if(!kind || kind==M24Dict || kind==M24Array)*r=m24_handle(p->ipc,v);
    else if(v->bytes){
        if(kind==M24Data && lenptr && (!m22_span(g,lenptr,8,PgW) || !m22_store(g,lenptr,v->count,8)))return 0;
        *r=p->area+Mac8HeapBytes+M23DirBytes+(uint64_t)(v-p->ipc->objects)*M24Bytes;
        return m22_copy(g,*r,v->bytes,v->count+(kind!=M24Data),PgW);
    }else *r=v->number;
    return 1;
}

static int
m24_container(M20Graph *g,const char *op,unsigned kind,Mac21Word *a,Mac21Word *r)
{
    Mac24 *ipc=g->posix->ipc;
    Mac24Object *o,*v;
    unsigned i,j,k;
    uint64_t n;
    unsigned char ptr[8];
    int dict=kind==M24Dict,ok;
    char key[M24Key];
    if(!strcmp(op,"create") || !strcmp(op,"create_empty")){
        n=!strcmp(op,"create")?a[dict?2:1]:0;
        if(n>M24Items || !m22_span(g,a[0],8*n,PgR) ||
           (dict && !m22_span(g,a[1],8*n,PgR)))return 0;
        o=m24_new(ipc,kind);
        if(!o)return 0;
        for(j=0;j<n;j++){
            if(dict && (!m22_copy(g,a[0]+8*j,ptr,8,PgR) ||
               m23_string(g,dm64(ptr),key,sizeof key)))break;
            if(!m22_copy(g,a[dict?1:0]+8*j,ptr,8,PgR))break;
            v=m24_get(ipc,dm64(ptr));
            i=dict?m24_find(o,key):j;
            if(!v || !m24_put(ipc,o,dict?key:NULL,i,v))break;
        }
        if(j!=n){m24_drop(ipc,o);return 0;}
        *r=m24_handle(ipc,o);
        return 1;
    }
    o=m24_get(ipc,a[0]);
    if(!o || o->kind!=kind)return 0;
    if(!strcmp(op,"get_count")){*r=o->count;return 1;}
    if(!strcmp(op,"append_value")){
        v=m24_get(ipc,a[1]);
        return v && m24_put(ipc,o,NULL,o->count,v);
    }
    if(dict){
        if(m23_string(g,a[1],key,sizeof key))return 0;
        i=m24_find(o,key);
    }else if(a[1]==UINT64_MAX)i=o->count;
    else if(a[1]>=o->count)return !strncmp(op,"get_",4);
    else i=(unsigned)a[1];
    k=m24_kind(op+4);
    if(!strncmp(op,"get_",4))
        return m24_readvalue(g,i<o->count?o->entries[i].value:NULL,k,a[2],r);
    if(!k){
        v=m24_get(ipc,a[2]);
        if(!v && a[2])return 0;
        return m24_put(ipc,o,dict?key:NULL,i,v);
    }
    v=m24_scalar(g,k,a[2],a[3]);
    if(!v)return 0;
    ok=m24_put(ipc,o,dict?key:NULL,i,v);
    m24_drop(ipc,v);
    return ok;
}
