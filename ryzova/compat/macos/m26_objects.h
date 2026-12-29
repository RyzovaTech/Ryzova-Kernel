/* SPDX-License-Identifier: GPL-3.0-only */
#include "bundle.h"
#include "bundle_unicode.h"
#include "bundle_graph.h"

static unsigned
m26_kind(unsigned cls)
{
    switch(cls){
    case FMutableString:return FString;
    case FMutableArray:return FArray;
    case FMutableDict:return FDict;
    case FMutableData:return FData;
    case FConstantInt:return FNumber;
    default:return cls;
    }
}

static unsigned
m26_class(uint64_t id)
{
    if(id<=M26Class || id-M26Class>=16*M26Classes || id%16)return 0;
    return (unsigned)((id-M26Class)/16);
}

static unsigned
m26_named(const char *s)
{
    unsigned i;
    for(i=1;i<M26Classes;i++)if(!strcmp(s,m26_classes[i]))return i;
    return 0;
}

static M26Value *
m26_new(Mac26 *f,unsigned cls)
{
    M26Value *o;
    unsigned i;
    for(i=0;i<M26Values;i++){
        o=f->obj+i;
        if(o->refs)continue;
        memset(o,0,sizeof *o);
        o->token=M26Handle+((uint64_t)++f->serial<<8)+i;
        o->kind=m26_kind(cls);
        o->cls=cls==FBoolean?FNumber:cls;
        o->refs=1;
        f->made++;
        if(++f->live>f->peak)f->peak=f->live;
        return o;
    }
    return NULL;
}

static void
m26_hold(M26Value *o)
{
    if(!o->constant)o->refs++;
}

/* Collection edges and scheduled releases own distinct references.
 * A guest can only consume the unreserved portion of the count. */
static void m26_drop(Mac26 *,M26Value *);

static void
m26_unpin(Mac26 *f,M26Value *o)
{
    if(!o || o->constant)return;
    o->pinned--;
    m26_drop(f,o);
}

static void
m26_drop(Mac26 *f,M26Value *o)
{
    unsigned i;
    if(!o || o->constant || --o->refs)return;
    if(o->kind>=F30App)m30_dispose(f,o);
    if(o->kind==F29Layer)m29_dispose(f->animation,o);
    if(o->kind>=F28Provider && o->kind<=F28Run)f->textbytes-=(unsigned)o->number;
    if(o->kind==FDict || o->kind==FArray || o->kind>=F28Provider){
        for(i=0;i<o->count;i++){
            if(o->kind==FDict)m26_unpin(f,o->keys[i]);
            m26_unpin(f,o->values[i]);
        }
    }
    if(o->bytes)free(o->bytes);
    o->bytes=NULL;
    f->live--;
}

/* Cache the UTF-16 unit count independently of the UTF-8 byte count. */
static int
m26_bytes(M26Value *o,const unsigned char *s,unsigned n)
{
    const unsigned char *p=s;
    unsigned units=0;
    int c;
    unsigned char *copy;
    if(n>=M26Bytes)return 0;
    if(o->kind==FString){
        while(p<s+n){
            c=compact_utf8_next(&p,s+n);
            if(c<=0)return 0;
            units+=c>65535?2:1;
        }
    }
    copy=malloc(n+1);
    if(!copy)return 0;
    if(n)memmove(copy,s,n);
    copy[n]=0;
    if(o->bytes)free(o->bytes);
    o->bytes=copy;
    o->count=n;
    o->units=units;
    return 1;
}

static M26Value *
m26_blob(Mac26 *f,unsigned cls,const unsigned char *p,unsigned n)
{
    M26Value *o=m26_new(f,cls);
    if(o && !m26_bytes(o,p,n)){m26_drop(f,o);return NULL;}
    return o;
}

static int
m26_unit(M26Value *o,uint64_t index,Mac21Word *r)
{
    const unsigned char *p=o->bytes,*end=p+o->count;
    int c;
    if(index>=o->units)return 0;
    while(p<end){
        c=compact_utf8_next(&p,end);
        if(c<0)return 0;
        if(c>65535){
            c-=65536;
            if(!index--){*r=0xd800+(c>>10);return 1;}
            c=0xdc00+(c&1023);
        }
        if(!index--){*r=c;return 1;}
    }
    return 0;
}

/* Only validated main-image literal records can introduce new identities. */
static M26Value *
m26_get(M20Graph *g,uint64_t at)
{
    Mac26 *f=g->posix->foundation;
    Mac21IO *io=&g->io;
    M26Value *o;
    unsigned char h[32];
    unsigned i,flags;
    int n;
    uint64_t ptr,len;
    if(!at)return NULL;
    if(at>=M26Handle){
        i=(unsigned)(at&255);
        if(i>=M26Values)return NULL;
        o=f->obj+i;
        return o->refs && o->token==at?o:NULL;
    }
    for(i=2;i<M26Values;i++){
        o=f->obj+i;
        if(o->constant && o->token==at)return o;
    }
    if(at>=io->integers && (at-io->integers)%24==0 && (at-io->integers)/24<io->intcount){
        if(!m22_copy(g,at,h,24,PgR) || dm64(h)!=M26ID(FConstantInt))return NULL;
        o=m26_new(f,FConstantInt);
        if(o)o->number=dm64(h+16);
    }else{
        if(at<io->cfstrings || (at-io->cfstrings)%32 || (at-io->cfstrings)/32>=io->literals ||
           !m22_copy(g,at,h,32,PgR) || dm64(h)!=M26Global)return NULL;
        flags=dm32(h+8);
        ptr=dm64(h+16);
        len=dm64(h+24);
        if(len>=M26Bytes || ptr<io->base || ptr>=io->end)return NULL;
        if(flags==0x7d0){
            if(2*len>M26Bytes || 2*len>io->end-ptr || !m22_copy(g,ptr,f->tmp,2*len,PgR))return NULL;
            n=bundle_utf16(f->tmp,2*len,1,(char *)f->buf,M26Bytes-1);
            if(n<0)return NULL;
        }else{
            if(flags!=0x7c8 || len>io->end-ptr || !m22_copy(g,ptr,f->buf,len,PgR))return NULL;
            n=(int)len;
        }
        o=m26_blob(f,FString,f->buf,n);
    }
    if(!o)return NULL;
    o->constant=1;
    o->token=at;
    f->literals++;
    return o;
}

static int
m26_as(M26Value *o,unsigned type)
{
    return o && o->kind==type;
}

static int
m26_text(M26Value *a,M26Value *b)
{
    return m26_as(a,FString) && m26_as(b,FString) &&
        a->count==b->count && !memcmp(a->bytes,b->bytes,a->count);
}

static unsigned
m26_index(M26Value *o,M26Value *key)
{
    unsigned i;
    for(i=0;i<o->count;i++)if(m26_text(o->keys[i],key))break;
    return i;
}

static int
m26_match(Mac26 *f,M26Value *a,M26Value *b,unsigned depth)
{
    unsigned i,j;
    if(!a || !b || !depth)return 0;
    if(a==b || f->pairs[a-f->obj][b-f->obj])return 1;
    if(a->kind!=b->kind || a->count!=b->count || a->number!=b->number)return 0;
    if(a->kind==FString || a->kind==FData)
        return !memcmp(a->bytes,b->bytes,a->count);
    if(a->kind==FObject || a->kind==FPool || a->kind>=F28Provider)return 0;
    for(i=0;i<a->count;i++){
        j=a->kind==FDict?m26_index(b,a->keys[i]):i;
        if(j==b->count || !m26_match(f,a->values[i],b->values[j],depth-1))return 0;
    }
    f->pairs[a-f->obj][b-f->obj]=1;
    return 1;
}

static int
m26_equal(Mac26 *f,M26Value *a,M26Value *b)
{
    memset(f->pairs,0,sizeof f->pairs);
    return m26_match(f,a,b,M26Depth);
}

/* Validate a proposed edge against all existing ancestors. Memoization
 * keeps shared subgraphs linear and detects cycles on the active path. */
static unsigned
m26_height(Mac26 *f,M26Value *o,unsigned left)
{
    unsigned i,h,high=1;
    if(!left)return 0;
    if(o->mark==f->stamp)return o->height<=left?o->height:0;
    o->mark=f->stamp;
    o->height=0;
    if(o->kind==FArray || o->kind==FDict || o->kind>=F28Provider){
        for(i=0;i<o->count;i++){
            h=m26_height(f,o->values[i],left-1);
            if(!h)return 0;
            if(h>=high)high=h+1;
        }
    }
    o->height=high;
    return high;
}

static int
m26_put(Mac26 *f,M26Value *o,M26Value *key,M26Value *v)
{
    unsigned i,j;
    M26Value *old=NULL,*stored=key;
    if(!v || (o->kind==FDict?!m26_as(key,FString):o->kind!=FArray || key!=NULL))return 0;
    i=key?m26_index(o,key):o->count;
    if(i>=M26Items)return 0;
    if(i<o->count)old=o->values[i];
    else{
        if(key && key->cls==FMutableString){
            stored=m26_blob(f,FString,key->bytes,key->count);
            if(!stored)return 0;
        }else if(key)m26_hold(key);
        o->keys[i]=stored;
        o->count++;
    }
    o->values[i]=v;
    f->stamp++;
    for(j=0;j<M26Values;j++){
        if(f->obj[j].refs && !m26_height(f,f->obj+j,M26Depth)){
            o->values[i]=old;
            if(!old){o->count--;m26_drop(f,stored);}
            return 0;
        }
    }
    if(!old && stored && !stored->constant)stored->pinned++;
    m26_hold(v);
    if(!v->constant)v->pinned++;
    m26_unpin(f,old);
    return 1;
}

static void
m26_remove(Mac26 *f,M26Value *o,unsigned i)
{
    m26_unpin(f,o->keys[i]);
    m26_unpin(f,o->values[i]);
    o->count--;
    for(;i<o->count;i++){
        o->keys[i]=o->keys[i+1];
        o->values[i]=o->values[i+1];
    }
}

static M26Value *
m26_snapshot(Mac26 *f,M26Value *o,int writable)
{
    unsigned cls=o->kind,i;
    M26Value *v;
    if(o->kind==FPool)return NULL;
    if(writable){
        if(cls==FString)cls=FMutableString;
        else if(cls==FData)cls=FMutableData;
        else if(cls==FDict)cls=FMutableDict;
        else if(cls==FArray)cls=FMutableArray;
        else return NULL;
    }
    if(o->kind==FData || o->kind==FString)return m26_blob(f,cls,o->bytes,o->count);
    if(o->kind!=FDict && o->kind!=FArray){m26_hold(o);return o;}
    v=m26_new(f,cls);
    if(!v)return NULL;
    for(i=0;i<o->count;i++){
        if(!m26_put(f,v,o->keys[i],o->values[i])){m26_drop(f,v);return NULL;}
    }
    return v;
}

static int
m26_push(Mac26 *f,Mac21Word *r)
{
    if(f->depth==M26Depth)return 0;
    f->marks[f->depth]=f->pending;
    *r=f->pools[f->depth++]=M26Pool+ ++f->next;
    f->pushed++;
    return 1;
}

static int
m26_pop(M20Graph *g,uint64_t token)
{
    Mac26 *f=g->posix->foundation;
    M26Value *o;
    if(!f->depth || f->pools[f->depth-1]!=token)return 0;
    f->depth--;
    while(f->pending>f->marks[f->depth]){
        o=m26_get(g,f->deferred[--f->pending]);
        if(!o || !o->pinned)return 0;
        m26_unpin(f,o);
    }
    f->popped++;
    return 1;
}

static int
m26_result(Mac26 *f,M26Value *o,Mac21Word *r,int deferred)
{
    if(!o)return 0;
    if(deferred && !o->constant){
        if(f->pending==M26Pending || o->kind==FPool || o->refs<=o->pinned)return 0;
        o->pinned++;
        f->deferred[f->pending++]=o->token;
    }
    *r=o->token;
    return 1;
}

static uint64_t
m26_pointer(M20Graph *g,M26Value *o)
{
    Mac26 *f=g->posix->foundation;
    uint64_t at=f->base+(o-f->obj)*M26Bytes;
    return m22_copy(g,at,o->bytes,o->count+1,PgW)?at:0;
}
