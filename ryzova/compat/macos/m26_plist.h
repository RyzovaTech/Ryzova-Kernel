/* SPDX-License-Identifier: GPL-3.0-only */
/* Share the structural reader with bundle admission. A temporary strong
 * reference per object ID preserves aliases and makes rollback uniform. */
typedef struct M26Plist M26Plist;
struct M26Plist {
    BpObject entries[M26Values];
    M26Value *objects[M26Values];
    unsigned offsets[M26Values], ids[M26Values], count, used;
    unsigned char data[M26Bytes];
};

static uint64_t
m26_be(const unsigned char *p,unsigned n)
{
    uint64_t u=0;
    while(n--)u=(u<<8)|*p++;
    return u;
}

static M26Value *
m26_decode(Mac26 *f,M26Value *data)
{
    M26Plist *pl;
    BpGraph g;
    BpObject *b;
    M26Value *root=NULL,*o,*key,*value;
    unsigned i,j,top,table,size;
    const unsigned char *p;
    int n;
    memset(&g,0,sizeof g);
    if(!m26_as(data,FData) || bp_header(&g,data->bytes,data->count,&top,&table,&size) ||
       g.count>M26Values)return NULL;
    pl=malloc(sizeof *pl);
    if(!pl)return NULL;
    memset(pl,0,sizeof *pl);
    g.objects=pl->entries;
    if(bp_index(&g,data->bytes,table,size) ||
       !bp_visit(&g,g.objects+top,M26Depth) || g.visited!=g.count)goto done;
    for(i=0;i<g.count;i++){
        b=g.objects+i;
        p=b->payload;
        switch(b->kind){
        case 0:o=f->obj+(*p==9);break;
        case 1:case 3:
            if(b->count>8)goto done;
            o=m26_new(f,b->kind==1?FNumber:FDate);
            if(o)o->number=m26_be(p,b->count);
            break;
        case 4:case BpAscii:
            o=m26_blob(f,b->kind==4?FData:FString,p,b->count);
            break;
        case BpWide:
            n=bundle_utf16(p,2*b->count,0,(char *)f->buf,M26Bytes-1);
            if(n<0)goto done;
            o=m26_blob(f,FString,f->buf,n);
            break;
        case BpArray:case BpDict:
            if(b->count>M26Items)goto done;
            o=m26_new(f,b->kind==BpDict?FDict:FArray);
            break;
        default:goto done;
        }
        if(!o)goto done;
        pl->objects[i]=o;
    }
    for(i=0;i<g.count;i++){
        b=g.objects+i;
        if(b->kind!=BpArray && b->kind!=BpDict)continue;
        o=pl->objects[i];
        for(j=0;j<b->count;j++){
            p=b->payload+j*g.width;
            key=NULL;
            if(b->kind==BpDict){
                key=pl->objects[bp_uint(p,g.width)];
                if(m26_index(o,key)!=o->count)goto done;
                p+=b->count*g.width;
            }
            value=pl->objects[bp_uint(p,g.width)];
            if(!m26_put(f,o,key,value))goto done;
        }
    }
    root=pl->objects[top];
    m26_hold(root);
    f->decoded++;
done:
    for(i=0;i<g.count;i++)m26_drop(f,pl->objects[i]);
    free(pl);
    return root;
}

static int
m26_pack(M26Plist *pl,uint64_t value,unsigned n)
{
    if(n>M26Bytes-1-pl->used)return 0;
    while(n--)pl->data[pl->used++]=(unsigned char)(value>>(8*n));
    return 1;
}

static int
m26_marker(M26Plist *pl,unsigned kind,unsigned n)
{
    if(n<15)return m26_pack(pl,kind*16+n,1);
    return m26_pack(pl,kind*16+15,1) && m26_pack(pl,0x11,1) && m26_pack(pl,n,2);
}

static int
m26_emit(Mac26 *f,M26Plist *pl,M26Value *o)
{
    unsigned i,j,k,wide;
    const unsigned char *p,*end;
    M26Value *child;
    int c;
    switch(o->kind){
    case FBoolean:return m26_pack(pl,o->number?9:8,1);
    case FNumber:case FDate:
        return m26_pack(pl,o->kind==FNumber?0x13:0x33,1) && m26_pack(pl,o->number,8);
    case FData:case FString:
        wide=o->kind==FString && o->units!=o->count;
        if(!m26_marker(pl,o->kind==FData?4:wide?6:5,wide?o->units:o->count))return 0;
        if(!wide){
            if(o->count>M26Bytes-1-pl->used)return 0;
            memmove(pl->data+pl->used,o->bytes,o->count);
            pl->used+=o->count;
            return 1;
        }
        p=o->bytes;
        end=p+o->count;
        while(p<end){
            c=compact_utf8_next(&p,end);
            if(c<0)return 0;
            if(c>65535){
                c-=65536;
                if(!m26_pack(pl,0xd800+(c>>10),2))return 0;
                c=0xdc00+(c&1023);
            }
            if(!m26_pack(pl,c,2))return 0;
        }
        return 1;
    case FArray:case FDict:
        if(!m26_marker(pl,o->kind==FDict?BpDict:BpArray,o->count))return 0;
        for(j=o->kind==FDict?0:1;j<2;j++){
            for(i=0;i<o->count;i++){
                child=j?o->values[i]:o->keys[i];
                k=(unsigned)(child-f->obj);
                if(!pl->ids[k]){
                    if(pl->count>=M26Values)return 0;
                    pl->objects[pl->count]=child;
                    pl->ids[k]=++pl->count;
                }
                if(!m26_pack(pl,pl->ids[k]-1,1))return 0;
            }
        }
        return 1;
    default:return 0;
    }
}

static M26Value *
m26_encode(Mac26 *f,M26Value *root)
{
    M26Plist *pl;
    M26Value *data=NULL;
    unsigned i,table;
    if(!root)return NULL;
    pl=malloc(sizeof *pl);
    if(!pl)return NULL;
    memset(pl,0,sizeof *pl);
    memmove(pl->data,"bplist00",8);
    pl->used=8;
    pl->objects[0]=root;
    pl->ids[root-f->obj]=pl->count=1;
    for(i=0;i<pl->count;i++){
        pl->offsets[i]=pl->used;
        if(!m26_emit(f,pl,pl->objects[i]))goto done;
    }
    table=pl->used;
    for(i=0;i<pl->count;i++)if(!m26_pack(pl,pl->offsets[i],2))goto done;
    if(!m26_pack(pl,0x201,8) || !m26_pack(pl,pl->count,8) ||
       !m26_pack(pl,0,8) || !m26_pack(pl,table,8))goto done;
    data=m26_blob(f,FData,pl->data,pl->used);
    if(data)f->encoded++;
done:
    free(pl);
    return data;
}

/* Reuse M23 path traversal, permissions, page reservations and unlinked
 * node lifetimes. Atomic replacement keeps already open descriptors valid. */
static int
m26_file(M20Graph *g,M26Value *path,M26Value *data,int atomic,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac26 *f=p->foundation;
    Mac23World *w=p->world;
    Mac23Path dst;
    Mac23Node *old,*node;
    uint64_t addr;
    if(!m26_as(path,FString))return 0;
    addr=m26_pointer(g,path);
    if(!addr)return 0;
    *r=0;
    if(m23_path(g,M23Cwd,addr,&dst) || dst.slash || dst.special)return 1;
    old=dst.node;
    if(old && (old->dir || old->grant))return 1;
    if(!data){
        if(!old || !(old->mode&0400) || old->size>=M26Bytes)return 1;
        m23_transfer(old,0,f->buf,(unsigned)old->size,0);
        f->files++;
        return m26_result(f,m26_blob(f,FData,f->buf,(unsigned)old->size),r,1);
    }
    if((old && !(old->mode&0200)) || ((!old || atomic) && !m23_canchange(&dst)))return 1;
    node=old;
    if(!old || atomic){
        node=m23_new(w,dst.parent,dst.name,0,old?old->mode:0666&~p->mask);
        if(!node)return 1;
    }
    if(data->count && !m23_reserve(w,node,0,data->count)){
        if(old!=node){node->parent=NULL;m23_reclaim(w,node);}
        return 1;
    }
    m23_transfer(node,0,data->bytes,data->count,1);
    m23_shrink(w,node,data->count);
    if(node!=old){
        w->creates++;
        if(old){old->parent=NULL;m23_reclaim(w,old);w->renames++;}
    }
    f->files++;
    *r=1;
    return 1;
}
