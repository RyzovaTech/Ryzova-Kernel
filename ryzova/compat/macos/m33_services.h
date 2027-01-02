/* SPDX-License-Identifier: GPL-3.0-only */
static int
s33_accept(char *list,const char *token,unsigned len)
{
    unsigned i;
    if(!len || (len==1 && token[0]=='-'))return 0;
    while(*list){
        for(i=0;i<len && list[i] && list[i]!=',' && s33_lower(list[i])==s33_lower(token[i]);i++)
            ;
        if(i==len && (!list[i] || list[i]==','))return 1;
        while(*list && *list!=',')list++;
        if(*list)list++;
    }
    return 0;
}

static char *
s33_suffix(char *name)
{
    char *dot=NULL;
    for(;*name;name++){
        if(*name=='.')dot=name+1;
        if(*name=='/')dot=NULL;
    }
    return dot?dot:name;
}

static unsigned
s33_handler(B32Server *s,unsigned file,unsigned after)
{
    S33Shell *d=s->shell;
    char *ext=s33_suffix(d->file[file].name);
    unsigned i,id;
    if(!after && d->preferred[file])return d->preferred[file];
    for(i=0;i<s->count;i++){
        id=1+(after+i)%s->count;
        if(s33_accept(d->app[id].types,ext,strlen(ext)))return id;
    }
    return 0;
}

static unsigned
s33_resolve(B32Server *s,const char *name,unsigned *file)
{
    S33Shell *d=s->shell;
    unsigned i;
    const char *p;
    *file=0;
    for(p=name;*p && *p!=':';p++)if((unsigned char)*p<32)return 0;
    if(*p){
        if(!p[1])return 0;
        for(i=1;i<=s->count;i++)if(s33_accept(d->app[i].schemes,name,p-name))return i;
    }else for(i=1;i<=d->count;i++)if(!d->file[i].trashed && s33_eq(d->file[i].name,name)){
        *file=i;
        return s33_handler(s,i,0);
    }
    return 0;
}

/* Newly requested workers join only between frame barriers. A running
 * worker is raised, and gets a bounded, independent FIFO of open events. */
static unsigned
s33_request(B32Server *s,unsigned id,unsigned file,const char *target)
{
    S33Shell *d=s->shell;
    S33App *a;
    S33Item *item;
    unsigned i,bit;
    if(!id || id>s->count || s->closed)return 0;
    bit=b32_bit(id);
    if((s->closing&bit) || (!(s->live&bit) && d->starts>=S33LaunchLimit))return 0;
    a=d->app+id;
    if(target){
        if(a->used==S33Slots)return 0;
        item=&a->items[(a->first+a->used)%S33Slots];
        if(!s33_copy(item->name,sizeof item->name,target))return 0;
        item->file=file;a->used++;d->opens++;
        if(file){
            for(i=0;i<S33Slots-1 && d->recent[i]!=file;i++)
                ;
            for(;i;i--)d->recent[i]=d->recent[i-1];
            d->recent[0]=file;
        }
    }
    d->notice=NULL;
    if(!d->volume || !d->volume->mode)d->finder=0;
    if(s->live&bit){b32_raise(s,id);d->raise=0;}
    else{d->pending|=bit;d->raise=id;}
    return id;
}

static int
s33_service(B32Server *s,unsigned id,B32Record *q)
{
    S33Shell *d=s->shell;
    B32Peer *c=s->peer+id;
    S33App *a=d->app+id;
    S33Item *item;
    S33File *f;
    unsigned v=0,i,n,file=0;
    char *p=(char *)s->buf;
    if(q->n>=256)return 0;
    p[q->n]=0;
    switch(q->op){
    case S33Launch:
        for(i=1;i<=s->count;i++)if(s33_eq(d->app[i].key,p) || s33_eq(d->app[i].title,p)){
            v=s33_request(s,i,0,NULL);
            break;
        }
        break;
    case S33Resolve:case S33Open:
        v=s33_resolve(s,p,&file);
        if(q->op==S33Open && v)v=s33_request(s,v,file,file?d->file[file].name:p);
        break;
    case S33Next:
        if(!a->used)break;
        item=a->items+a->first;
        n=strlen(item->name)+1;
        if(q->a<n){v=n;break;}
        a->current=item->file;
        a->first=(a->first+1)%S33Slots;
        a->used--;d->deliveries++;
        return b32_reply(c,n,0,0,(unsigned char *)item->name,n);
    case S33Read:
        if(!a->current)break;
        f=d->file+a->current;
        if(f->picture){
            if(!q->b || q->a!=f->pictureBytes){v=f->pictureBytes;break;}
            d->reads++;
            return b32_reply(c,f->pictureBytes,0,0,f->picture,f->pictureBytes);
        }
        if(q->a<f->bytes){v=f->bytes;break;}
        d->reads++;
        return b32_reply(c,f->bytes,0,0,f->data,f->bytes);
    case S33Identity:
        if(!q->a || q->a>s->count)return 0;
        p=q->b?d->app[q->a].key:d->app[q->a].title;
        return b32_reply(c,1,0,0,(unsigned char *)p,strlen(p));
    case S33Pin:
        if(q->a)d->pinned|=b32_bit(id);
        else d->pinned&=~b32_bit(id);
        v=1;
        break;
    default:return 0;
    }
    return b32_reply(c,v,0,0,NULL,0);
}
