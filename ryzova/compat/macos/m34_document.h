/* SPDX-License-Identifier: GPL-3.0-only */
/* A file selector sends one logical path and a bounded optional body.
 * No guest token or native pointer crosses the workspace pipes. */
enum { F34Manager=F32Running+1,F34Doc };
static int
d34_request(B32Record *v,unsigned op,const char *path,const unsigned char *body,
            unsigned bytes,unsigned char *out)
{
    unsigned n=strlen(path);
    unsigned char *packet;
    int ok;
    memset(v,0,sizeof *v);
    if(!n || n>=D34Path || bytes>B32Bytes)return 1;
    packet=malloc(n+1+bytes);
    if(!packet)return 0;
    memmove(packet,path,n+1);
    if(bytes)memmove(packet+n+1,body,bytes);
    ok=b32_request(v,op,n,0,packet,n+1+bytes,out,out?B32Bytes:0);
    free(packet);
    return ok;
}

static int
d34_directory(M20Graph *g,const char *path,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    B32Record v;
    unsigned char *names=g->posix->buf;
    M26Value *list[M26Items];
    unsigned i=0,n=0,j;
    int ok=0;
    if(!d34_request(&v,D34List,path,NULL,0,names))return 0;
    if(!v.op)return 1;
    while(i<v.n){
        for(j=i;j<v.n && names[j];j++)
            ;
        if(j==i || j>=v.n || n==M26Items)goto done;
        list[n]=m26_blob(f,FString,names+i,j-i);
        if(!list[n])goto done;
        n++;i=j+1;
    }
    ok=u30_list(g,list,n,r);
done:
    while(n)m26_drop(f,list[--n]);
    return ok;
}

static int
d34_manager(M20Graph *g,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    B32Record v;
    M26Value *name,*other=NULL;
    unsigned op;
    char *path;
    if(!strcmp(sel,"fileExistsAtPath:") || !strcmp(sel,"contentsAtPath:"))op=D34Read;
    else if(!strcmp(sel,"contentsOfDirectoryAtPath:error:"))op=D34List;
    else if(!strcmp(sel,"createFileAtPath:contents:attributes:"))op=D34Create;
    else if(!strcmp(sel,"copyItemAtPath:toPath:error:"))op=D34Copy;
    else if(!strcmp(sel,"moveItemAtPath:toPath:error:"))op=D34Move;
    else if(!strcmp(sel,"ryz_trashItemAtPath:"))op=D34Trash;
    else if(!strcmp(sel,"ryz_restoreItemAtPath:"))op=D34Restore;
    else return -1;
    *r=0;
    name=m26_get(g,a[0]);
    if(!m26_as(name,FString))return 1;
    path=(char *)name->bytes;
    if(op==D34List)return a[1]?1:d34_directory(g,path,r);
    if(op==D34Create || op==D34Copy || op==D34Move){
        if(a[2])return 1;
        other=m26_get(g,a[1]);
        if(!(op==D34Create && !a[1]) && !m26_as(other,op==D34Create?FData:FString))return 1;
    }
    if(!d34_request(&v,op,path,other?other->bytes:NULL,other?other->count:0,g->posix->buf))return 0;
    if(v.op && !strcmp(sel,"contentsAtPath:"))
        return m26_result(f,m26_blob(f,FData,g->posix->buf,v.n),r,1);
    *r=v.op!=0;
    return 1;
}

static int
d34_new_document(Mac26 *f,Mac21Word *r)
{
    M26Value *o=m26_new(f,FObject);
    if(!o)return 0;
    o->kind=F34Doc;
    o->bytes=malloc(sizeof(D34Edit));
    if(!o->bytes){m26_drop(f,o);return 0;}
    memset(o->bytes,0,sizeof(D34Edit));
    *r=o->token;
    return 1;
}

static int
d34_document(M20Graph *g,D34Edit *e,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *o;
    D34Buffer *b=d34_current(e);
    B32Record v;
    const char *path=e->name;
    unsigned load,save;
    *r=0;
    if(!strcmp(sel,"isDocumentEdited")){*r=d34_dirty(e);return 1;}
    if(!strcmp(sel,"ryz_revision")){*r=e->revision;return 1;}
    if(!strcmp(sel,"ryz_undo") || !strcmp(sel,"ryz_redo")){
        *r=d34_step(e,sel[4]=='r');return 1;
    }
    if(!strcmp(sel,"fileName") || !strcmp(sel,"displayName")){
        if(!*path)return 1;
        if(sel[0]=='d')path=strchr(path,'/')+1;
        return m26_result(f,m26_blob(f,FString,(const unsigned char *)path,strlen(path)),r,1);
    }
    if(!strcmp(sel,"dataOfType:error:") || !strcmp(sel,"ryz_text")){
        if(sel[0]=='d' && a[1])return 1;
        if(sel[0]=='r' && !d34_utf8(b->data,b->length))return 1;
        return m26_result(f,m26_blob(f,sel[0]=='r'?FString:FData,b->data,b->length),r,1);
    }
    if(!strcmp(sel,"readFromData:ofType:error:") || !strcmp(sel,"ryz_replaceText:")){
        int text=!strcmp(sel,"ryz_replaceText:");
        o=m26_get(g,a[0]);
        if(!m26_as(o,text?FString:FData) || (!text && a[2]))return 1;
        if(o->count!=b->length || memcmp(b->data,o->bytes,o->count))
            d34_set(d34_change(e),o->bytes,o->count);
        *r=1;
        return 1;
    }
    load=!strcmp(sel,"readFromFile:ofType:") || !strcmp(sel,"revertToSavedFromFile:ofType:");
    save=!strcmp(sel,"writeToFile:ofType:");
    if(load || save){
        o=m26_get(g,a[0]);
        if(!m26_as(o,FString) || !o->count || o->count>=D34Path)return 1;
        path=(char *)o->bytes;
    }
    if(load || !strcmp(sel,"ryz_reload")){
        if(!d34_request(&v,D34Read,path,NULL,0,g->posix->buf))return 0;
        if(v.op){
            d34_load(e,v.op,v.a,path,g->posix->buf,v.n);
            *r=1;
        }
        return 1;
    }
    if(!save && strcmp(sel,"saveDocument:") && strcmp(sel,"ryz_save"))return -1;
    if(!*path)return 1;
    if(!strcmp(path,e->name)){
        if(!b32_request(&v,D34Save,e->id,e->revision,b->data,b->length,NULL,0))return 0;
    }else if(!d34_request(&v,D34Create,path,b->data,b->length,NULL))return 0;
    if(v.op){
        e->id=v.op;e->revision=v.a;e->saved=*b;
        memmove(e->name,path,strlen(path)+1);
        *r=1;
    }
    return 1;
}

static int
d34_objc(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    M26Value *o;
    const char *sel;
    if(a[0]==M30ID(F34Doc) && (!strcmp(op,"_objc_alloc") || !strcmp(op,"_objc_alloc_init")))
        return d34_new_document(p->foundation,r);
    if(strcmp(op,"_objc_msgSend"))return -1;
    o=u30_find(p->ui,a[0]);
    if(a[0]!=M30ID(F34Manager) && a[0]!=M30ID(F34Doc) &&
       (!o || (o->kind!=F34Manager && o->kind!=F34Doc)))return -1;
    sel=mac26_selector(&g->io,a[1]);
    if(!sel)return 0;
    if(a[0]==M30ID(F34Manager) && !strcmp(sel,"defaultManager")){
        *r=p->desktop->services[6]->token;return 1;
    }
    if(a[0]==M30ID(F34Doc) && (!strcmp(sel,"new") || !strcmp(sel,"alloc")))
        return d34_new_document(p->foundation,r);
    if(!o)return -1;
    if(o->kind==F34Manager)return d34_manager(g,sel,a+2,r);
    if(!strcmp(sel,"init")){*r=o->token;return 1;}
    return d34_document(g,(D34Edit *)o->bytes,sel,a+2,r);
}
