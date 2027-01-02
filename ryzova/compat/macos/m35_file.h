/* SPDX-License-Identifier: GPL-3.0-only */
/* Stage an open in a fresh NSDocument. Do not change the view or its file
 * binding until the whole RTF stream has passed validation. */
static int
t35_file(M20Graph *g,T35View *v,const char *sel,Mac21Word path,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *doc=v->document,*fresh=NULL,*data;
    Mac21Word args[3],token,ok=0;
    D34Edit *e;
    D34Buffer *b;
    T35Text *t=t35_now(v);
    int save=!strcmp(sel,"ryz_saveRTFAs:"),open=!strcmp(sel,"ryz_openRTFAtPath:");
    int create=!strcmp(sel,"ryz_openOrCreateRTF:"),write=!strcmp(sel,"saveDocument:");
    *r=0;
    if(!b32_link.shell)return 1;
    if(!save && !open && !create && !write)return -1;
    if((open || create) && t35_dirty(v)){v->error=1;return 1;}
    if(write && !doc){v->error=1;return 1;}
    if(!doc || open || create){
        if(!d34_new_document(f,&token))return 0;
        fresh=doc=m26_get(g,token);
    }
    e=(D34Edit *)doc->bytes;
    args[0]=path;args[1]=args[2]=0;
    if(open || create){
        if(!d34_document(g,e,"readFromFile:ofType:",args,&ok))goto failed;
        if(ok){
            b=d34_current(e);
            if(b->length && !t35_decode(&v->part,b->data,b->length)){ok=0;goto done;}
            if(!b->length)v->part.n=0;
            t35_cursor(&v->part,v->part.n,v->part.n);
            v->top=v->at=v->last=0;
            v->history[0]=v->part;
            v->view.dirty=1;
            goto done;
        }
        if(!create)goto done;
        v->part.n=0;
        t35_cursor(&v->part,0,0);
        t=&v->part;
    }
    if(!t35_encode(&v->output,t,0,t->n,1))goto done;
    data=m26_blob(f,FData,v->output.bytes,v->output.n);
    if(!data)goto failed;
    args[0]=data->token;
    if(!d34_document(g,e,"readFromData:ofType:error:",args,&ok)){
        m26_drop(f,data);
        goto failed;
    }
    m26_drop(f,data);
    if(!ok)goto done;
    args[0]=path;
    if(!d34_document(g,e,write?"ryz_save":"writeToFile:ofType:",args,&ok))goto failed;
    if(ok && create){
        v->top=v->at=v->last=0;
        v->history[0]=v->part;
        v->view.dirty=1;
    }
done:
    if(ok){
        if(fresh)u30_replace(f,&v->document,fresh);
        v->saved=*t35_now(v);
    }
    v->error=!ok;
    *r=ok;
    m26_drop(f,fresh);
    return 1;
failed:
    m26_drop(f,fresh);
    return 0;
}

static void
t35_status(M20Graph *g)
{
    Mac26 *f=g->posix->foundation;
    unsigned i;
    M26Value *o;
    T35View *v;
    b32_link.edited=b32_link.document=0;
    for(i=0;i<M26Values;i++){
        o=f->obj+i;
        if(!o->refs || o->kind!=F35Text || !u30_window(o))continue;
        v=(T35View *)o->bytes;
        if(t35_dirty(v))b32_link.edited=1;
        if(v->document && !b32_link.document)
            b32_link.document=((D34Edit *)v->document->bytes)->id;
    }
}
