/* SPDX-License-Identifier: GPL-3.0-only */
/* Encode one request. The broker stamps the client ID from its pipe. */
static int
s33_call(M20Graph *g,unsigned op,Mac21Word *a,Mac21Word *r)
{
    B32Record v;
    unsigned char *buf=g->posix->buf;
    unsigned n;
    if(op==6){
        M26Value *data;
        /* The parent selects the current grant, never a guest pathname.
         * Query the exact size before allocating a charged, private copy. */
        if(!b32_request(&v,S33Read,0,1,NULL,0,NULL,0))return 0;
        n=v.op;
        if(!n || n>I36Limit || !t28_charge(g->posix->text,n))return 1;
        data=t28_new(g,F28Provider,n);
        if(!data)return 1;
        if(!b32_request(&v,S33Read,n,1,NULL,0,data->bytes,n) || v.n!=n){
            m26_drop(g->posix->foundation,data);
            return 0;
        }
        *r=data->token;
        return 1;
    }
    if(op<3){
        if(m23_string(g,a[0],(char *)buf,256))return 0;
        if(!b32_request(&v,S33Resolve+op,0,0,buf,strlen((char *)buf),NULL,0))return 0;
    }else if(op<5){
        n=a[1]>B32Bytes?B32Bytes:(unsigned)a[1];
        if(n && !m22_span(g,a[0],n,PgW))return 0;
        if(!b32_request(&v,S33Resolve+op,n,0,NULL,0,buf,n))return 0;
        if(v.n && !m22_copy(g,a[0],buf,v.n,PgW))return 0;
    }else{
        if(a[0]>1)return 1;
        return b32_simple(S33Pin,(unsigned)a[0],r);
    }
    *r=v.op;
    return 1;
}

static int
s33_objc(M20Graph *g,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    M26Value **o=p->desktop->services,*name;
    B32Record v;
    unsigned id,op;
    if(a[0]==o[1]->token){
        if(!strcmp(sel,"launchApplication:"))op=S33Launch;
        else if(!strcmp(sel,"openFile:"))op=S33Open;
        else return -1;
        name=u30_find(p->ui,a[2]);
        if(!m26_as(name,FString) || name->count>255)return 0;
        if(!b32_request(&v,op,0,0,name->bytes,name->count,NULL,0))return 0;
        *r=v.op!=0;
        return 1;
    }
    if(strcmp(sel,"bundleIdentifier") && strcmp(sel,"localizedName"))return -1;
    for(id=1;id<=b32_link.count;id++)if(o[id+1]->token==a[0]){
        if(!b32_request(&v,S33Identity,id,sel[0]=='b',NULL,0,p->buf,64))return 0;
        return m26_result(p->foundation,m26_blob(p->foundation,FString,p->buf,v.n),r,1);
    }
    return -1;
}
