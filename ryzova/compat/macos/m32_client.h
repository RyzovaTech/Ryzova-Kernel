/* SPDX-License-Identifier: GPL-3.0-only */
/* Translate a client's guest spans and Foundation values to copied records. */
#define M32Type (M30Global+16)
#define M35Type (M30Global+32)
static const char *b32_classes[]={"NSPasteboard","NSWorkspace","NSRunningApplication"};
static const char *b32_calls[]={
    "_ryz_ws_app_id","_ryz_ws_apps","_ryz_ws_frontmost","_ryz_ws_activate","_ryz_ws_hide",
    "_ryz_ws_publish","_ryz_ws_lookup","_ryz_ws_send","_ryz_ws_receive",
    "_ryz_ls_resolve","_ryz_ls_launch","_ryz_ls_open","_ryz_ls_next","_ryz_ls_read","_ryz_ls_pin",
    "_ryz_ls_copy_image_provider"
};
#define B32Count (sizeof b32_calls/sizeof b32_calls[0])
#define M32Base (M31Base+4096)

#ifdef M33_SHELL
#include "m34_edit.h"
#include "m34_document.h"
#include "m35_file.h"
#endif

static uint64_t
b32_bind(Mac22 *p,unsigned provider,const char *name)
{
    unsigned i;
    if(!b32_link.id || p->task)return 0;
#ifdef M33_SHELL
    if(b32_link.shell){
        if((provider==M30Kit || provider==M26NS) &&
           !strcmp(name,"_OBJC_CLASS_$_NSFileManager"))return M30ID(F34Manager);
        if(provider==M30Kit && !strcmp(name,"_OBJC_CLASS_$_NSDocument"))return M30ID(F34Doc);
    }
#endif
    if(provider==M30Kit){
        if(!strcmp(name,"_NSPasteboardTypeString"))return M32Type;
        if(!strcmp(name,"_NSPasteboardTypeRTF"))return M35Type;
        if(!strncmp(name,"_OBJC_CLASS_$_",14))
            for(i=0;i<3;i++)if(!strcmp(name+14,b32_classes[i]))return M30ID(F32Board+i);
    }
    if(provider)return 0;
    for(i=0;i<B32Count;i++)if(!strcmp(name,b32_calls[i])){
        if(i>=9 && !b32_link.shell)return 0;
        p->ws_imports|=UINT64_C(1)<<(48+i);
        return M32Base+16*i;
    }
    return 0;
}

static int
b32_start(M20Graph *g)
{
    Mac22 *p=g->posix;
    Mac31 *d=p->desktop;
    M26Value *o;
    unsigned i;
    static const char type[]="public.utf8-plain-text";
    if(!b32_link.id)return 1;
    p->pid=1000+b32_link.id;
    for(i=0;i<b32_link.count+2;i++){
        o=m26_new(p->foundation,FObject);
        if(!o)return 0;
        o->kind=i<2?F32Board+i:F32Running;
        o->constant=1;
        d->services[i]=o;
    }
#ifdef M33_SHELL
    if(b32_link.shell){
        o=m26_new(p->foundation,FObject);
        if(!o)return 0;
        o->kind=F34Manager;o->constant=1;
        d->services[6]=o;
    }
#endif
    o=m26_blob(p->foundation,FString,(const unsigned char *)type,sizeof type-1);
    if(!o)return 0;
    o->constant=1;
    if(!m22_store(g,p->base+M30Offset+8,o->token,8))return 0;
    o=m26_blob(p->foundation,FString,(const unsigned char *)"public.rtf",10);
    if(!o)return 0;
    o->constant=1;
    return m22_store(g,p->base+M30Offset+16,o->token,8);
}

static int
b32_simple(unsigned op,unsigned arg,Mac21Word *r)
{
    B32Record reply;
    if(!b32_request(&reply,op,arg,0,NULL,0,NULL,0))return 0;
    *r=reply.op;
    return 1;
}

#ifdef M33_SHELL
#include "m33_client.h"
#endif
static int
b32_call(M20Graph *g,unsigned i,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    B32Record v;
    unsigned n;
    *r=0;
#ifdef M33_SHELL
    if(i>=9 && b32_link.shell)return s33_call(g,i-9,a,r);
#endif
    switch(i){
    case 0:*r=b32_link.id;return 1;
    case 1:return b32_simple(B32List,0,r);
    case 2:return b32_simple(B32Front,0,r);
    case 3:case 4:
        if(!a[0] || a[0]>B32Max)return 1;
        return b32_simple(i==3?B32Raise:B32Hide,(unsigned)a[0],r);
    case 5:case 6:
        if(m23_string(g,a[0],(char *)p->buf,64))return 0;
        n=strlen((char *)p->buf);
        if(!b32_request(&v,i==5?B32Name:B32Find,0,0,p->buf,n,NULL,0))return 0;
        *r=v.op;return 1;
    case 7:
        if(!a[0] || a[0]>B32Max || !a[1] || a[1]>UINT32_MAX || !a[3] || a[3]>B32Bytes)return 1;
        n=(unsigned)a[3];
        if(!m22_copy(g,a[2],p->buf,n,PgR) ||
           !b32_request(&v,B32Send,(unsigned)a[0],(unsigned)a[1],p->buf,n,NULL,0))return 0;
        *r=v.op;return 1;
    case 8:
        if(a[2]>B32Bytes || (a[2] && (!m22_span(g,a[0],12,PgW) ||
           !m22_span(g,a[1],a[2],PgW) || (a[0]<a[1]+a[2] && a[1]<a[0]+12))))return 0;
        if(!b32_request(&v,B32Receive,(unsigned)a[2],0,NULL,0,p->buf,(unsigned)a[2]))return 0;
        if(!v.n){*r=v.op;return 1;}
        *r=v.n;
        return m22_copy(g,a[1],p->buf,v.n,PgW) && m22_store(g,a[0],v.op,4) &&
               m22_store(g,a[0]+4,v.a,4) && m22_store(g,a[0]+8,v.b,4);
    }
    return 0;
}

static int
b32_invoke(M20Graph *g,uint64_t pc,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    unsigned i;
    if(!b32_link.id || !p->appkit || pc%16 || pc-M32Base>=B32Count*16)return 0;
    i=(unsigned)((pc-M32Base)/16);
    if(!(p->ws_imports&(UINT64_C(1)<<(48+i))))return 0;
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    p->calls++;
    if(b32_call(g,i,a,r))return 1;
    if(!g->error)g->error="workspace-service";
    return 0;
}

static int
b32_board(M20Graph *g,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    M26Value *type,*value;
    B32Record v;
    unsigned set,kind;
    if(!strcmp(sel,"changeCount"))return b32_simple(B32Change,0,r);
    if(!strcmp(sel,"clearContents"))return b32_simple(B32Clear,0,r);
    set=!strcmp(sel,"setString:forType:") || !strcmp(sel,"setData:forType:");
    if(!set && strcmp(sel,"stringForType:") && strcmp(sel,"dataForType:"))return -1;
    type=u30_find(p->ui,a[set]);
    if(!m26_as(type,FString))return 0;
    *r=0;
    if(!strcmp((char *)type->bytes,"public.utf8-plain-text"))kind=FString;
    else if(!strcmp((char *)type->bytes,"public.data"))kind=FData;
    else if(!strcmp((char *)type->bytes,"public.rtf"))kind=T35Rich;
    else return 1;
    if(set){
        if((sel[3]=='S')!=(kind==FString))return 1;
        value=u30_find(p->ui,a[0]);
        if(!m26_as(value,kind==T35Rich?FData:kind) || value->count>B32Bytes)return 0;
        if(!b32_request(&v,B32Write,kind,0,value->bytes,value->count,NULL,0))return 0;
        *r=v.op;return 1;
    }
    if(sel[0]=='s' && kind!=FString)return 1;
    if(!b32_request(&v,B32Read,kind,0,NULL,0,p->buf,B32Bytes))return 0;
    if(!v.op)return 1;
    return m26_result(p->foundation,m26_blob(p->foundation,sel[0]=='s'?FString:FData,p->buf,v.n),r,1);
}

static int
b32_objc(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac31 *d=g->posix->desktop;
    M26Value *list[B32Max],**s=d->services;
    unsigned i,n,id;
    const char *sel;
    if(!b32_link.id)return -1;
#ifdef M33_SHELL
    if(b32_link.shell){
        int result=d34_objc(g,op,a,r);
        if(result>=0)return result;
    }
#endif
    if(!strcmp(op,"_objc_getClass") || !strcmp(op,"_objc_lookUpClass")){
        if(m23_string(g,a[0],(char *)g->posix->buf,64))return -1;
#ifdef M33_SHELL
        if(b32_link.shell){
            if(!strcmp((char *)g->posix->buf,"NSFileManager")){*r=M30ID(F34Manager);return 1;}
            if(!strcmp((char *)g->posix->buf,"NSDocument")){*r=M30ID(F34Doc);return 1;}
        }
#endif
        for(i=0;i<3;i++)if(!strcmp((char *)g->posix->buf,b32_classes[i])){
            *r=M30ID(F32Board+i);return 1;
        }
        return -1;
    }
    if(strcmp(op,"_objc_msgSend"))return -1;
    sel=mac26_selector(&g->io,a[1]);
    if(!sel)return -1;
#ifdef M33_SHELL
    if(b32_link.shell){
        int handled=s33_objc(g,sel,a,r);
        if(handled>=0)return handled;
    }
#endif
    if(a[0]==g->posix->ui->app->token){
        if(!strcmp(sel,"isActive")){
            if(!b32_simple(B32Front,0,r))return 0;
            *r=*r==b32_link.id;
            return 1;
        }
        if(!strcmp(sel,"isHidden")){
            if(!b32_simple(B32Hidden,0,r))return 0;
            *r=(*r>>(b32_link.id-1))&1;
            return 1;
        }
        if(!strcmp(sel,"hide:"))return b32_simple(B32Hide,b32_link.id,r);
        if(!strcmp(sel,"activate") || !strcmp(sel,"activateIgnoringOtherApps:") || !strcmp(sel,"unhide:"))
            return b32_simple(B32Raise,b32_link.id,r);
        return -1;
    }
    if(a[0]==M30ID(F32Board) && !strcmp(sel,"generalPasteboard"))*r=s[0]->token;
    else if(a[0]==M30ID(F32Workspace) && !strcmp(sel,"sharedWorkspace"))*r=s[1]->token;
    else if(a[0]==M30ID(F32Running) && !strcmp(sel,"currentApplication"))*r=s[1+b32_link.id]->token;
    else if(a[0]==s[0]->token)return b32_board(g,sel,a+2,r);
    else if(a[0]==s[1]->token){
        if(!strcmp(sel,"frontmostApplication")){
            if(!b32_simple(B32Front,0,r))return 0;
            if(*r)*r=s[1+*r]->token;
        }else if(!strcmp(sel,"runningApplications")){
            if(!b32_simple(B32List,0,r))return 0;
            for(n=i=0;i<b32_link.count;i++)if(*r&(1U<<i))list[n++]=s[i+2];
            return u30_list(g,list,n,r);
        }else return -1;
    }else{
        for(id=1;id<=b32_link.count;id++)if(a[0]==s[id+1]->token)break;
        if(id>b32_link.count)return -1;
        if(!strcmp(sel,"processIdentifier"))*r=1000+id;
        else if(!strcmp(sel,"isActive")){
            if(!b32_simple(B32Front,0,r))return 0;
            *r=*r==id;
        }else if(!strcmp(sel,"isTerminated") || !strcmp(sel,"isHidden")){
            if(!b32_simple(sel[2]=='T'?B32List:B32Hidden,0,r))return 0;
            *r=((*r>>(id-1))&1)^(sel[2]=='T');
        }else if(!strcmp(sel,"activateWithOptions:") || !strcmp(sel,"unhide"))
            return b32_simple(B32Raise,id,r);
        else if(!strcmp(sel,"hide"))return b32_simple(B32Hide,id,r);
        else return -1;
    }
    return 1;
}
