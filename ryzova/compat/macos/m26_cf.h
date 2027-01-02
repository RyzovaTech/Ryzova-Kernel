/* SPDX-License-Identifier: GPL-3.0-only */
static unsigned
m26_width(uint64_t type)
{
    switch(type){
    case 1:case 7:return 1;
    case 2:case 8:return 2;
    case 3:case 9:return 4;
    case 4:case 10:case 11:case 14:case 15:return 8;
    default:return 0;
    }
}

static uint64_t
m26_signed(uint64_t x,unsigned width)
{
    uint64_t sign=UINT64_C(1)<<(width*8-1);
    return ((x&(sign+sign-1))^sign)-sign;
}

static M26Value *
m26_scalar(Mac26 *f,unsigned cls,uint64_t number)
{
    M26Value *o=m26_new(f,cls);
    if(o)o->number=number;
    return o;
}

static M26Value *
m26_input(M20Graph *g,unsigned cls,uint64_t ptr,uint64_t n,int terminated)
{
    Mac26 *f=g->posix->foundation;
    if(terminated){
        if(m23_string(g,ptr,(char *)f->buf,M26Bytes))return NULL;
        n=strlen((char *)f->buf);
    }else if(n>=M26Bytes || !m22_copy(g,ptr,f->buf,n,PgR))return NULL;
    return m26_blob(f,cls,f->buf,(unsigned)n);
}

static M26Value *
m26_list(M20Graph *g,unsigned cls,uint64_t values,uint64_t keys,uint64_t count)
{
    Mac26 *f=g->posix->foundation;
    M26Value *o,*key=NULL,*v;
    unsigned i;
    unsigned char slot[8];
    if(count>M26Items || !m22_span(g,values,count*8,PgR) ||
       (m26_kind(cls)==FDict && !m22_span(g,keys,count*8,PgR)))return NULL;
    o=m26_new(f,cls);
    if(!o)return NULL;
    for(i=0;i<count;i++){
        if(!m22_copy(g,values+8*i,slot,8,PgR))goto fail;
        v=m26_get(g,dm64(slot));
        if(o->kind==FDict){
            if(!m22_copy(g,keys+8*i,slot,8,PgR))goto fail;
            key=m26_get(g,dm64(slot));
        }
        if(!m26_put(f,o,key,v))goto fail;
    }
    return o;
fail:
    m26_drop(f,o);
    return NULL;
}

static int
m26_cstring(M20Graph *g,M26Value *o,uint64_t dest,uint64_t capacity,Mac21Word *r)
{
    if(capacity<=o->count || capacity>>63)return 1;
    if(!m22_copy(g,dest,o->bytes,o->count+1,PgW))return 0;
    *r=1;
    return 1;
}

static int
m26_plist_read(M20Graph *g,M26Value *data,uint64_t options,uint64_t format,
               uint64_t error,int deferred,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *o;
    if(options || !m26_as(data,FData))return 0;
    if(error && !m22_store(g,error,0,8))return 0;
    o=m26_decode(f,data);
    if(!o)return 1;
    if(format && !m22_store(g,format,200,8))return 0;
    return m26_result(f,o,r,deferred);
}

static int
m26_plist_write(M20Graph *g,M26Value *root,uint64_t format,uint64_t options,
                uint64_t error,int deferred,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *data;
    if(!root || options)return 0;
    if(error && !m22_store(g,error,0,8))return 0;
    if(format!=200)return 1;
    data=m26_encode(f,root);
    return !data || m26_result(f,data,r,deferred);
}

static int
m26_cf(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *o,*v;
    unsigned i,n;
    unsigned char b[8];
    static const char *types[]={
        "StringGetTypeID","ArrayGetTypeID","DictionaryGetTypeID","NumberGetTypeID",
        "DataGetTypeID","DateGetTypeID","BooleanGetTypeID"
    };
    for(i=0;i<sizeof types/sizeof types[0];i++){
        if(!strcmp(op,types[i])){*r=i==6?FBoolean:FString+i;return 1;}
    }
    if(!strcmp(op,"StringGetMaximumSizeForEncoding")){
        if(a[1]!=M26UTF8 || a[0]>UINT64_MAX/6)return 0;
        *r=3*a[0];
        return 1;
    }
    if(strstr(op,"Create")){
        if(a[0])return 0;
        if(!strcmp(op,"StringCreateWithCString") || !strcmp(op,"StringCreateWithBytes")){
            int terminated=!strcmp(op,"StringCreateWithCString");
            if(a[terminated?2:3]!=M26UTF8 || (!terminated && a[4]))return 0;
            o=m26_input(g,FString,a[1],a[2],terminated);
            if(!o)return 1;
        }else if(!strcmp(op,"StringCreateCopy")){
            v=m26_get(g,a[1]);
            if(!m26_as(v,FString))return 0;
            o=m26_snapshot(f,v,0);
        }else if(!strcmp(op,"DataCreate"))o=m26_input(g,FData,a[1],a[2],0);
        else if(!strcmp(op,"DataCreateMutable")){
            if(a[1]>=M26Bytes)return 1;
            o=m26_blob(f,FMutableData,NULL,0);
        }else if(!strcmp(op,"NumberCreate")){
            n=m26_width(a[1]);
            if(!n || !m22_copy(g,a[2],b,n,PgR))return 0;
            for(i=n;i<8;i++)b[i]=0;
            o=m26_scalar(f,FNumber,m26_signed(dm64(b),n));
        }else if(!strcmp(op,"DateCreate"))o=m26_scalar(f,FDate,g->io.fp0);
        else if(!strcmp(op,"ArrayCreate")){
            if(a[3]!=M26Global+48)return 0;
            o=m26_list(g,FArray,a[1],0,a[2]);
        }else if(!strcmp(op,"ArrayCreateMutable")){
            if(a[2]!=M26Global+48 || a[1]>M26Items)return 0;
            o=m26_new(f,FMutableArray);
        }else if(!strcmp(op,"DictionaryCreate")){
            if(a[4]!=M26Global+64 || a[5]!=M26Global+80)return 0;
            o=m26_list(g,FDict,a[2],a[1],a[3]);
        }else if(!strcmp(op,"DictionaryCreateMutable")){
            if(a[2]!=M26Global+64 || a[3]!=M26Global+80 || a[1]>M26Items)return 0;
            o=m26_new(f,FMutableDict);
        }else if(!strcmp(op,"PropertyListCreateWithData"))
            return m26_plist_read(g,m26_get(g,a[1]),a[2],a[3],a[4],0,r);
        else if(!strcmp(op,"PropertyListCreateData"))
            return m26_plist_write(g,m26_get(g,a[1]),a[2],a[3],a[4],0,r);
        else return 0;
        return m26_result(f,o,r,0);
    }
    if(g->posix->graphics && a[0]>=M27Handle && a[0]-M27Handle<M27Range)
        return m27_cf(g->posix->graphics,op,a,r);
    o=m26_get(g,a[0]);
    if(!o)return 0;
    if(!strcmp(op,"Retain")){m26_hold(o);*r=o->token;}
    else if(!strcmp(op,"Release")){
        if(o->kind==FPool || o->refs<=o->pinned)return 0;
        m26_drop(f,o);
    }
    else if(!strcmp(op,"GetRetainCount"))*r=o->refs;
    else if(!strcmp(op,"GetTypeID"))*r=o->kind;
    else if(!strcmp(op,"Equal"))*r=m26_equal(f,o,m26_get(g,a[1]));
    else if(o->kind==FString){
        if(!strcmp(op,"StringGetLength"))*r=o->units;
        else if(!strcmp(op,"StringGetCharacterAtIndex"))return m26_unit(o,a[1],r);
        else if(!strcmp(op,"StringGetCString") && a[3]==M26UTF8)
            return m26_cstring(g,o,a[1],a[2],r);
        else if(!strcmp(op,"StringGetCStringPtr") && a[1]==M26UTF8)*r=m26_pointer(g,o);
        else return 0;
    }else if(o->kind==FArray){
        if(!strcmp(op,"ArrayGetCount"))*r=o->count;
        else if(!strcmp(op,"ArrayGetValueAtIndex") && a[1]<o->count)*r=o->values[a[1]]->token;
        else if(o->cls!=FMutableArray)return 0;
        else if(!strcmp(op,"ArrayAppendValue"))return m26_put(f,o,NULL,m26_get(g,a[1]));
        else if(!strcmp(op,"ArrayRemoveValueAtIndex") && a[1]<o->count)m26_remove(f,o,a[1]);
        else if(!strcmp(op,"ArrayRemoveAllValues")){while(o->count)m26_remove(f,o,o->count-1);}
        else return 0;
    }else if(o->kind==FDict){
        if(!strcmp(op,"DictionaryGetCount")){*r=o->count;return 1;}
        if(!strcmp(op,"DictionaryRemoveAllValues") && o->cls==FMutableDict){
            while(o->count)m26_remove(f,o,o->count-1);
            return 1;
        }
        v=m26_get(g,a[1]);
        if(!m26_as(v,FString))return 0;
        i=m26_index(o,v);
        if(!strcmp(op,"DictionaryGetValue"))*r=i<o->count?o->values[i]->token:0;
        else if(!strcmp(op,"DictionaryContainsKey"))*r=i<o->count;
        else if(o->cls!=FMutableDict)return 0;
        else if(!strcmp(op,"DictionarySetValue"))return m26_put(f,o,v,m26_get(g,a[2]));
        else if(!strcmp(op,"DictionaryRemoveValue")){if(i<o->count)m26_remove(f,o,i);}
        else return 0;
    }else if(o->kind==FData && !strcmp(op,"DataGetLength"))*r=o->count;
    else if(o->kind==FData && !strcmp(op,"DataGetBytePtr"))*r=m26_pointer(g,o);
    else if(o->kind==FBoolean && !strcmp(op,"BooleanGetValue"))*r=o->number;
    else if(o->kind==FNumber && !strcmp(op,"NumberGetValue")){
        n=m26_width(a[1]);
        if(!n || !m22_store(g,a[2],o->number,n))return 0;
        *r=m26_signed(o->number,n)==o->number;
    }else if(o->kind==FDate && !strcmp(op,"DateGetAbsoluteTime")){
        g->io.fp0=o->number;
        g->io.fpresult=1;
    }else return 0;
    return 1;
}
