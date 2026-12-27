/* SPDX-License-Identifier: GPL-3.0-only */
static M26Value *
m26_empty(Mac26 *f,unsigned cls)
{
    unsigned kind=m26_kind(cls);
    if(kind==FString || kind==FData)return m26_blob(f,cls,(const unsigned char *)"",0);
    return m26_new(f,cls);
}

static int
m26_init_pool(Mac26 *f,M26Value *o)
{
    Mac21Word token;
    if(!o || o->number || !m26_push(f,&token))return 0;
    o->number=token;
    return 1;
}

static int
m26_alloc(Mac26 *f,unsigned cls,int init,Mac21Word *r)
{
    M26Value *o;
    if(!cls || cls==FPlist || cls==FConstantInt)return 0;
    o=m26_empty(f,cls);
    if(!o || (init && cls==FPool && !m26_init_pool(f,o)))return 0;
    o->fresh=!init;
    return m26_result(f,o,r,0);
}

static int
m26_release(M20Graph *g,M26Value *o)
{
    if(o->refs<=o->pinned)return 0;
    if(m26_as(o,FPool) && o->refs==1 && o->number && !m26_pop(g,o->number))return 0;
    m26_drop(g->posix->foundation,o);
    return 1;
}

static int
m26_number(const char *type,unsigned *width,int *unsign)
{
    if(!strncmp(type,"Unsigned",8)){type+=8;*unsign=1;}
    else *unsign=0;
    if(!strcmp(type,"Int:"))*width=4;
    else if(!strcmp(type,"LongLong:") || !strcmp(type,"Long:") || !strcmp(type,"Integer:"))*width=8;
    else if(!strcmp(type,"Short:"))*width=2;
    else if(!strcmp(type,"Char:"))*width=1;
    else return 0;
    return 1;
}

/* Class factories return autoreleased values. initWith... replaces the
 * owned placeholder and transfers exactly one reference to the caller. */
static int
m26_create(M20Graph *g,unsigned cls,M26Value *receiver,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *o=NULL,*v;
    unsigned kind=m26_kind(cls),width;
    int unsign;
    uint64_t value;
    const char *type;
    if(receiver){
        if(!receiver->fresh || receiver->pinned || receiver->refs!=1 || strncmp(sel,"initWith",8))return 0;
        type=sel+8;
    }else{
        if(!strcmp(sel,"alloc"))return m26_alloc(f,cls,0,r);
        if(!strcmp(sel,"new"))return m26_alloc(f,cls,1,r);
        if((kind==FArray && !strcmp(sel,"array")) || (kind==FDict && !strcmp(sel,"dictionary")) ||
           (kind==FString && !strcmp(sel,"string")) || (kind==FData && !strcmp(sel,"data")))
            return m26_result(f,m26_empty(f,cls),r,1);
        if(kind==FPlist){
            if(!strcmp(sel,"dataWithPropertyList:format:options:error:"))
                return m26_plist_write(g,m26_get(g,a[0]),a[1],a[2],a[3],1,r);
            if(!strcmp(sel,"propertyListWithData:options:format:error:"))
                return m26_plist_read(g,m26_get(g,a[0]),a[1],a[2],a[3],1,r);
            return 0;
        }
        if(kind==FData && !strcmp(sel,"dataWithContentsOfFile:"))
            return m26_file(g,m26_get(g,a[0]),NULL,0,r);
        if(kind==FArray && !strncmp(sel,"arrayWith",9))type=sel+9;
        else if(kind==FDict && !strncmp(sel,"dictionaryWith",14))type=sel+14;
        else if(kind==FData && !strncmp(sel,"dataWith",8))type=sel+8;
        else if(kind==FString && !strncmp(sel,"stringWith",10))type=sel+10;
        else if(kind==FNumber && !strncmp(sel,"numberWith",10))type=sel+10;
        else if(kind==FDate && !strncmp(sel,"dateWith",8))type=sel+8;
        else return 0;
    }
    if(kind==FString && !strcmp(type,"UTF8String:")){
        o=m26_input(g,cls,a[0],0,1);
        if(!o){m26_drop(f,receiver);return 1;}
    }else if(kind==FString && !strcmp(type,"String:")){
        v=m26_get(g,a[0]);
        if(!m26_as(v,FString))return 0;
        o=m26_blob(f,cls,v->bytes,v->count);
    }else if(kind==FData && !strcmp(type,"Bytes:length:"))
        o=m26_input(g,cls,a[0],a[1],0);
    else if(kind==FDate && !strcmp(type,"TimeIntervalSinceReferenceDate:"))
        o=m26_scalar(f,cls,g->io.fp0);
    else if(kind==FNumber && !strcmp(type,"Bool:"))o=f->obj+((a[0]&255)!=0);
    else if(kind==FNumber && m26_number(type,&width,&unsign)){
        value=unsign?a[0]&(UINT64_MAX>>(64-8*width)):m26_signed(a[0],width);
        if(unsign && value>>63)return 0;
        o=m26_scalar(f,cls,value);
    }else if(kind==FArray && !strcmp(type,"Objects:count:"))
        o=m26_list(g,cls,a[0],0,a[1]);
    else if(kind==FDict && !strcmp(type,"Objects:forKeys:count:"))
        o=m26_list(g,cls,a[0],a[1],a[2]);
    else if((kind==FDict && !strcmp(type,"Object:forKey:")) ||
            (kind==FArray && !strcmp(type,"Object:"))){
        o=m26_new(f,cls);
        if(!o || !m26_put(f,o,kind==FDict?m26_get(g,a[1]):NULL,m26_get(g,a[0])))return 0;
    }else if((kind==FArray || kind==FDict || kind==FData || kind==FString) &&
             !strcmp(type,"Capacity:") && cls!=kind)
        o=m26_empty(f,cls);
    else return 0;
    m26_drop(f,receiver);
    return m26_result(f,o,r,receiver==NULL);
}

static int
m26_sequence(M20Graph *g,M26Value *o,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *v;
    unsigned i;
    if(!strcmp(sel,"count"))*r=o->count;
    else if(!strcmp(sel,"removeAllObjects") && o->cls!=o->kind){
        while(o->count)m26_remove(f,o,o->count-1);
    }else if(o->kind==FArray){
        if(!strcmp(sel,"firstObject"))*r=o->count?o->values[0]->token:0;
        else if(!strcmp(sel,"lastObject"))*r=o->count?o->values[o->count-1]->token:0;
        else if((!strcmp(sel,"objectAtIndex:") || !strcmp(sel,"objectAtIndexedSubscript:")) &&
                a[0]<o->count)*r=o->values[a[0]]->token;
        else if(o->cls!=FMutableArray)return 0;
        else if(!strcmp(sel,"addObject:"))return m26_put(f,o,NULL,m26_get(g,a[0]));
        else if(!strcmp(sel,"removeObjectAtIndex:") && a[0]<o->count)m26_remove(f,o,a[0]);
        else if(!strcmp(sel,"removeLastObject")){if(o->count)m26_remove(f,o,o->count-1);}
        else return 0;
    }else{
        if(!strcmp(sel,"setObject:forKey:") || !strcmp(sel,"setObject:forKeyedSubscript:")){
            if(o->cls!=FMutableDict)return 0;
            v=m26_get(g,a[1]);
            if(a[0] || !strcmp(sel,"setObject:forKey:"))return m26_put(f,o,v,m26_get(g,a[0]));
            sel="removeObjectForKey:";
        }else v=m26_get(g,a[0]);
        if(!m26_as(v,FString))return 0;
        i=m26_index(o,v);
        if(!strcmp(sel,"objectForKey:") || !strcmp(sel,"objectForKeyedSubscript:"))
            *r=i<o->count?o->values[i]->token:0;
        else if(o->cls==FMutableDict && !strcmp(sel,"removeObjectForKey:")){
            if(i<o->count)m26_remove(f,o,i);
        }else return 0;
    }
    return 1;
}

static int
m26_send(M20Graph *g,M26Value *o,unsigned cls,const char *sel,Mac21Word *a,Mac21Word *r)
{
    Mac26 *f=g->posix->foundation;
    M26Value *v;
    unsigned n;
    if(!sel)return 0;
    f->messages++;
    if(!strcmp(sel,"class")){*r=M26ID(o?o->cls:cls);return 1;}
    if(!o || !strncmp(sel,"initWith",8))return m26_create(g,o?o->cls:cls,o,sel,a,r);
    if(!strcmp(sel,"init")){
        if(o->kind==FPool && !m26_init_pool(f,o))return 0;
        o->fresh=0;
        *r=o->token;
    }else if(!strcmp(sel,"retain")){m26_hold(o);*r=o->token;}
    else if(!strcmp(sel,"release") || (o->kind==FPool && !strcmp(sel,"drain")))
        return m26_release(g,o);
    else if(!strcmp(sel,"autorelease"))return m26_result(f,o,r,1);
    else if(!strcmp(sel,"retainCount"))*r=o->refs;
    else if(!strcmp(sel,"isKindOfClass:")){
        n=m26_class(a[0]);
        *r=n==FObject || n==o->cls || n==o->kind;
    }else if(!strcmp(sel,"copy") || !strcmp(sel,"mutableCopy"))
        return m26_result(f,m26_snapshot(f,o,sel[0]=='m'),r,0);
    else if(!strcmp(sel,"isEqual:") || !strcmp(sel,"isEqualToString:") ||
            !strcmp(sel,"isEqualToData:") || !strcmp(sel,"isEqualToArray:") ||
            !strcmp(sel,"isEqualToDictionary:") || !strcmp(sel,"isEqualToNumber:") ||
            !strcmp(sel,"isEqualToDate:"))*r=m26_equal(f,o,m26_get(g,a[0]));
    else if(o->kind==FString){
        if(!strcmp(sel,"length"))*r=o->units;
        else if(!strcmp(sel,"UTF8String"))*r=m26_pointer(g,o);
        else if(!strcmp(sel,"characterAtIndex:"))return m26_unit(o,a[0],r);
        else if(!strcmp(sel,"lengthOfBytesUsingEncoding:") && a[0]==4)*r=o->count;
        else if(!strcmp(sel,"getCString:maxLength:encoding:") && a[2]==4)
            return m26_cstring(g,o,a[0],a[1],r);
        else if(!strcmp(sel,"stringByAppendingString:") ||
                (o->cls==FMutableString && !strcmp(sel,"appendString:"))){
            v=m26_get(g,a[0]);
            if(!m26_as(v,FString) || v->count>=M26Bytes-o->count)return 0;
            memmove(f->buf,o->bytes,o->count);
            memmove(f->buf+o->count,v->bytes,v->count);
            n=o->count+v->count;
            if(sel[0]=='a')return m26_bytes(o,f->buf,n);
            return m26_result(f,m26_blob(f,FString,f->buf,n),r,1);
        }else return 0;
    }else if(o->kind==FArray || o->kind==FDict)return m26_sequence(g,o,sel,a,r);
    else if(o->kind==FData){
        if(!strcmp(sel,"length"))*r=o->count;
        else if(!strcmp(sel,"bytes"))*r=m26_pointer(g,o);
        else if(!strcmp(sel,"writeToFile:atomically:"))
            return m26_file(g,m26_get(g,a[0]),o,a[1]&255,r);
        else if(!strcmp(sel,"appendBytes:length:") && o->cls==FMutableData){
            if(a[1]>=M26Bytes-o->count || !m22_copy(g,a[0],f->buf+o->count,a[1],PgR))return 0;
            memmove(f->buf,o->bytes,o->count);
            return m26_bytes(o,f->buf,o->count+a[1]);
        }else return 0;
    }else if(o->kind==FNumber || o->kind==FBoolean){
        if(!strcmp(sel,"boolValue"))*r=o->number!=0;
        else if(!strcmp(sel,"intValue") || !strcmp(sel,"unsignedIntValue"))*r=(unsigned)o->number;
        else if(!strcmp(sel,"integerValue") || !strcmp(sel,"longLongValue") ||
                !strcmp(sel,"longValue") || !strcmp(sel,"unsignedIntegerValue") ||
                !strcmp(sel,"unsignedLongLongValue"))*r=o->number;
        else return 0;
    }else if(o->kind==FDate && !strcmp(sel,"timeIntervalSinceReferenceDate")){
        g->io.fp0=o->number;
        g->io.fpresult=1;
    }else return 0;
    return 1;
}
