/* SPDX-License-Identifier: GPL-3.0-only */
/* Class and instance state is isolated from guest writes. Instance bytes
 * occupy one pinned guest heap block. Disposed handles are never recycled. */
static OcInstance *
oc_object(OcRuntime *rt, Word receiver)
{
    unsigned int i;
    unsigned char word[8];
    for(i=0;i<rt->instances;i++){
        OcInstance *o=&rt->instance[i];
        if(o->address==receiver && o->cls &&
           oc_storage(rt,receiver,word,8,0) && read_le(word,8)==o->cls)return o;
    }
    return 0;
}

static int
oc_clear(OcRuntime *rt,OcInstance *o)
{
    static unsigned char zero[OcMaxInstance];
    return oc_storage(rt,o->address,zero,o->size,1);
}

static Word
oc_instance(OcRuntime *rt, OcClass *c, Word extra)
{
    OcInstance *o;
    unsigned int size;
    unsigned char data[8];
    if(!c || !c->registered || extra>OcMaxInstance-c->size || rt->instances==OcInstances)
        return 0;
    size=(c->size+(unsigned int)extra+15)&~15U;
    if(size>OcStorage-rt->used)return 0;
    o=&rt->instance[rt->instances++];
    o->address=oc_heap(rt)+rt->used;
    o->cls=c->cls;
    o->size=size;
    rt->used+=size;
    write_le(data,8,o->cls);
    if(!oc_clear(rt,o) || !oc_storage(rt,o->address,data,8,1)){
        o->cls=0;
        return 0;
    }
    return o->address;
}

static Word
oc_isa(OcRuntime *rt, Word receiver)
{
    OcClass *c=oc_class(rt,receiver);
    OcInstance *o;
    if(c){
        if(c->meta==receiver)
            while(c->parent)c=oc_class(rt,c->parent);
        return c->meta;
    }
    o=oc_object(rt,receiver);
    return o?o->cls:0;
}

/* Tail-transfer to the interpreted IMP, preserving the caller's original
 * return slot or link register and the remaining Darwin ABI arguments. */
static int
oc_message(OcRuntime *rt, const Mac8Image *plan, const unsigned char *stack,
           int super, Word *self, Word sel, Word *result)
{
    unsigned char pair[16];
    const unsigned char *p;
    Word current=0, owner;
    OcMethod *m;
    OcClass *c;
    if(super){
        if(rt->io){
            if(!rt->io->transfer(rt->io->context,*self,pair,16,Mac8Read))return -1;
            p=pair;
        }else p=guest_read(plan,rt->arena,stack,*self,16,1);
        if(!p)return -1;
        *self=read_le(p,8);
        current=read_le(p+8,8);
    }
    if(!*self)return 1;
    owner=oc_isa(rt,*self);
    c=oc_class(rt,owner);
    if(!c || !c->registered || !oc_string(rt,sel))return -1;
    if(super){
        while(owner && owner!=current)owner=oc_parent(rt,owner);
        if(!owner)return -1;
        owner=oc_parent(rt,owner);
    }
    m=oc_find(rt,owner,sel,1);
    if(!m || !oc_code(rt,m->imp))return -1;
    *result=m->imp;
    return OcDispatch;
}

static OcMethod *
oc_handle(OcRuntime *rt, Word h)
{
    if(h<OcMethodHandle || (h-OcMethodHandle)%16 ||
       (h-OcMethodHandle)/16>=rt->methods)return 0;
    return &rt->method[(h-OcMethodHandle)/16];
}

static int
oc_call(OcRuntime *rt, const Mac8Image *plan, const unsigned char *stack,
        const char *name, Word *self, Word b, Word d, Word e, Word *result)
{
    Word a=*self, key, owner;
    OcClass *c;
    OcMethod *m;
    OcInstance *o;
    int replace;
    if(!rt)return -1;
    *result=0;
    if(!strcmp(name,"_objc_msgSend") || !strcmp(name,"_objc_msgSendSuper2"))
        return oc_message(rt,plan,stack,strcmp(name,"_objc_msgSend")!=0,self,b,result);
    if(!strcmp(name,"_sel_registerName") || !strcmp(name,"_sel_getUid")){
        *result=oc_key(rt,a,stack);
        return *result?1:-1;
    }
    if(!strcmp(name,"_sel_getName")){
        if(!oc_string(rt,a))return -1;
        *result=a;
    }else if(!strcmp(name,"_sel_isEqual")){
        *result=a==b;
    }else if(!strcmp(name,"_objc_getClass") || !strcmp(name,"_objc_lookUpClass") ||
             !strcmp(name,"_objc_getMetaClass")){
        key=oc_key(rt,a,stack);
        if(!key)return -1;
        c=oc_named(rt,key);
        if(c && c->registered)*result=!strcmp(name,"_objc_getMetaClass")?c->meta:c->cls;
    }else if(!strcmp(name,"_object_getClass")){
        *result=oc_isa(rt,a);
        if(a && !*result)return -1;
    }else if(!strcmp(name,"_objc_allocateClassPair")){
        key=oc_key(rt,b,stack);
        if(!key)return -1;
        c=oc_class(rt,a);
        if(d || rt->classes==Mac15Classes || oc_named(rt,key) ||
           (a && (!c || c->cls!=a || !c->registered)))return 1;
        owner=OcDynamic+32*rt->classes;
        rt->table[rt->classes].size=c?c->size:8;
        c=&rt->table[rt->classes++];
        c->name=key;
        c->cls=owner;
        c->meta=owner+16;
        c->parent=a;
        *result=owner;
    }else if(!strcmp(name,"_objc_registerClassPair")){
        c=oc_class(rt,a);
        if(!c || c->cls!=a || c->registered)return -1;
        c->registered=1;
    }else if(!strcmp(name,"_class_createInstance")){
        c=oc_class(rt,a);
        if(c && c->cls==a)*result=oc_instance(rt,c,b);
    }else if(!strcmp(name,"_object_dispose")){
        if(!a)return 1;
        o=oc_object(rt,a);
        if(!o)return -1;
        if(!oc_clear(rt,o))return -1;
        o->cls=0;
    }else if(!strcmp(name,"_class_getName") || !strcmp(name,"_class_getSuperclass") ||
             !strcmp(name,"_class_isMetaClass") || !strcmp(name,"_class_getInstanceSize")){
        c=oc_class(rt,a);
        if(!c)return a?-1:1;
        if(!strcmp(name,"_class_getName"))*result=c->name;
        else if(!strcmp(name,"_class_getSuperclass"))*result=oc_parent(rt,a);
        else if(!strcmp(name,"_class_isMetaClass"))*result=a==c->meta;
        else *result=a==c->meta?40:(c->size+7)&~7U;
    }else if(!strcmp(name,"_class_addMethod") || !strcmp(name,"_class_replaceMethod")){
        if(!oc_class(rt,a) || !oc_string(rt,b) || !oc_code(rt,d))return -1;
        key=oc_key(rt,e,stack);
        if(!oc_signature(oc_string(rt,key),oc_string(rt,b)))return -1;
        replace=!strcmp(name,"_class_replaceMethod");
        m=oc_find(rt,a,b,0);
        if(!m){
            if(oc_add(rt,a,b,key,d))*result=!replace;
            else if(replace)return -1;
        }else if(replace){
            *result=m->imp;
            m->imp=d;
        }
    }else if(!strcmp(name,"_class_getInstanceMethod") || !strcmp(name,"_class_getClassMethod") ||
             !strcmp(name,"_class_respondsToSelector") || !strcmp(name,"_class_getMethodImplementation")){
        c=oc_class(rt,a);
        if(!c)return a?-1:1;
        owner=!strcmp(name,"_class_getClassMethod")?c->meta:a;
        m=oc_find(rt,owner,b,1);
        if(!strcmp(name,"_class_respondsToSelector"))*result=m!=0;
        else if(m)*result=!strcmp(name,"_class_getMethodImplementation")?
            m->imp:OcMethodHandle+16*(Word)(m-rt->method);
    }else if(!strcmp(name,"_method_exchangeImplementations")){
        OcMethod *other=oc_handle(rt,b);
        m=oc_handle(rt,a);
        if(!m || !other || m->types!=other->types)return -1;
        key=m->imp;
        m->imp=other->imp;
        other->imp=key;
    }else if(!strcmp(name,"_method_getImplementation") || !strcmp(name,"_method_getName") ||
             !strcmp(name,"_method_getTypeEncoding") || !strcmp(name,"_method_setImplementation")){
        m=oc_handle(rt,a);
        if(!m)return -1;
        if(!strcmp(name,"_method_getName"))*result=m->sel;
        else if(!strcmp(name,"_method_getTypeEncoding"))*result=m->types;
        else{
            *result=m->imp;
            if(!strcmp(name,"_method_setImplementation")){
                if(!oc_code(rt,b))return -1;
                m->imp=b;
            }
        }
    }else return 0;
    return 1;
}
