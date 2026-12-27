/* SPDX-License-Identifier: GPL-3.0-only */
/* AMD64 extended precision without host long double, fenv or 128-bit types.
 * A nonzero finite value is (-1)^neg * sig * 2^(exp-63). Keep the explicit
 * integer bit across every operation, including the guest's 10-byte spills. */
#ifndef RYZ_X87_H
#define RYZ_X87_H
#define FP_ONE (UINT64_C(1)<<63)
#define FP_SPECIAL 16384
typedef struct XReal XReal;
struct XReal {
    uint64_t sig;
    int exp,neg;
};

static void fp_normalize(XReal *v)
{
    if(!v->sig)v->exp=0;
    else while(!(v->sig&FP_ONE)){v->sig<<=1;v->exp--;}
}

static XReal fp_integer(uint64_t bits,unsigned bytes)
{
    XReal v;
    v.neg=(int)(bits>>(bytes*8-1))&1;
    v.sig=v.neg?(-bits)&mask(bytes):bits;
    v.exp=63;
    fp_normalize(&v);
    return v;
}

static XReal fp_binary(uint64_t bits,unsigned bytes)
{
    int bias=bytes==4?127:1023;
    unsigned shift=bytes==4?23:52;
    int e=(int)(bits>>shift)&(2*bias+1);
    XReal v;
    v.neg=(int)(bits>>(bytes*8-1));
    v.sig=bits<<(64-shift); /* fraction, with its leading bit at bit 63 */
    v.sig>>=1;
    if(e){
        v.sig|=FP_ONE;
        v.exp=e==2*bias+1?FP_SPECIAL:e-bias;
    }else{
        v.exp=1-bias;
        fp_normalize(&v);
    }
    return v;
}

static int fp_unpack(XReal *v,const unsigned char *raw)
{
    unsigned e=raw[8]+((raw[9]&127U)<<8);
    memcpy(&v->sig,raw,8);
    v->neg=raw[9]>>7;
    v->exp=e?(int)e-16383:0;
    /* Extended denormals, pseudo-denormals and unnormals are outside this profile. */
    return e?(v->sig&FP_ONE)!=0:v->sig==0;
}

static int fp_pack(unsigned char *raw,XReal v)
{
    unsigned e;
    if(v.sig && (v.exp< -16382 || v.exp>FP_SPECIAL))return 0;
    e=v.sig?(unsigned)(v.exp+16383):0;
    memcpy(raw,&v.sig,8);
    raw[8]=(unsigned char)e;
    raw[9]=(unsigned char)((e>>8)|(v.neg<<7));
    return 1;
}

/* The high tail bit is the half-ulp bit. Its low bit includes all sticky
 * bits. RC 0 is nearest-even, 1 down, 2 up, 3 toward zero. */
static int fp_increment(uint64_t kept,uint64_t tail,int neg,unsigned rc)
{
    if(!tail)return 0;
    if(!rc)return tail>FP_ONE || (tail==FP_ONE && (kept&1));
    return rc==(neg?1U:2U);
}

static uint64_t fp_shift(XReal v,unsigned n,unsigned rc)
{
    uint64_t kept,tail;
    if(!n)return v.sig;
    kept=n<64?v.sig>>n:0;
    tail=n<=64?v.sig<<(64-n):(uint64_t)(v.sig!=0);
    return kept+fp_increment(kept,tail,v.neg,rc);
}

static uint64_t fp_narrow(XReal v,unsigned bytes,unsigned rc)
{
    int bias=bytes==4?127:1023;
    unsigned width=bytes==4?23:52;
    uint64_t sign=(uint64_t)v.neg<<(8*bytes-1);
    uint64_t inf=(uint64_t)(2*bias+1)<<width;
    uint64_t m;
    if(!v.sig)return sign;
    if(v.exp==FP_SPECIAL){
        if(v.sig==FP_ONE)return sign|inf;
        return sign|inf|((v.sig&~FP_ONE)>>(63-width))|(UINT64_C(1)<<(width-1));
    }
    if(v.exp<1-bias)
        return sign|fp_shift(v,63-width+(unsigned)(1-bias-v.exp),rc);
    m=fp_shift(v,63-width,rc);
    if(v.exp>bias || (v.exp==bias && m==(UINT64_C(2)<<width)))
        return sign|(rc==0 || rc==(v.neg?1U:2U)?inf:inf-1);
    /* Add the implicit bit into the exponent. A carry advances it once more. */
    return sign|(((uint64_t)(v.exp+bias-1)<<width)+m);
}

static int fp_to_integer(XReal v,unsigned bytes,unsigned rc,uint64_t *bits)
{
    uint64_t magnitude,limit=UINT64_C(1)<<(bytes*8-1);
    if(v.exp>(int)bytes*8-1)return 0;
    magnitude=fp_shift(v,(unsigned)(63-v.exp),rc);
    if(magnitude>limit || (magnitude==limit && !v.neg))return 0;
    *bits=v.neg?-magnitude:magnitude;
    return 1;
}

static int fp_magnitude(XReal a,XReal b)
{
    if(!a.sig || !b.sig)return (a.sig!=0)-(b.sig!=0);
    if(a.exp!=b.exp)return a.exp>b.exp?1:-1;
    return (a.sig>b.sig)-(a.sig<b.sig);
}

static unsigned fp_compare(XReal a,XReal b)
{
    int cmp;
    if((a.exp==FP_SPECIAL && a.sig!=FP_ONE) ||
       (b.exp==FP_SPECIAL && b.sig!=FP_ONE))return CF|PF|ZF;
    if(!a.sig && !b.sig)return ZF;
    if(a.neg!=b.neg)return a.neg?CF:0;
    cmp=fp_magnitude(a,b);
    if(!cmp)return ZF;
    return (cmp<0)!=a.neg?CF:0;
}

static void fp_add(XReal *v,XReal a,XReal b,unsigned rc,uint64_t *tail)
{
    unsigned d;
    uint64_t hi,lo;
    if(fp_magnitude(a,b)<0){XReal tmp=a;a=b;b=tmp;}
    *v=a;
    if(!b.sig){
        if(!a.sig && a.neg!=b.neg)v->neg=rc==1;
        return;
    }
    d=(unsigned)(a.exp-b.exp);
    hi=d<64?b.sig>>d:0;
    if(!d)lo=0;
    else if(d<=64)lo=b.sig<<(64-d);
    else if(d<128)lo=(b.sig>>(d-64))|((b.sig<<(128-d))!=0);
    else lo=1;
    if(a.neg==b.neg){
        v->sig+=hi;
        if(v->sig<hi){
            lo=(lo>>1)|(lo&1)|(v->sig<<63);
            v->sig=(v->sig>>1)|FP_ONE;
            v->exp++;
        }
    }else{
        v->sig-=hi+(lo!=0);
        lo=-lo;
        if(!(v->sig|lo)){v->neg=rc==1;v->exp=0;return;}
        while(!(v->sig&FP_ONE)){
            v->sig=(v->sig<<1)|(lo>>63);lo<<=1;v->exp--;
        }
    }
    *tail=lo;
}

static int fp_op(XReal *v,XReal a,XReal b,unsigned group,unsigned rc,int pc53)
{
    uint64_t tail=0,r;
    unsigned i,carry;
    if(a.exp==FP_SPECIAL || b.exp==FP_SPECIAL)return 0;
    if(group==5 || group==7){XReal tmp=a;a=b;b=tmp;}
    if(group==0 || group==4 || group==5){
        if(group)b.neg^=1;
        fp_add(v,a,b,rc,&tail);
    }else{
        v->neg=a.neg^b.neg;
        if(group!=1 && !b.sig)return 0;
        if(!a.sig || !b.sig){v->sig=0;v->exp=0;return 1;}
        if(group==1){
            wide_product(a.sig,b.sig,&v->sig,&tail);
            v->exp=a.exp+b.exp+1;
            if(!(v->sig&FP_ONE)){
                v->sig=(v->sig<<1)|(tail>>63);tail<<=1;v->exp--;
            }
        }else{
            /* One leading bit, then 63 quotient bits and a remainder. */
            v->exp=a.exp-b.exp;
            r=a.sig;
            if(r<b.sig){r<<=1;v->exp--;}
            r-=b.sig;
            v->sig=1;
            for(i=0;i<63;i++){
                carry=(unsigned)(r>>63);r<<=1;v->sig<<=1;
                if(carry || r>=b.sig){r-=b.sig;v->sig|=1;}
            }
            if(r>b.sig-r)tail=FP_ONE+1;
            else if(r==b.sig-r)tail=FP_ONE;
            else tail=r!=0;
        }
    }
    if(pc53){
        /* Round once at bit 11, preserving the extended exponent. Include
         * the original remainder so a near tie cannot become an exact tie. */
        tail=(v->sig<<53)|(tail!=0);
        r=v->sig>>11;
        r+=fp_increment(r,tail,v->neg,rc);
        if(r==(UINT64_C(1)<<53)){v->sig=FP_ONE;v->exp++;}
        else v->sig=r<<11;
    }else if(fp_increment(v->sig,tail,v->neg,rc) && ++v->sig==0){
        v->sig=FP_ONE;v->exp++;
    }
    return v->exp>=-16382 && v->exp<FP_SPECIAL;
}

/* A ten-byte memory operand must pass one check, even across pages. */
static int fp_transfer(Cpu *c,uint64_t at,unsigned char *raw,unsigned rights)
{
    RyzLinuxMemory *m=c->m;
    if(m->pager)return m->transfer(m->pager,at,raw,10,rights);
    if(!ryz_memory_access(m,at,10,rights==RYZ_WRITE?RYZ_WRITE|256U:RYZ_READ))return 0;
    if(rights==RYZ_READ)memcpy(raw,m->bytes+(size_t)(at-m->base),10);
    else memcpy(m->bytes+(size_t)(at-m->base),raw,10);
    return 1;
}

static int fp_get(RyzX87 *f,unsigned slot,XReal *v)
{
    return (f->tags&(1U<<slot)) && fp_unpack(v,f->slots[slot]);
}

static void fp_pop(RyzX87 *f)
{
    f->tags&=~(1U<<f->top);
    f->top=(f->top+1)&7;
}

static int fp_push(RyzX87 *f,XReal v)
{
    unsigned slot=(f->top+7)&7;
    if((f->tags&(1U<<slot)) || !fp_pack(f->slots[slot],v))
        return RYZ_VM_ARITHMETIC_ERROR;
    f->tags|=1U<<slot;
    f->top=slot;
    return RYZ_VM_OK;
}

/* FPREM reduces a large exponent gap in bounded chunks. C2 asks the
 * guest to repeat. Never run an exponent-sized loop in one guest tick. */
static int fp_remainder(RyzX87 *f)
{
    XReal a,b;
    int gap,n;
    uint64_t r;
    unsigned carry,q=0;
    if(!fp_get(f,f->top,&a) || !fp_get(f,(f->top+1)&7,&b) ||
       !b.sig || a.exp==FP_SPECIAL || b.exp==FP_SPECIAL)return 0;
    f->condition=0;
    if(!a.sig || a.exp<b.exp)return 1;
    gap=a.exp-b.exp;
    n=gap>=64?32+(gap&31):gap;
    a.exp-=n;
    r=a.sig;
    if(r>=b.sig){r-=b.sig;q=1;}
    while(n--){
        carry=(unsigned)(r>>63);r<<=1;q<<=1;
        if(carry || r>=b.sig){r-=b.sig;q|=1;}
    }
    a.sig=r;
    fp_normalize(&a);
    if(!fp_pack(f->slots[f->top],a))return 0;
    f->condition=gap>=64?0x400:((q&4)<<6)|((q&1)<<9)|((q&2)<<13);
    return 1;
}

static int fp_control_supported(Cpu *c,unsigned bits)
{
    unsigned mode=bits&~0xc00U;
    return mode==RYZ_X87_DEFAULT ||
        (mode==0x027f && c->m->world && c->m->world->large_jobs);
}

static int x87_step(Cpu *c,unsigned op,unsigned group,Operand rm)
{
    RyzX87 *f=&c->x87;
    unsigned top=f->top,i=(unsigned)rm.reg&7,slot=(top+i)&7;
    unsigned rc=(f->control>>10)&3,bytes,dest=top;
    int isint,pop=0;
    uint64_t at=address(c,rm)+c->segment,bits;
    unsigned char raw[10];
    XReal a,b,v;

    if(op==0xdb && rm.reg>=0 && group==4 && i==3){ /* FNINIT */
        memset(f,0,sizeof *f);
        f->control=RYZ_X87_DEFAULT;
        return RYZ_VM_OK;
    }
    /* Masked exceptions only. The large jobs profile also permits PC=53. */
    if(!fp_control_supported(c,f->control))return RYZ_VM_OPCODE_UNSUPPORTED;
    if(rm.reg>=0 && op==0xd9 && group==7 && i==0)
        return fp_remainder(f)?RYZ_VM_OK:RYZ_VM_ARITHMETIC_ERROR;
    if(rm.reg>=0 && op==0xdf && group==4 && i==0){
        put(c,regop(c,0,2),2,(top<<11)|f->condition);
        return RYZ_VM_OK;
    }
    if(rm.reg<0 && op==0xd9 && (group==5 || group==7)){
        if(group==7)store(c,at,2,f->control);
        else{
            bits=load(c,at,2,RYZ_READ);
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(!fp_control_supported(c,(unsigned)bits))return RYZ_VM_OPCODE_UNSUPPORTED;
            f->control=(unsigned)bits;
        }
        return c->fault?RYZ_VM_MAP_ERROR:RYZ_VM_OK;
    }
    if(rm.reg<0 && (op&1)){
        if(op==0xdb && (group==5 || group==7)){
            if(group==5){
                if(!fp_transfer(c,at,raw,RYZ_READ))return RYZ_VM_MAP_ERROR;
                if(!fp_unpack(&a,raw))return RYZ_VM_ARITHMETIC_ERROR;
                return fp_push(f,a);
            }
            if(!fp_get(f,top,&a))return RYZ_VM_ARITHMETIC_ERROR;
            if(!fp_transfer(c,at,f->slots[top],RYZ_WRITE))return RYZ_VM_MAP_ERROR;
            fp_pop(f);
            return RYZ_VM_OK;
        }
        isint=op==0xdb || op==0xdf;
        bytes=op==0xdd?8:op==0xdf?2:4;
        if(op==0xdf && (group==5 || group==7)){
            bytes=8;group=group==5?0:3;
        }
        if(!group){ /* FLD or FILD */
            bits=load(c,at,bytes,RYZ_READ);
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(isint)a=fp_integer(bits,bytes);
            else a=fp_binary(bits,bytes);
            return fp_push(f,a);
        }
        if(group!=2 && group!=3)return RYZ_VM_OPCODE_UNSUPPORTED;
        if(!fp_get(f,top,&a))return RYZ_VM_ARITHMETIC_ERROR;
        if(isint){
            if(!fp_to_integer(a,bytes,rc,&bits))return RYZ_VM_ARITHMETIC_ERROR;
        }else bits=fp_narrow(a,bytes,rc);
        store(c,at,bytes,bits);
        if(c->fault)return RYZ_VM_MAP_ERROR;
        if(group==3)fp_pop(f);
        return RYZ_VM_OK;
    }
    if(rm.reg>=0 && op==0xd9){
        if(group==5 && (i==0 || i==6))return fp_push(f,fp_integer(i==0,4));
        if(group==0){
            if(!fp_get(f,slot,&b))return RYZ_VM_ARITHMETIC_ERROR;
            return fp_push(f,b);
        }
        if(group==1){
            if(!fp_get(f,top,&a) || !fp_get(f,slot,&b))return RYZ_VM_ARITHMETIC_ERROR;
            fp_pack(f->slots[top],b);
            fp_pack(f->slots[slot],a);
            return RYZ_VM_OK;
        }
        if(group==4 && i<2){
            if(!fp_get(f,top,&a))return RYZ_VM_ARITHMETIC_ERROR;
            if(i==0)f->slots[top][9]^=128;
            else f->slots[top][9]&=127;
            return RYZ_VM_OK;
        }
        return RYZ_VM_OPCODE_UNSUPPORTED;
    }
    if(rm.reg>=0 && op==0xdd && (group==2 || group==3)){
        if(!fp_get(f,top,&a))return RYZ_VM_ARITHMETIC_ERROR;
        fp_pack(f->slots[slot],a);
        f->tags|=1U<<slot;
        if(group==3)fp_pop(f);
        return RYZ_VM_OK;
    }
    if(rm.reg>=0 && (op==0xdb || op==0xdf) && (group==5 || group==6)){
        if(!fp_get(f,top,&a) || !fp_get(f,slot,&b))return RYZ_VM_ARITHMETIC_ERROR;
        c->flags=(c->flags&~(uint64_t)(CF|PF|AF|ZF|SF|OF))|fp_compare(a,b);
        if(op==0xdf)fp_pop(f);
        return RYZ_VM_OK;
    }
    if((op&1) || group==2 || group==3 || (op==0xda && rm.reg>=0))
        return RYZ_VM_OPCODE_UNSUPPORTED;
    if(!fp_get(f,top,&a))return RYZ_VM_ARITHMETIC_ERROR;
    if(rm.reg<0){
        bytes=op==0xdc?8:op==0xde?2:4;
        bits=load(c,at,bytes,RYZ_READ);
        if(c->fault)return RYZ_VM_MAP_ERROR;
        if(op==0xda || op==0xde)b=fp_integer(bits,bytes);
        else b=fp_binary(bits,bytes);
    }else{
        if(!fp_get(f,slot,&b))return RYZ_VM_ARITHMETIC_ERROR;
        /* For DC/DE the destination changes to ST(i). Operand order here
         * stays ST(0), ST(i), including the reverse subtract/divide forms. */
        if(op!=0xd8)dest=slot;
        pop=op==0xde;
    }
    if(!fp_op(&v,a,b,group,rc,(f->control&0x300)==0x200) || !fp_pack(f->slots[dest],v))
        return RYZ_VM_ARITHMETIC_ERROR;
    if(pop)fp_pop(f);
    return RYZ_VM_OK;
}
#endif
