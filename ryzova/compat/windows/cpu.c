/* SPDX-License-Identifier: GPL-3.0-only */
/* Windows-owned bounded AMD64 subset. No Linux process, host CPU jump or syscall. */
#include "api.h"
int (*cw_present)(const unsigned char *,unsigned int);
#include "files.h"
#ifndef CW_PLAN9
#include <string.h>
#endif
#define CF 1U
#define PF 4U
#define ZF 64U
#define SF 128U
#define OF 2048U
typedef struct Decode { CwMachine *m; CwPageIO *pages; const unsigned char *code; uint64_t start,cur; unsigned int rex,prefix,gs,addr32,locked; int error; } Decode;
typedef struct Operand { int reg,high,rip;uint64_t at; } Operand;
/* The native 6c compiler emits a call per width mask. Use scalar widths only. */
#define mask(width) ((width)==8 ? UINT64_MAX : (UINT64_C(1)<<(8*(width)))-1)
static uint64_t guest_read(Decode *d,uint64_t at,unsigned int n,unsigned int rights) {
    const unsigned char *b;unsigned char buf[8];unsigned int i;uint64_t v=0;
    if(d->error)return 0;
    /* Resolve the full span once. Never retain a pointer across accesses. */
    if(d->pages){
        if(n>sizeof buf || !d->pages->transfer(d->pages->context,at,buf,n,rights)){
            d->error=CW_MEMORY;return 0;
        }
        b=buf;
    }else b=(rights==CW_R || rights==CW_X)?cw_memory(d->m,at,n,rights):NULL;
    if(!b){d->error=CW_MEMORY;return 0;}
    if(n==1)return b[0];
    for(i=0;i<n;i++)v|=(uint64_t)b[i]<<(8*i);
    return v;
}
static void writen(Decode *d,uint64_t at,unsigned int n,uint64_t v) {
    unsigned char *b;unsigned int i;
    if(d->error)return;
    if(d->pages){
        unsigned char buf[8];
        if(n>sizeof buf){d->error=CW_MEMORY;return;}
        for(i=0;i<n;i++)buf[i]=(unsigned char)(v>>(8*i));
        if(!d->pages->transfer(d->pages->context,at,buf,n,CW_W))d->error=CW_MEMORY;
        return;
    }
    b=cw_memory(d->m,at,n,CW_W);
    if(!b){d->error=CW_MEMORY;return;}
    for(i=0;i<n;i++)b[i]=(unsigned char)(v>>(8*i));
}
static uint64_t fetch(Decode *d,unsigned int n) {
    uint64_t v;
    if(d->cur-d->start+n>15){d->error=CW_OPCODE;return 0;}
    if(d->code && !d->error){
        const unsigned char *bytes=d->code+(size_t)(d->cur-d->start);
        unsigned int i;
        v=bytes[0];
        for(i=1;i<n;i++)v|=(uint64_t)bytes[i]<<(8*i);
    }else{
        /* Near section boundaries check only the bytes actually requested. */
        v=guest_read(d,d->cur,n,CW_X);
    }
    d->cur+=n;
    return v;
}
static Operand regop(Decode *d,unsigned int reg,unsigned int n) {
    Operand o;o.high=o.rip=0;o.at=0;o.reg=(int)reg;
    if(n==1 && !d->rex && reg>=4 && reg<8){o.reg-=4;o.high=1;}
    return o;
}
/* Only tick can supply code, after validating the complete 15-byte span. */
#define NEXT_BYTE(d) ((d)->code && !(d)->error && (d)->cur-(d)->start<15 ? (unsigned int)(d)->code[(size_t)((d)->cur++-(d)->start)] : (unsigned int)fetch(d,1))
static Operand operand(Decode *d,unsigned int *reg,unsigned int *group,unsigned int n) {
    unsigned int b=NEXT_BYTE(d),mod=b>>6,rm=b&7,sib,base,index;
    Operand o;o.high=o.rip=0;o.at=0;o.reg=-1;
    *group=(b>>3)&7;*reg=*group+((d->rex&4)?8:0);
    if(mod==3){
        o.reg=(int)(rm+((d->rex&1)?8:0));
        if(n==1 && !d->rex && rm>=4){
            o.reg-=4;
            o.high=1;
        }
        return o;
    }
    if(rm==4) {
        sib=NEXT_BYTE(d);base=sib&7;index=(sib>>3)&7;
        if(index!=4 || (d->rex&2))o.at=d->m->r[index+((d->rex&2)?8:0)]<<(sib>>6);
        if(mod==0 && base==5)o.at+=(uint64_t)(int64_t)(int32_t)fetch(d,4);
        else o.at+=d->m->r[base+((d->rex&1)?8:0)];
    }else if(mod==0 && rm==5){o.rip=1;o.at=(uint64_t)(int64_t)(int32_t)fetch(d,4);}
    else o.at=d->m->r[rm+((d->rex&1)?8:0)];
    if(mod==1)o.at+=(uint64_t)(int64_t)(int8_t)NEXT_BYTE(d);
    if(mod==2)o.at+=(uint64_t)(int64_t)(int32_t)fetch(d,4);
    return o;
}
static uint64_t address(Decode *d,Operand o) {
    uint64_t at=o.at+(o.rip?d->cur:0);
    if(d->addr32)at=(uint32_t)at;
    if(d->gs){
        if(!d->m->plan.tls_present || at>UINT64_MAX-d->m->stack_base){d->error=CW_MEMORY;return 0;}
        at+=d->m->stack_base;
    }
    return at;
}
static uint64_t get(Decode *d,Operand o,unsigned int n) {
    if(o.reg>=0)return (d->m->r[o.reg]>>(o.high?8:0))&mask(n);
    return guest_read(d,address(d,o),n,CW_R);
}
static void put(Decode *d,Operand o,unsigned int n,uint64_t v) {
    unsigned int shift=o.high?8:0;uint64_t bits=mask(n);
    if(d->error)return;
    if(o.reg<0)writen(d,address(d,o),n,v);
    else if(n>=4)d->m->r[o.reg]=v&bits;
    else d->m->r[o.reg]=(d->m->r[o.reg]&~(bits<<shift))|((v&bits)<<shift);
}
static void result_flags(Decode *d,uint64_t v,unsigned int n) {
    unsigned int parity;uint64_t sign=UINT64_C(1)<<(8*n-1);
    v&=mask(n);/* XOR-fold the low byte, then look up odd parity for the nibble. */
    parity=(unsigned int)v;
    parity=(0x6996U>>((parity^(parity>>4))&15U))&1U;
    d->m->flags&=~(uint64_t)(ZF|SF|PF);
    d->m->flags|=(!v?ZF:0)|((v&sign)?SF:0)|(!parity?PF:0);
}
static uint64_t alu(Decode *d,unsigned int op,uint64_t a,uint64_t b,unsigned int n) {
    uint64_t bits=mask(n),sign=UINT64_C(1)<<(8*n-1),v=0,carry=!!(d->m->flags&CF),t;
    a&=bits;b&=bits;
    d->m->flags&=~(uint64_t)(CF|OF|16U);
    switch(op) {
    case 0:v=(a+b)&bits;if(v<a)d->m->flags|=CF;if((~(a^b)&(a^v)&sign))d->m->flags|=OF;break;
    case 1:v=a|b;break;
    case 2:t=(a+b)&bits;v=(t+carry)&bits;if(t<a || v<t)d->m->flags|=CF;if((~(a^b)&(a^v)&sign))d->m->flags|=OF;break;
    case 3:v=(a-b-carry)&bits;if(a<b || (carry && a==b))d->m->flags|=CF;if(((a^b)&(a^v)&sign))d->m->flags|=OF;break;
    case 4:v=a&b;break;
    case 5:case 7:v=(a-b)&bits;if(a<b)d->m->flags|=CF;if(((a^b)&(a^v)&sign))d->m->flags|=OF;break;
    case 6:v=a^b;break;
    default:d->error=CW_OPCODE;return 0;
    }
    if((op==0 || op==2 || op==3 || op==5 || op==7) && ((a^b^v)&16))d->m->flags|=16;
    result_flags(d,v,n);return v;
}
static int condition(CwMachine *m,unsigned int n) {
    int c=!!(m->flags&CF),z=!!(m->flags&ZF),s=!!(m->flags&SF),o=!!(m->flags&OF),p=!!(m->flags&PF),v;
    switch(n>>1){case 0:v=o;break;case 1:v=c;break;case 2:v=z;break;case 3:v=c||z;break;case 4:v=s;break;case 5:v=p;break;case 6:v=s!=o;break;default:v=z||(s!=o);break;}
    return (n&1)?!v:v;
}
static void push(Decode *d,uint64_t v) {
    uint64_t sp=d->m->r[4]-8;writen(d,sp,8,v);if(!d->error)d->m->r[4]=sp;
}
static uint64_t pop(Decode *d) {
    uint64_t v=guest_read(d,d->m->r[4],8,CW_R);if(!d->error)d->m->r[4]+=8;return v;
}
static int writable(Decode *d,uint64_t at,unsigned n) {
    if(d->pages)return d->pages->transfer(d->pages->context,at,NULL,n,CW_W);
    return cw_memory(d->m,at,n,CW_W)!=NULL;
}
static int vector_io(Decode *d,uint64_t at,unsigned char *buf,unsigned n,unsigned rights) {
    if(d->pages)return d->pages->transfer(d->pages->context,at,buf,n,rights)?CW_OK:CW_MEMORY;
    return rights==CW_W?cw_write(d->m,at,buf,n):cw_read(d->m,at,buf,n,CW_R);
}
static void vector(Decode *d,Operand o,unsigned int reg,int to_operand) {
    unsigned char bytes[16];uint64_t at=address(d,o);
    if(to_operand){memcpy(bytes,d->m->xmm[reg],16);if(o.reg>=0)memcpy(d->m->xmm[o.reg],bytes,16);else if(vector_io(d,at,bytes,16,CW_W))d->error=CW_MEMORY;}
    else {if(o.reg>=0)memcpy(bytes,d->m->xmm[o.reg],16);else if(vector_io(d,at,bytes,16,CW_R)){d->error=CW_MEMORY;return;}memcpy(d->m->xmm[reg],bytes,16);}
}
static uint64_t sign_extend(uint64_t value,unsigned int bytes) {
    uint64_t bits=mask(bytes);return (value&(UINT64_C(1)<<(bytes*8-1)))?value|~bits:value&bits;
}
static void product(uint64_t a,uint64_t b,unsigned int n,int signed_product,uint64_t *low,uint64_t *high) {
    uint64_t bits=mask(n),lo,hi;
    a&=bits;b&=bits;
    if(n<8){uint64_t full=a*b;lo=full&bits;hi=(full>>(8*n))&bits;}
    else {
        uint64_t a0=(uint32_t)a,a1=a>>32,b0=(uint32_t)b,b1=b>>32;
        uint64_t w0=a0*b0,t=a1*b0+(w0>>32),w1=t&UINT32_MAX,w2=t>>32;
        w1+=a0*b1;hi=a1*b1+w2+(w1>>32);lo=(w1<<32)|(w0&UINT32_MAX);
    }
    if(signed_product){uint64_t sign=UINT64_C(1)<<(8*n-1);hi=(hi-((a&sign)?b:0)-((b&sign)?a:0))&bits;}
    *low=lo;*high=hi;
}
static void multiply_flags(Decode *d,uint64_t lo,uint64_t hi,unsigned int n,int is_signed) {
    uint64_t expected=is_signed && (lo&(UINT64_C(1)<<(8*n-1)))?mask(n):0;
    d->m->flags&=~(uint64_t)(CF|OF);if(hi!=expected)d->m->flags|=CF|OF;
}
static int divide_pair(uint64_t hi,uint64_t lo,uint64_t divisor,unsigned int n,uint64_t *quotient,uint64_t *remainder) {
    unsigned int i=n*8;uint64_t q=0,r=hi;
    if(!divisor || hi>=divisor)return CW_DIVIDE;
    while(i--) {
        uint64_t carry=r>>63;r=(r<<1)|((lo>>i)&1);
        if(carry || r>=divisor){r-=divisor;q|=UINT64_C(1)<<i;}
    }
    *quotient=q;*remainder=r;return CW_OK;
}
static void guest_muldiv(Decode *d,unsigned int group,uint64_t operand_value,unsigned int n) {
    uint64_t lo,hi,a=d->m->r[0]&mask(n),b=operand_value&mask(n),bits=mask(n),sign=UINT64_C(1)<<(8*n-1),q,r;
    if(group==4 || group==5) {
        product(a,b,n,group==5,&lo,&hi);multiply_flags(d,lo,hi,n,group==5);
    }else {
        int negative_dividend,negative_divisor;
        lo=a;hi=n==1?(d->m->r[0]>>8)&255:d->m->r[2]&bits;
        negative_dividend=group==7 && !!(hi&sign);negative_divisor=group==7 && !!(b&sign);
        if(negative_dividend){lo=(~lo+1)&bits;hi=(~hi+(lo==0))&bits;}
        if(negative_divisor)b=(~b+1)&bits;
        if(divide_pair(hi,lo,b,n,&q,&r)){d->error=CW_DIVIDE;return;}
        if(group==7) {
            int negative_quotient=negative_dividend!=negative_divisor;
            if(q>(negative_quotient?sign:sign-1)){d->error=CW_DIVIDE;return;}
            if(negative_quotient)q=(~q+1)&bits;
            if(negative_dividend)r=(~r+1)&bits;
        }
        lo=q;hi=r;
    }
    if(n==1)put(d,regop(d,0,2),2,lo|(hi<<8));
    else {put(d,regop(d,0,n),n,lo);put(d,regop(d,2,n),n,hi);}
}
static uint64_t shift(Decode *d,unsigned int group,uint64_t value,unsigned int n,unsigned int count) {
    uint64_t v=value&mask(n),sign=UINT64_C(1)<<(n*8-1),carry=0;unsigned int i;
    count&=n==8?63U:31U;
    if(group==0 || group==1)count%=n*8;
    if(!count)return v;
    for(i=0;i<count;i++) {
        if(group==0){carry=!!(v&sign);v=((v<<1)|carry)&mask(n);}
        else if(group==1){carry=v&1;v=(v>>1)|(carry?sign:0);}
        else if(group==4 || group==6){carry=!!(v&sign);v=(v<<1)&mask(n);}
        else if(group==5){carry=v&1;v>>=1;}
        else if(group==7){carry=v&1;v=(v>>1)|(v&sign);}
        else {d->error=CW_OPCODE;return 0;}
    }
    d->m->flags=(d->m->flags&~(uint64_t)CF)|(carry?CF:0);
    if(group>=4)result_flags(d,v,n);
    if(count==1) {
        int overflow=(group==0 || group==4 || group==6)?(!!(v&sign)!=(int)carry):
            group==1?(!!(v&sign)!=!!(v&(sign>>1))):group==5?!!(value&sign):0;
        d->m->flags=(d->m->flags&~(uint64_t)OF)|(overflow?OF:0);
    }
    return v;
}
static uint64_t xmm_low(const unsigned char *p,unsigned int width) {
    uint64_t result=0;
    unsigned int i;
    for(i=0;i<width;i++)result|=(uint64_t)p[i]<<(i*8);
    return result;
}

static void xmm_put(unsigned char *p,unsigned int width,uint64_t value) {
    unsigned int i;
    for(i=0;i<width;i++)p[i]=(unsigned char)(value>>(i*8));
}

static int xmm_read(Decode *d,Operand o,unsigned char *out,unsigned int n) {
    uint64_t at;
    if(d->error)return d->error;
    if(o.reg>=0){memcpy(out,d->m->xmm[o.reg],n);return CW_OK;}
    at=address(d,o);
    if(d->error)return d->error;
    return vector_io(d,at,out,n,CW_R);
}

static int xmm_write(Decode *d,Operand o,const unsigned char *src,unsigned int n,int clear) {
    uint64_t at;
    if(d->error)return d->error;
    if(o.reg>=0){
        memmove(d->m->xmm[o.reg],src,n);
        if(clear)memset(d->m->xmm[o.reg]+n,0,16-n);
        return CW_OK;
    }
    at=address(d,o);
    if(d->error)return d->error;
    return vector_io(d,at,(unsigned char *)src,n,CW_W);
}

#define FP_EXP UINT64_C(0x7ff0000000000000)
#define FP_FRAC UINT64_C(0x000fffffffffffff)
static int fp_nan(uint64_t bits) { return (bits&FP_EXP)==FP_EXP && (bits&FP_FRAC); }
static double double_value(uint64_t bits) { double d;memcpy(&d,&bits,8);return d; }
static uint64_t double_bits(double d) { uint64_t bits;memcpy(&bits,&d,8);return bits; }

static int packed_double(Decode *d,unsigned int op,unsigned int reg,Operand o) {
    unsigned char source[16], result[16]={0};
    unsigned int i,predicate=0;
    uint64_t a,b,value;
    double x,y;
    int status,unordered,less,equal,test;
    if(op==0xc2)predicate=(unsigned int)fetch(d,1)&7;
    status=xmm_read(d,o,source,d->prefix==0xf3?8:16);
    if(status)return status;
    for(i=0;i<2;i++){
        if(d->prefix==0xf3){
            xmm_put(result+8*i,8,double_bits((double)(int32_t)xmm_low(source+4*i,4)));
            continue;
        }
        b=xmm_low(source+8*i,8);
        if(op==0xe6){
            value=UINT32_C(0x80000000);
            y=double_value(b);
            if((b&FP_EXP)!=FP_EXP && y>=-2147483648.0 && y<2147483648.0){
                value=(uint32_t)(int32_t)y;
                if((double)(int32_t)value!=y)d->m->mxcsr|=32;
            }else{
                if(!(d->m->mxcsr&128))return CW_OPCODE;
                d->m->mxcsr|=1;
            }
            xmm_put(result+4*i,4,value);
            continue;
        }
        a=xmm_low(d->m->xmm[reg]+8*i,8);
        unordered=fp_nan(a)||fp_nan(b);
        less=equal=0;
        if(unordered){
            if(predicate==1 || predicate==2 || predicate==5 || predicate==6 ||
               (fp_nan(a) && !(a&UINT64_C(0x8000000000000))) ||
               (fp_nan(b) && !(b&UINT64_C(0x8000000000000)))){
                if(!(d->m->mxcsr&128))return CW_OPCODE;
                d->m->mxcsr|=1;
            }
        }else{
            x=double_value(a);y=double_value(b);less=x<y;equal=x==y;
        }
        test=predicate%4==0?equal:predicate%4==1?less:predicate%4==2?less||equal:unordered;
        if(predicate&4)test=!test;
        xmm_put(result+8*i,8,test?UINT64_MAX:0);
    }
    memcpy(d->m->xmm[reg],result,16);
    return CW_OK;
}

/* Scalar SSE in the paged CLI. Admit normal, finite inputs and zero
 * under the default MXCSR control mode. Keep the high 96 bits intact. */
static int scalar_single(Decode *d,unsigned op,unsigned reg,Operand o,unsigned width) {
    CwMachine *m=d->m;
    unsigned char *dst=m->xmm[reg],src[4];
    uint32_t a,b;
    float x,y,r;
    int rc;
    if((m->mxcsr&0xffc0U)!=0x1f80)return CW_OPCODE;
    if(op==0x2a){
        uint64_t v=get(d,o,width);
        if(d->error)return d->error;
        r=width==8?(float)(int64_t)v:(float)(int32_t)v;
    }else{
        rc=xmm_read(d,o,src,4);
        if(rc)return rc;
        a=(uint32_t)xmm_low(dst,4)&0x7fffffff;
        b=(uint32_t)xmm_low(src,4)&0x7fffffff;
        if(op==0x2c){ /* CVTTSS2SI, masked invalid and inexact exceptions. */
            double limit=width==8?9223372036854775808.0:2147483648.0;
            uint64_t value=UINT64_C(1)<<(width*8-1);
            memcpy(&y,src,4);
            if(b>=0x7f800000 || y < -limit || y>=limit)m->mxcsr|=1;
            else{
                value=(uint64_t)(int64_t)y;
                if((double)(int64_t)value!=y)m->mxcsr|=32;
            }
            put(d,regop(d,reg,width),width,value);
            return CW_OK;
        }
        if(a>=0x7f800000 || b>=0x7f800000 ||
           (a && a<0x800000) || (b && b<0x800000))return CW_OPCODE;
        memcpy(&x,dst,4);memcpy(&y,src,4);
        if(op==0x2e || op==0x2f){
            m->flags&=~(uint64_t)(OF|SF|ZF|0x10|PF|CF);
            if(x<y)m->flags|=CF;
            if(x==y)m->flags|=ZF;
            return CW_OK;
        }
        if(op==0x5e && !b)return CW_OPCODE;
        if(op==0x58)r=x+y;
        else if(op==0x59)r=x*y;
        else if(op==0x5c)r=x-y;
        else r=x/y;
    }
    memcpy(&a,&r,4);
    a&=0x7fffffff;
    if(a>=0x7f800000 || (a && a<0x800000))return CW_OPCODE;
    memcpy(dst,&r,4);
    return CW_OK;
}

static int scalar_double(Decode *d,unsigned int op,unsigned int reg,Operand o,unsigned int width) {
    CwMachine *m=d->m;
    unsigned char source[8],*dst=m->xmm[reg];
    uint64_t a,b,value;
    double x,y,r,limit;
    int status,unordered,less,equal;
    if(op==0x10){
        status=xmm_read(d,o,source,8);
        if(status)return status;
        memcpy(dst,source,8);
        if(o.reg<0)memset(dst+8,0,8);
        return CW_OK;
    }
    if(op==0x11)return xmm_write(d,o,dst,8,0);
    if(op==0x2a){
        value=get(d,o,width);
        if(d->error)return d->error;
        if(m->mxcsr&0xe040U)return CW_OPCODE;
        r=width==8?(double)(int64_t)value:(double)(int32_t)value;
        xmm_put(dst,8,double_bits(r));
        return CW_OK;
    }
    status=xmm_read(d,o,source,8);
    if(status)return status;
    a=xmm_low(dst,8);b=xmm_low(source,8);
    if(op==0x2c){
        limit=width==8?9223372036854775808.0:2147483648.0;
        value=UINT64_C(1)<<(width*8-1);
        if((b&FP_EXP)!=FP_EXP){
            y=double_value(b);
            if(y>=-limit && y<limit){
                value=(uint64_t)(int64_t)y;
                if((double)(int64_t)value!=y)m->mxcsr|=32;
                put(d,regop(d,reg,width),width,value);
                return CW_OK;
            }
        }
        if(!(m->mxcsr&128))return CW_OPCODE;
        m->mxcsr|=1;
        put(d,regop(d,reg,width),width,value);
        return CW_OK;
    }
    unordered=fp_nan(a) || fp_nan(b);
    if(op==0x2e || op==0x2f){
        if(unordered){
            if(op==0x2f || (fp_nan(a) && !(a&UINT64_C(0x8000000000000))) ||
               (fp_nan(b) && !(b&UINT64_C(0x8000000000000)))){
                if(!(m->mxcsr&128))return CW_OPCODE;
                m->mxcsr|=1;
            }
            less=equal=1;
        }else {
            x=double_value(a);y=double_value(b);less=x<y;equal=x==y;
        }
        m->flags=(m->flags&~UINT64_C(0x8d5))|(less?CF:0)|(equal?ZF:0)|(unordered?PF:0);
        return CW_OK;
    }
    if(op==0x5d || op==0x5f){
        if(unordered){if(!(m->mxcsr&128))return CW_OPCODE;m->mxcsr|=1;value=b;}
        else {
            x=double_value(a);y=double_value(b);
            value=(op==0x5d?x<y:x>y)?a:b;
        }
        xmm_put(dst,8,value);
        return CW_OK;
    }
    /* The arithmetic path uses default, masked round-to-nearest binary64.
     * Keep unsupported exception/rounding configurations fail-stop. */
    if((m->mxcsr&0xffc0U)!=0x1f80 || (a&FP_EXP)==FP_EXP || (b&FP_EXP)==FP_EXP)return CW_OPCODE;
    x=double_value(a);y=double_value(b);
    switch(op){
    case 0x58:r=x+y;break;
    case 0x59:r=x*y;break;
    case 0x5c:r=x-y;break;
    case 0x5e:if(!y)return CW_OPCODE;r=x/y;break;
    default:return CW_OPCODE;
    }
    value=double_bits(r);
    if((value&FP_EXP)==FP_EXP)return CW_OPCODE;
    xmm_put(dst,8,value);
    return CW_OK;
}

static int packed_integer(Decode *d,unsigned int op,unsigned int reg,Operand o) {
    unsigned char src[16],out[16],*dst=d->m->xmm[reg];
    unsigned int i,width,high,imm=0;
    uint64_t value;
    int status;
    if(op==0x70)imm=(unsigned int)fetch(d,1);
    if(op==0x6e || op==0x7e){
        width=(d->rex&8)?8:4;
        if(op==0x7e)put(d,o,width,xmm_low(dst,width));
        else {
            value=get(d,o,width);
            if(d->error)return d->error;
            memset(dst,0,16);
            xmm_put(dst,width,value);
        }
        return d->error;
    }
    if(op==0xd6)return xmm_write(d,o,dst,8,1);
    status=xmm_read(d,o,src,16);
    if(status)return status;
    if(op==0x70){
        for(i=0;i<4;i++)memcpy(out+i*4,src+((imm>>(i*2))&3)*4,4);
    }else if((op>=0x60 && op<=0x62) || (op>=0x68 && op<=0x6a) || op==0x6c || op==0x6d){
        width=op>=0x6c?8:1U<<(op&3);
        high=(op>=0x68 && op<=0x6a) || op==0x6d?8:0;
        for(i=0;i<8;i+=width){
            memcpy(out+2*i,dst+high+i,width);
            memcpy(out+2*i+width,src+high+i,width);
        }
    }else if(op>=0x74 && op<=0x76){
        width=1U<<(op-0x74);
        for(i=0;i<16;i+=width)memset(out+i,!memcmp(dst+i,src+i,width)?255:0,width);
    }else{
        for(i=0;i<16;i++){
            if(op==0x54 || op==0xdb)out[i]=dst[i]&src[i];
            else if(op==0x55 || op==0xdf)out[i]=(unsigned char)(~dst[i]&src[i]);
            else if(op==0x56 || op==0xeb)out[i]=dst[i]|src[i];
            else out[i]=dst[i]^src[i];
        }
    }
    memcpy(dst,out,16);
    return CW_OK;
}

#ifndef RYZ_K5_SCALAR
/* Register operations have no guest memory operands. Share the ordinary
 * ALU, including its per-width carry and overflow behavior. */
static uint64_t k5alu(CwMachine *m,unsigned kind,uint64_t a,uint64_t b,unsigned n) {
    Decode d;
    d.m=m;
    d.error=0;
    return alu(&d,kind,a,b,n);
}
#endif
#define K5_CPU CwMachine
#define K5_ALU k5alu
#ifdef CW_PLAN9
#include <ryzexec.h>
#else
#include "../../../sys/include/ryzexec.h"
#endif

static int tick(CwMachine *m,int windows_bootstrap,CwPageIO *pages,const unsigned char *code) {
    Decode d;Operand o,q;unsigned int op,n,reg=0,group=0,prefixes=0;
    uint64_t a,b,v,target=0;int jump=0,notrack=0,repword=0;
    int cli=windows_bootstrap && pages && m->plan.profile_flags==CW_PROFILE_CLI;
    d.rex=d.prefix=d.gs=d.addr32=d.locked=0;d.error=0;d.m=m;d.pages=pages;d.start=d.cur=m->ip;
    /* The caller can supply a checked span covering the maximum 15-byte
     * instruction. At a section edge validate each actual operand. */
    d.code=code;
    if(!pages && !code)d.code=cw_memory(m,m->ip,15,CW_X);
    /* d.code already covers all 15 bytes when non-null. */
    if(d.code){op=d.code[0];d.cur++;}
    else op=(unsigned int)fetch(&d,1);
    /* GCC emits NOTRACK for switch tables. The Windows interpreter has
       no CET state. Only accept 3e [REX] ff /2 or /4 here, then use the
       regular indirect branch path. Keep the shared single step unchanged. */
    if(windows_bootstrap && op==0x3e){
        notrack=1;
        op=NEXT_BYTE(&d);
        if(op>=0x40 && op<=0x4f){d.rex=op;op=NEXT_BYTE(&d);}
        if(d.error)return d.error;
        if(op!=0xff)return CW_OPCODE;
    }
    while((op>=0x40 && op<=0x4f) || op==0x66 || op==0xf2 || op==0xf3 || op==0x65 || op==0x67 || op==0x2e || op==0xf0) {
        if(++prefixes>14){d.error=CW_OPCODE;break;}
        if(op>=0x40 && op<=0x4f){if(d.rex){d.error=CW_OPCODE;break;}d.rex=op;}
        else if(op==0x65 || op==0x2e){if(d.rex){d.error=CW_OPCODE;break;}d.gs=op==0x65;}
        else if(op==0x67){if(d.rex){d.error=CW_OPCODE;break;}d.addr32=1;}
        else if(op==0xf0){if(d.locked || d.rex){d.error=CW_OPCODE;break;}d.locked=1;}
        else if(cli && !repword && !d.rex && ((op==0xf3 && d.prefix==0x66) || (op==0x66 && d.prefix==0xf3))){
            repword=1;d.prefix=0xf3;
        }
        else {if((d.prefix && !(op==0x66 && d.prefix==0x66)) || d.rex){d.error=CW_OPCODE;break;}d.prefix=op;}
        if(d.code){op=d.code[prefixes];d.cur++;}
        else op=(unsigned int)fetch(&d,1);
    }
    n=(d.rex&8)?8:(d.prefix==0x66?2:4);
    if(d.error)return d.error;
    if(repword){if(op!=0xa5 && op!=0xab)return CW_OPCODE;n=d.rex&8?8:2;}
    /* Non-MPX CPUs ignore the BND hint on short Jcc and RET. */
    if(cli && prefixes==1 && d.prefix==0xf2 && ((op>=0x70 && op<=0x7f) || op==0xc3))d.prefix=0;
    if(d.prefix==0xf2 && op!=0x0f)return CW_OPCODE;
    if(d.prefix==0xf3 && op!=0x0f && op!=0x90 && op!=0xc3 && op!=0xa4 && op!=0xa5 && op!=0xaa && op!=0xab)return CW_OPCODE;
    if(d.locked && op!=0x0f && op!=0x86 && op!=0x87 && op!=0x80 && op!=0x81 && op!=0x83 &&
       !(cli && (op==0xff || op==0xfe || (op<=0x31 && (op&7)<2))))return CW_OPCODE;
    if(op>=0xb8 && op<=0xbf){v=fetch(&d,n);put(&d,regop(&d,(op-0xb8)+((d.rex&1)?8:0),n),n,v);}
    else if(op>=0xb0 && op<=0xb7){v=fetch(&d,1);put(&d,regop(&d,(op-0xb0)+((d.rex&1)?8:0),1),1,v);}
    else if(op>=0x50 && op<=0x57){if(d.prefix)return CW_OPCODE;push(&d,m->r[(op-0x50)+((d.rex&1)?8:0)]);}
    else if(op>=0x58 && op<=0x5f){if(d.prefix)return CW_OPCODE;v=pop(&d);if(!d.error)m->r[(op-0x58)+((d.rex&1)?8:0)]=v;}
    else if(cli && op==0x8f && !d.prefix){ /* POP r/m64 uses the incremented RSP for addressing. */
        a=m->r[4];m->r[4]+=8;
        o=operand(&d,&reg,&group,8);
        m->r[4]=a;
        if(d.error)return d.error;
        if(group)return CW_OPCODE;
        v=pop(&d);
        if(d.error)return d.error;
        put(&d,o,8,v);
        if(d.error)m->r[4]=a;
    }
    else if(op==0x68 || op==0x6a){if(d.prefix)return CW_OPCODE;v=op==0x68?(uint64_t)(int64_t)(int32_t)fetch(&d,4):(uint64_t)(int64_t)(int8_t)fetch(&d,1);push(&d,v);}
    else if(cli && op>=0x91 && op<=0x97){
        reg=(op&7)+((d.rex&1)?8:0);
        a=m->r[0]&mask(n);b=m->r[reg]&mask(n);
        put(&d,regop(&d,0,n),n,b);put(&d,regop(&d,reg,n),n,a);
    }
    else if(op==0x90){
        if(d.rex&1){a=m->r[0]&mask(n);b=m->r[8]&mask(n);put(&d,regop(&d,0,n),n,b);put(&d,regop(&d,8,n),n,a);}
    }
    else if(op==0xcd){
        unsigned char *data;
        int event;
        if(pages || !cw_present || prefixes || fetch(&d,1)!=0x72 || d.error ||
           m->r[0]!=0x315a5952U)return CW_OPCODE;
        if(m->r[6]<16 || m->r[6]>65536)return CW_MEMORY;
        data=cw_memory(m,m->r[7],(size_t)m->r[6],CW_R);
        if(!data)return CW_MEMORY;
        event=cw_present(data,(unsigned)m->r[6]);
        if(event<0)return CW_ABI;
        m->r[0]=(unsigned)event;
    }
    else if(op==0xc3 || (cli && op==0xc2)){
        unsigned discard=op==0xc2?(unsigned)fetch(&d,2):0;
        /* Only internal guest frames may pop arguments. The process and
         * callback sentinels require the original Windows x64 stack. */
        if(d.error)return d.error;
        if(d.rex || (d.prefix && d.prefix!=0xf3))return CW_OPCODE;
        a=m->r[4];v=pop(&d);
        if(discard && !d.error){
            if(v>=CW_THUNK_BASE || m->r[4]>m->initial_sp || discard>m->initial_sp-m->r[4]){
                m->r[4]=a;return CW_OPCODE;
            }
            m->r[4]+=discard;
        }
        if(windows_bootstrap && !d.error && v>=CW_TLS_RETURN)return cw_bootstrap_return(m,v,a);
        else {jump=1;target=v;}
    }
    else if(op==0xc9){if(d.prefix || d.rex)return CW_OPCODE;m->r[4]=m->r[5];v=pop(&d);if(!d.error)m->r[5]=v;}
    else if(op==0xe8 || op==0xe9 || op==0xeb){if(d.prefix || d.rex)return CW_OPCODE;b=op==0xeb?(uint64_t)(int64_t)(int8_t)fetch(&d,1):(uint64_t)(int64_t)(int32_t)fetch(&d,4);target=d.cur+b;jump=1;if(op==0xe8)push(&d,d.cur);}
    else if(op>=0x70 && op<=0x7f){if(d.prefix || d.rex)return CW_OPCODE;b=(uint64_t)(int64_t)(int8_t)fetch(&d,1);if(condition(m,op&15)){jump=1;target=d.cur+b;}}
    else if(op==0x88 || op==0x89 || op==0x8a || op==0x8b || op==0x8d){
        if(op==0x88 || op==0x8a)n=1;
        o=operand(&d,&reg,&group,n);
        /* MOV/LEA writes of 32 or 64 bits replace the full register. */
        if(n>=4){
            if(d.error)return d.error;
            if(op==0x89){
                v=m->r[reg]&mask(n);
                if(o.reg>=0)m->r[o.reg]=v;
                else writen(&d,address(&d,o),n,v);
            }else{
                if(op==0x8d){
                    if(o.reg>=0)return CW_OPCODE;
                    v=o.at+(o.rip?d.cur:0);
                    if(d.addr32)v=(uint32_t)v;
                }else if(o.reg>=0)v=m->r[o.reg];
                else v=guest_read(&d,address(&d,o),n,CW_R);
                if(!d.error)m->r[reg]=v&mask(n);
            }
        }else{
            q=regop(&d,reg,n);
            if(op==0x8d){if(o.reg>=0)return CW_OPCODE;v=o.at+(o.rip?d.cur:0);put(&d,q,n,d.addr32?(uint32_t)v:v);}
            else if(op==0x88 || op==0x89)put(&d,o,n,get(&d,q,n));
            else put(&d,q,n,get(&d,o,n));
        }
    }
    else if(op==0xc6 || op==0xc7){if(op==0xc6)n=1;o=operand(&d,&reg,&group,n);if(group)return CW_OPCODE;v=fetch(&d,n==8?4:n);if(n==8)v=(uint64_t)(int64_t)(int32_t)v;put(&d,o,n,v);}
    else if(op<=0x3d && ((op&7)<=5)) {
        unsigned int kind=op>>3,form=op&7;
        if(!(form&1))n=1;
        if(form<=3){
            o=operand(&d,&reg,&group,n);
            /* LOCK on a register-source ALU instruction requires a writable
             * memory destination. The interpreter runs one worker at a time. */
            if(d.locked){
                if(d.error)return d.error;
                if(o.reg>=0)return CW_OPCODE;
                if(!writable(&d,address(&d,o),n))return CW_MEMORY;
            }
            if(n>=4 && o.reg>=0 && !d.error){
                unsigned int dst=o.reg,src=reg;
                if(form&2){dst=reg;src=o.reg;}
                v=alu(&d,kind,m->r[dst],m->r[src],n);
                if(kind!=7 && !d.error)m->r[dst]=v&mask(n);
                m->ip=d.cur;
                return d.error;
            }
            q=regop(&d,reg,n);
            if(form&2){Operand tmp=o;o=q;q=tmp;}
            a=get(&d,o,n);b=get(&d,q,n);
        }
        else {o=regop(&d,0,n);b=fetch(&d,n==8?4:n);if(n==8)b=(uint64_t)(int64_t)(int32_t)b;a=get(&d,o,n);}
        v=alu(&d,kind,a,b,n);if(kind!=7)put(&d,o,n,v);
    }
    else if(op==0x80 || op==0x81 || op==0x83){
        if(op==0x80)n=1;
        o=operand(&d,&reg,&group,n);
        b=fetch(&d,op==0x83?1:(n==8?4:n));
        if(d.error)return d.error;
        if(d.locked){
            if(o.reg>=0 || group==7)return CW_OPCODE;
            if(!writable(&d,address(&d,o),n))return CW_MEMORY;
        }
        if(op==0x83)b=(uint64_t)(int64_t)(int8_t)b;
        else if(n==8)b=(uint64_t)(int64_t)(int32_t)b;
        a=get(&d,o,n);
        if(d.error)return d.error;
        v=alu(&d,group,a,b,n);
        if(group!=7)put(&d,o,n,v);
    }
    else if(op==0xfc || op==0xfd){
        if(d.rex || d.prefix)return CW_OPCODE;
        if(op==0xfc)m->flags&=~UINT64_C(0x400);
        else m->flags|=0x400;
    }
    else if(op==0xa4 || op==0xa5 || op==0xaa || op==0xab){
        unsigned int index_width=d.addr32?4:8;
        uint64_t count=m->r[1]&mask(index_width);
        uint64_t dest=m->r[7]&mask(index_width),source=m->r[6]&mask(index_width);
        int move=op==0xa4 || op==0xa5;
        if(!(op&1))n=1;
        if(d.prefix==0xf3 && !count){m->ip=d.cur;return CW_OK;}
        a=m->r[0]&mask(n);
        if(move){
            memset(&q,0,sizeof(q));q.reg=-1;q.at=source;
            a=guest_read(&d,address(&d,q),n,CW_R);
        }
        writen(&d,dest,n,a);
        if(d.error)return d.error;
        b=(m->flags&0x400)?UINT64_MAX-(n-1):n;
        put(&d,regop(&d,7,index_width),index_width,dest+b);
        if(move)put(&d,regop(&d,6,index_width),index_width,source+b);
        if(d.prefix==0xf3){
            put(&d,regop(&d,1,index_width),index_width,--count);
            if(count){jump=1;target=d.start;} /* Charge each element to the execution budget. */
        }
    }
    else if(op==0xa8 || op==0xa9){if(op==0xa8)n=1;b=fetch(&d,n==8?4:n);if(n==8)b=(uint64_t)(int64_t)(int32_t)b;(void)alu(&d,4,m->r[0],b,n);}
    else if(op==0x84 || op==0x85){if(op==0x84)n=1;o=operand(&d,&reg,&group,n);(void)alu(&d,4,get(&d,o,n),get(&d,regop(&d,reg,n),n),n);}
    else if(op==0x86 || op==0x87){
        if(op==0x86)n=1;
        o=operand(&d,&reg,&group,n);
        if(d.locked && o.reg>=0)return CW_OPCODE;
        if(o.reg<0 && !writable(&d,address(&d,o),n))return CW_MEMORY;
        a=get(&d,o,n);b=get(&d,regop(&d,reg,n),n);
        put(&d,o,n,b);put(&d,regop(&d,reg,n),n,a);
    }
    else if(op==0x63){if(n==2)return CW_OPCODE;o=operand(&d,&reg,&group,4);put(&d,regop(&d,reg,n),n,sign_extend(get(&d,o,4),4));}
    else if(op==0x98){unsigned int small=n/2;put(&d,regop(&d,0,n),n,sign_extend(m->r[0]&mask(small),small));}
    else if(op==0x99){put(&d,regop(&d,2,n),n,(m->r[0]&(UINT64_C(1)<<(n*8-1)))?mask(n):0);}
    else if(op==0x69 || op==0x6b){uint64_t high;o=operand(&d,&reg,&group,n);b=fetch(&d,op==0x6b?1:(n==8?4:n));b=sign_extend(b,op==0x6b?1:(n==8?4:n));a=get(&d,o,n);product(a,b,n,1,&v,&high);multiply_flags(&d,v,high,n,1);put(&d,regop(&d,reg,n),n,v);}
    else if(op==0xf6 || op==0xf7){
        if(op==0xf6)n=1;
        o=operand(&d,&reg,&group,n);
        if(group==0){b=fetch(&d,n==8?4:n);if(n==8)b=sign_extend(b,4);(void)alu(&d,4,get(&d,o,n),b,n);}
        else if(group==2)put(&d,o,n,~get(&d,o,n));
        else if(group==3){v=alu(&d,5,0,get(&d,o,n),n);put(&d,o,n,v);}
        else if(group>=4){a=get(&d,o,n);if(!d.error)guest_muldiv(&d,group,a,n);}
        else return CW_OPCODE;
    }
    else if(op==0xc0 || op==0xc1 || (op>=0xd0 && op<=0xd3)){
        unsigned int count;if(op==0xc0 || op==0xd0 || op==0xd2)n=1;
        o=operand(&d,&reg,&group,n);
        count=(op==0xc0 || op==0xc1)?(unsigned int)fetch(&d,1):(op==0xd0 || op==0xd1)?1U:(unsigned int)(m->r[1]&255);
        if(group==2 || group==3)return CW_OPCODE;
        v=shift(&d,group,get(&d,o,n),n,count);put(&d,o,n,v);
    }
    else if(op==0xfe){ /* INC/DEC r/m8 */
        o=operand(&d,&reg,&group,1);
        if(group>1 || (d.locked && o.reg>=0))return CW_OPCODE;
        a=m->flags&CF;
        v=alu(&d,group?5:0,get(&d,o,1),1,1);
        m->flags=(m->flags&~(uint64_t)CF)|a;
        put(&d,o,1,v);
    }
    else if(op==0xff){
        o=operand(&d,&reg,&group,n);
        if(d.locked && (o.reg>=0 || group>1))return CW_OPCODE;
        if(notrack){
            if(d.error)return d.error;
            if(group!=2 && group!=4)return CW_OPCODE;
        }
        if(group==2 || group==4 || group==6){
            if(d.prefix)return CW_OPCODE;
            v=get(&d,o,8);
            if(group==6)push(&d,v);
            else {if(group==2)push(&d,d.cur);jump=1;target=v;}
        }else if(group<2){
            a=m->flags&CF;
            v=alu(&d,group?5:0,get(&d,o,n),1,n);
            m->flags=(m->flags&~(uint64_t)CF)|a;
            put(&d,o,n,v);
        }else return CW_OPCODE;
    }
    else if(op==0xd9){
        if(d.prefix || d.rex&8)return CW_OPCODE;
        o=operand(&d,&reg,&group,2);
        if(o.reg>=0 || (group!=5 && group!=7))return CW_OPCODE;
        if(group==5)m->x87_control=(uint16_t)get(&d,o,2);
        else put(&d,o,2,m->x87_control);
    }
    else if(op==0xdb){
        unsigned int second=(unsigned int)fetch(&d,1);
        if(second!=0xe3 || d.rex || d.prefix)return CW_OPCODE;
        m->x87_control=0x037f;m->x87_status=0;m->x87_tag=0xffff;m->x87_opcode=0;m->x87_ip=0;m->x87_dp=0;
    }
    else if(op==0x0f){
        unsigned int second=(unsigned int)fetch(&d,1);
        if(d.locked && second!=0xb0 && second!=0xb1 && second!=0xab && second!=0xb3 && second!=0xbb && second!=0xba && !(cli && (second==0xc0 || second==0xc1)))return CW_OPCODE;
        /* Expose a virtual baseline x64 CPU, never the host CPU. */
        if(cli && !prefixes && second==0x0d){ /* PREFETCHW hint, no data access. */
            o=operand(&d,&reg,&group,4);
            if(d.error)return d.error;
            if(group!=1 || o.reg>=0)return CW_OPCODE;
            m->ip=d.cur;
            return CW_OK;
        }
        if(cli && !prefixes && second==0xa2 && !d.error){
            unsigned leaf=(unsigned)m->r[0];
            m->r[0]=m->r[1]=m->r[2]=m->r[3]=0;
            if(!leaf){
                m->r[0]=1;
                m->r[3]=0x6f7a7952;m->r[2]=0x4f546176;m->r[1]=0x55504353;
            }else if(leaf==1){
                m->r[0]=0x600;m->r[2]=(1U<<15)|(1U<<25)|(1U<<26); /* CMOV, SSE, SSE2 */
            }
            m->ip=d.cur;
            return CW_OK;
        }
        /* Exact ENDBR64 encoding in the Windows interpreter, which does
           not enable CET. Preserve flags and the shared single-step profile. */
        if(windows_bootstrap && prefixes==1 && d.prefix==0xf3 && second==0x1e){
            if(fetch(&d,1)!=0xfa)return d.error?d.error:CW_OPCODE;
            m->ip=d.cur;
            return CW_OK;
        }
        if(cli && (second==0xbc || second==0xbd) && d.prefix!=0xf2){
            /* Without BMI1/LZCNT the F3 forms have BSF/BSR semantics. */
            unsigned bit;
            o=operand(&d,&reg,&group,n);
            v=get(&d,o,n);
            if(d.error)return d.error;
            if(!v)m->flags|=ZF;
            else{
                m->flags&=~(uint64_t)ZF;
                if(second==0xbc)for(bit=0;!(v>>bit&1);bit++);
                else for(bit=8*n-1;!(v>>bit&1);bit--);
                put(&d,regop(&d,reg,n),n,bit);
            }
            m->ip=d.cur;
            return CW_OK;
        }
        if(cli && ((d.prefix==0xf3 && (second==0x2a || second==0x2c || second==0x58 || second==0x59 ||
                                      second==0x5c || second==0x5e)) ||
                   (!d.prefix && (second==0x2e || second==0x2f)))){
            unsigned width=(d.rex&8)?8:4;
            o=operand(&d,&reg,&group,width);
            if(d.error)return d.error;
            d.error=scalar_single(&d,second,reg,o,width);
            if(d.error)return d.error;
            m->ip=d.cur;
            return CW_OK;
        }
        if(cli && !d.prefix && second==0x5b){ /* CVTDQ2PS */
            unsigned char source[16];
            unsigned k;
            if((m->mxcsr&0xffc0U)!=0x1f80)return CW_OPCODE;
            o=operand(&d,&reg,&group,4);
            if(d.error)return d.error;
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,source,16);
            if(d.error)return d.error;
            for(k=0;k<16;k+=4){
                int32_t x=(int32_t)xmm_low(source+k,4);
                float y=(float)x;
                if((double)y!=(double)x)m->mxcsr|=32;
                memcpy(m->xmm[reg]+k,&y,4);
            }
            m->ip=d.cur;
            return CW_OK;
        }
        if(cli && d.prefix==0xf3 && (second==0x10 || second==0x11)){ /* MOVSS */
            unsigned char lane[4];
            o=operand(&d,&reg,&group,4);
            if(d.error)return d.error;
            if(second==0x11){
                memcpy(lane,m->xmm[reg],4);
                d.error=xmm_write(&d,o,lane,4,0);
            }else{
                d.error=xmm_read(&d,o,lane,4);
                if(!d.error){
                    memcpy(m->xmm[reg],lane,4);
                    if(o.reg<0)memset(m->xmm[reg]+4,0,12);
                }
            }
            if(d.error)return d.error;
            m->ip=d.cur;
            return CW_OK;
        }
        if(d.prefix==0xf3 && second!=0x6f && second!=0x7f && second!=0x7e && second!=0xe6)return CW_OPCODE;
        if(cli && d.prefix==0xf2 && second==0x70){ /* PSHUFLW */
            unsigned char lanes[16];
            unsigned i;
            o=operand(&d,&reg,&group,8);
            a=fetch(&d,1);
            if(d.error)return d.error;
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,lanes,16);
            if(!d.error){
                for(i=0;i<4;i++)memcpy(m->xmm[reg]+i*2,lanes+2*((a>>(2*i))&3),2);
                memcpy(m->xmm[reg]+8,lanes+8,8);
            }
        }
        else if(cli && (!d.prefix || d.prefix==0x66) && second==0xc6){ /* SHUFPS / SHUFPD */
            unsigned char src[16],out[16];
            unsigned i;
            o=operand(&d,&reg,&group,8);
            a=fetch(&d,1);
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,src,16);
            if(!d.error){
                if(d.prefix){
                    memcpy(out,m->xmm[reg]+8*(a&1),8);
                    memcpy(out+8,src+8*((a>>1)&1),8);
                }else for(i=0;i<4;i++)memcpy(out+4*i,(i<2?m->xmm[reg]:src)+4*((a>>(2*i))&3),4);
                memcpy(m->xmm[reg],out,16);
            }
        }
        else if(cli && d.prefix==0x66 && second==0xc4){ /* PINSRW */
            o=operand(&d,&reg,&group,2);
            a=fetch(&d,1)&7;
            b=get(&d,o,2);
            if(d.error)return d.error;
            xmm_put(m->xmm[reg]+2*a,2,b);
        }
        else if(cli && d.prefix==0x66 && second==0xc5){ /* PEXTRW */
            o=operand(&d,&reg,&group,8);
            if(o.reg<0)return CW_OPCODE;
            a=fetch(&d,1)&7;
            put(&d,regop(&d,reg,4),4,xmm_low(m->xmm[o.reg]+2*a,2));
        }
        else if(cli && d.prefix==0x66 && second>=0x71 && second<=0x73){
            unsigned i,width=2U<<(second-0x71);
            o=operand(&d,&reg,&group,8);
            if(o.reg<0)return CW_OPCODE;
            a=fetch(&d,1);
            if(d.error)return d.error;
            if(second==0x73 && (group==3 || group==7)){ /* PSRLDQ / PSLLDQ */
                unsigned char *p=m->xmm[o.reg];
                unsigned shift=a>16?16:(unsigned)a;
                if(shift<16)memmove(p+(group==7?shift:0),p+(group==3?shift:0),16-shift);
                memset(p+(group==3?16-shift:0),0,shift);
            }else if(group!=2 && group!=6)return CW_OPCODE;
            else for(i=0;i<16;i+=width){
                b=xmm_low(m->xmm[o.reg]+i,width);
                v=a>=width*8?0:(group==2?b>>a:b<<a);
                xmm_put(m->xmm[o.reg]+i,width,v);
            }
        }
        else if(cli && d.prefix==0x66 && (second==0xd3 || second==0xf3)){
            unsigned char src[16];
            unsigned i;
            o=operand(&d,&reg,&group,8);
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,src,16);
            if(d.error)return d.error;
            a=xmm_low(src,8);
            for(i=0;i<16;i+=8){
                b=xmm_low(m->xmm[reg]+i,8);
                xmm_put(m->xmm[reg]+i,8,a>=64?0:second==0xd3?b>>a:b<<a);
            }
        }
        else if(cli && (!d.prefix || d.prefix==0x66) && (second==0x14 || second==0x15)){
            o=operand(&d,&reg,&group,8);
            d.error=packed_integer(&d,d.prefix?(second==0x14?0x6c:0x6d):(second==0x14?0x62:0x6a),reg,o);
        }
        else if(cli && d.prefix==0x66 && (second==0x5c || second==0x58)){
            unsigned char src[16],out[16];
            unsigned i;
            o=operand(&d,&reg,&group,8);
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,src,16);
            if(d.error)return d.error;
            if((m->mxcsr&0xffc0U)!=0x1f80)return CW_OPCODE;
            for(i=0;i<16;i+=8){
                a=xmm_low(m->xmm[reg]+i,8);b=xmm_low(src+i,8);
                if((a&FP_EXP)==FP_EXP || (b&FP_EXP)==FP_EXP)return CW_OPCODE;
                v=double_bits(second==0x58?double_value(a)+double_value(b):double_value(a)-double_value(b));
                if((v&FP_EXP)==FP_EXP)return CW_OPCODE;
                xmm_put(out+i,8,v);
            }
            memcpy(m->xmm[reg],out,16);
        }
        else if(cli && d.prefix==0x66 && (second==0xd4 || (second>=0xf8 && second<=0xfe))){
            unsigned char src[16];
            unsigned width=second==0xd4?8:1U<<(second&3),i;
            o=operand(&d,&reg,&group,8);
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,src,16);
            if(!d.error)for(i=0;i<16;i+=width){
                a=xmm_low(m->xmm[reg]+i,width);b=xmm_low(src+i,width);
                xmm_put(m->xmm[reg]+i,width,second>=0xf8 && second<=0xfb?a-b:a+b);
            }
        }
        else if(cli && d.prefix==0x66 && (second==0x67 || second==0xf6)){
            unsigned char src[16],out[16];
            unsigned i,j;
            o=operand(&d,&reg,&group,8);
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,src,16);
            if(d.error)return d.error;
            if(second==0x67){ /* PACKUSWB, signed words to unsigned bytes */
                for(i=0;i<16;i++){
                    a=xmm_low((i<8?m->xmm[reg]:src)+2*(i%8),2);
                    out[i]=(unsigned char)((a&0x8000)?0:a>255?255:a);
                }
            }else{ /* PSADBW, two independent sums of byte differences */
                for(i=0;i<16;i+=8){
                    for(j=i,v=0;j<i+8;j++){
                        a=m->xmm[reg][j];b=src[j];
                        v+=a>b?a-b:b-a;
                    }
                    xmm_put(out+i,8,v);
                }
            }
            memcpy(m->xmm[reg],out,16);
        }
        else if(cli && d.prefix==0x66 && second==0xd7){ /* PMOVMSKB */
            unsigned i;
            o=operand(&d,&reg,&group,8);
            if(o.reg<0)return CW_OPCODE;
            for(i=0,v=0;i<16;i++)v|=(uint64_t)(m->xmm[o.reg][i]>>7)<<i;
            put(&d,regop(&d,reg,4),4,v);
        }
        else if(windows_bootstrap && d.prefix==0xf2 && second==0x12){
            /* MOVDDUP xmm, xmm/m64. Read only the low lane before changing either. */
            unsigned char lane[8];
            o=operand(&d,&reg,&group,8);
            d.error=xmm_read(&d,o,lane,8);
            if(!d.error){
                memcpy(m->xmm[reg],lane,8);
                memcpy(m->xmm[reg]+8,lane,8);
            }
        }
        else if(d.prefix==0xf2){
            if(second!=0x10 && second!=0x11 && second!=0x2a && second!=0x2c &&
               second!=0x58 && second!=0x59 && second!=0x5c && second!=0x5d &&
               second!=0x5e && second!=0x5f)return CW_OPCODE;
            o=operand(&d,&reg,&group,8);
            d.error=scalar_double(&d,second,reg,o,n);
        }
        else if(second==0x38 && d.prefix==0x66){
            unsigned char source[16];
            unsigned int third=(unsigned int)fetch(&d,1),i,any_and=0,any_andnot=0;
            if(third!=0x17 && third!=0x31)return CW_OPCODE;
            o=operand(&d,&reg,&group,third==0x31?4:16);
            if(third==0x17 && o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,source,third==0x31?4:16);
            if(!d.error && third==0x31){ /* PMOVZXBD */
                for(i=0;i<4;i++)xmm_put(m->xmm[reg]+i*4,4,source[i]);
            }else if(!d.error){
                for(i=0;i<16;i++){
                    any_and|=m->xmm[reg][i]&source[i];
                    any_andnot|=(unsigned char)~m->xmm[reg][i]&source[i];
                }
                m->flags=(m->flags&~UINT64_C(0x8d5))|(any_and?0:ZF)|(any_andnot?0:CF);
            }
        }
        else if((second==0xe6 && (d.prefix==0x66 || d.prefix==0xf3)) ||
                (second==0xc2 && d.prefix==0x66)){
            o=operand(&d,&reg,&group,8);
            d.error=packed_double(&d,second,reg,o);
        }
        else if(d.prefix==0x66 && (second==0x2e || second==0x2f)){
            o=operand(&d,&reg,&group,8);
            d.error=scalar_double(&d,second,reg,o,n);
        }
        else if(d.prefix==0xf3 && second==0x7e){
            unsigned char data[8];
            o=operand(&d,&reg,&group,8);
            d.error=xmm_read(&d,o,data,8);
            if(!d.error){memcpy(m->xmm[reg],data,8);memset(m->xmm[reg]+8,0,8);}
        }
        else if((!d.prefix || d.prefix==0x66) && (second==0x12 || second==0x13 || second==0x16 || second==0x17)){
            unsigned char data[8];
            o=operand(&d,&reg,&group,8);
            if(second==0x13 || second==0x17){
                if(o.reg>=0)return CW_OPCODE;
                d.error=xmm_write(&d,o,m->xmm[reg]+(second==0x17?8:0),8,0);
            }else {
                if(o.reg>=0 && d.prefix)return CW_OPCODE;
                if(o.reg>=0)memcpy(data,m->xmm[o.reg]+(second==0x12?8:0),8);
                else d.error=xmm_read(&d,o,data,8);
                if(!d.error)memcpy(m->xmm[reg]+(second==0x16?8:0),data,8);
            }
        }
        else if(((!d.prefix || d.prefix==0x66) && second>=0x54 && second<=0x57) ||
                (d.prefix==0x66 && ((second>=0x60 && second<=0x62) ||
                 ((second>=0x68 && second<=0x6a) || (second>=0x6c && second<=0x6e)) || second==0x70 ||
                 (second>=0x74 && second<=0x76) || second==0x7e ||
                 second==0xd6 || second==0xdb || second==0xdf || second==0xeb || second==0xef))){
            o=operand(&d,&reg,&group,8);
            d.error=packed_integer(&d,second,reg,o);
        }
        else if(d.prefix==0x66 && (second==0x6f || second==0x7f)){
            o=operand(&d,&reg,&group,8);
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            if(!d.error)vector(&d,o,reg,second==0x7f);
        }
        else if(second>=0x80 && second<=0x8f){if(d.prefix || d.rex)return CW_OPCODE;b=(uint64_t)(int64_t)(int32_t)fetch(&d,4);if(condition(m,second&15)){jump=1;target=d.cur+b;}}
        else if(second==0xa3 || second==0xab || second==0xb3 || second==0xbb || second==0xba){
            unsigned int operation;
            o=operand(&d,&reg,&group,n);
            if(second==0xba){
                if(group<4)return CW_OPCODE;
                operation=group-4;
                b=fetch(&d,1);
            }else{
                operation=(second-0xa3)/8;
                b=m->r[reg]&mask(n);
                if(o.reg<0){
                    int64_t index=(int64_t)sign_extend(b,n);
                    int64_t width=(int64_t)n*8;
                    int64_t words=index/width-(index%width<0);
                    o.at+=(uint64_t)words*n;
                }
            }
            if(d.error)return d.error;
            if(d.locked && (!operation || o.reg>=0))return CW_OPCODE;
            if(operation && o.reg<0 && !writable(&d,address(&d,o),n))return CW_MEMORY;
            a=get(&d,o,n);
            if(d.error)return d.error;
            b=UINT64_C(1)<<(b&(n*8-1));
            m->flags=(m->flags&~(uint64_t)CF)|((a&b)?CF:0);
            if(operation)put(&d,o,n,operation==1?a|b:operation==2?a&~b:a^b);
        }
        else if(cli && (second==0xa4 || second==0xa5 || second==0xac || second==0xad)){
            unsigned bits=n*8,count;
            o=operand(&d,&reg,&group,n);
            count=(unsigned)((second&1)?m->r[1]:fetch(&d,1))&(n==8?63:31);
            if(d.error)return d.error;
            if(count>bits)return CW_OPCODE;
            a=get(&d,o,n);b=get(&d,regop(&d,reg,n),n);
            if(d.error)return d.error;
            if(count){
                m->flags&=~(uint64_t)CF;
                if(second&8){
                    v=((a>>count)|(b<<(bits-count)))&mask(n);
                    m->flags|=(a>>(count-1))&1;
                }else{
                    v=((a<<count)|(b>>(bits-count)))&mask(n);
                    m->flags|=(a>>(bits-count))&1;
                }
                if(count==1)m->flags=(m->flags&~(uint64_t)OF)|(((v^a)>>(bits-1))?OF:0);
                result_flags(&d,v,n);
                put(&d,o,n,v);
            }
        }
        else if(cli && (second==0xc0 || second==0xc1)){ /* XADD */
            if(second==0xc0)n=1;
            o=operand(&d,&reg,&group,n);
            if(d.error)return d.error;
            if(d.locked && o.reg>=0)return CW_OPCODE;
            if(o.reg<0 && !writable(&d,address(&d,o),n))return CW_MEMORY;
            q=regop(&d,reg,n);
            a=get(&d,o,n);b=get(&d,q,n);
            if(d.error)return d.error;
            v=alu(&d,0,a,b,n);
            put(&d,q,n,a);put(&d,o,n,v);
        }
        else if(second==0xb0 || second==0xb1){
            if(second==0xb0)n=1;
            o=operand(&d,&reg,&group,n);
            if(d.locked && o.reg>=0)return CW_OPCODE;
            if(o.reg<0 && !writable(&d,address(&d,o),n))return CW_MEMORY;
            a=get(&d,regop(&d,0,n),n);b=get(&d,o,n);
            if(d.error)return d.error;
            (void)alu(&d,7,a,b,n);
            if(a==b)put(&d,o,n,get(&d,regop(&d,reg,n),n));
            else put(&d,regop(&d,0,n),n,b);
        }
        else if(second==0xaf){uint64_t high;o=operand(&d,&reg,&group,n);product(get(&d,regop(&d,reg,n),n),get(&d,o,n),n,1,&v,&high);multiply_flags(&d,v,high,n,1);put(&d,regop(&d,reg,n),n,v);}
        else if(second==0xbe || second==0xbf){unsigned int small=second==0xbe?1:2;o=operand(&d,&reg,&group,small);put(&d,regop(&d,reg,n),n,sign_extend(get(&d,o,small),small));}
        else if(second==0xb6 || second==0xb7){unsigned int small=second==0xb6?1:2;o=operand(&d,&reg,&group,small);put(&d,regop(&d,reg,n),n,get(&d,o,small));}
        else if(second==0xae && !d.prefix && !d.rex){
            /* Guest execution is single-threaded and memory accesses are ordered. */
            v=fetch(&d,1);
            if(cli && v<0xc0){
                d.cur--;
                o=operand(&d,&reg,&group,4);
                if(d.error)return d.error;
                if(group==3)put(&d,o,4,m->mxcsr); /* STMXCSR */
                else if(group==2){ /* LDMXCSR, default masked controls only. */
                    v=get(&d,o,4);
                    if(d.error)return d.error;
                    if((v&~UINT64_C(63))!=0x1f80)return CW_OPCODE;
                    m->mxcsr=(uint32_t)v;
                }else return CW_OPCODE;
            }else if(v!=0xf0 && !(cli && v==0xe8))return CW_OPCODE; /* MFENCE, CLI LFENCE */
        }
        else if(second>=0xc8 && second<=0xcf && !d.prefix){ /* BSWAP */
            unsigned int i;
            reg=(second&7)+((d.rex&1)?8:0);
            a=m->r[reg];
            v=0;
            for(i=0;i<n;i++)v=(v<<8)|((a>>(8*i))&255);
            put(&d,regop(&d,reg,n),n,v);
        }
        else if(d.prefix==0x66 && (second==0x66 || (cli && (second==0x64 || second==0x65)))){
            /* PCMPGTB/W/D. Flip the sign bit for unsigned lane comparisons. */
            unsigned char source[16];
            unsigned int i,width=1U<<(second-0x64);
            uint64_t sign=UINT64_C(1)<<(8*width-1);
            o=operand(&d,&reg,&group,8);
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,source,16);
            if(!d.error)for(i=0;i<16;i+=width){
                a=xmm_low(m->xmm[reg]+i,width)^sign;
                b=xmm_low(source+i,width)^sign;
                memset(m->xmm[reg]+i,a>b?255:0,width);
            }
        }
        else if(second==0x72 && d.prefix==0x66){ /* PSLLD xmm, imm8 */
            unsigned int i,shift;
            o=operand(&d,&reg,&group,8);
            if(o.reg<0 || group!=6)return CW_OPCODE;
            shift=(unsigned int)fetch(&d,1);
            if(!d.error)for(i=0;i<16;i+=4){
                uint32_t word=(uint32_t)xmm_low(m->xmm[o.reg]+i,4);
                xmm_put(m->xmm[o.reg]+i,4,shift<32?word<<shift:0);
            }
        }
        else if(second==0x3a && d.prefix==0x66){
            unsigned int lane,width=(d.rex&8)?8:4;
            unsigned int third=(unsigned int)fetch(&d,1);
            if(third==0x0e){ /* PBLENDW */
                unsigned char source[16];
                unsigned int i;
                o=operand(&d,&reg,&group,8);
                lane=(unsigned int)fetch(&d,1);
                if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
                if(!d.error)d.error=xmm_read(&d,o,source,16);
                if(!d.error)for(i=0;i<8;i++){
                    if(lane&(1U<<i))memcpy(m->xmm[reg]+2*i,source+2*i,2);
                }
            }else{
            if(third==0x20)width=1; /* PINSRB */
            else if(third!=0x22)return CW_OPCODE; /* PINSRD/PINSRQ */
            o=operand(&d,&reg,&group,width==1?4:width);
            lane=(unsigned int)fetch(&d,1)&(16/width-1);
            v=get(&d,o,width);
            if(!d.error)xmm_put(m->xmm[reg]+lane*width,width,v);
            }
        }
        else if(second==0xfe && d.prefix==0x66){ /* PADDD */
            unsigned char source[16];
            unsigned int i;
            o=operand(&d,&reg,&group,8);
            if(o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            d.error=xmm_read(&d,o,source,16);
            if(!d.error)for(i=0;i<16;i+=4)
                xmm_put(m->xmm[reg]+i,4,xmm_low(m->xmm[reg]+i,4)+xmm_low(source+i,4));
        }
        else if(second==0x50 && (!d.prefix || d.prefix==0x66)){
            unsigned int stride=d.prefix==0x66?8:4;
            unsigned int i;
            o=operand(&d,&reg,&group,8);
            if(o.reg<0)return CW_OPCODE;
            v=0;
            for(i=0;i<16/stride;i++)v|=(uint64_t)(m->xmm[o.reg][(i+1)*stride-1]>>7)<<i;
            put(&d,regop(&d,reg,4),4,v);
        }
        else if(second>=0x90 && second<=0x9f){o=operand(&d,&reg,&group,1);put(&d,o,1,(uint64_t)condition(m,second&15));}
        else if(second>=0x40 && second<=0x4f){o=operand(&d,&reg,&group,n);v=get(&d,o,n);if(condition(m,second&15))put(&d,regop(&d,reg,n),n,v);}
        else if((second==0x10 || second==0x11 || second==0x28 || second==0x29) && (!d.prefix || d.prefix==0x66)) {
            o=operand(&d,&reg,&group,8);
            if((second==0x28 || second==0x29) && o.reg<0 && (address(&d,o)&15))return CW_MEMORY;
            if(!d.error)vector(&d,o,reg,second==0x11 || second==0x29);
        }
        else if((second==0x6f || second==0x7f) && d.prefix==0xf3){o=operand(&d,&reg,&group,8);if(!d.error)vector(&d,o,reg,second==0x7f);}
        else if(second==0x1f){o=operand(&d,&reg,&group,n);if(group)return CW_OPCODE;}
        else return CW_OPCODE; /* SYSCALL/SYSENTER, privileged and unknown opcodes fail closed. */
    }
    else return CW_OPCODE;
    if(d.error)return d.error;
    m->ip=jump?target:d.cur;return CW_OK;
}
int cw_cpu_step(CwMachine *m) {
    return tick(m,0,NULL,NULL);
}

int cw_cpu_paged(CwMachine *m,CwPageIO *pages) {
    if(!m || !pages || !pages->transfer)return CW_HEADER;
    return tick(m,1,pages,NULL);
}

/* For ordinary application code the first executable section is the
 * common case. Prove the complete span against the live plan. Let cw_memory
 * handle all other layouts, including starts near a section boundary. */
#ifndef RYZ_K5_SCALAR
static const unsigned char *code_span(CwMachine *m) {
    CwSection *s=m->plan.sections;
    uint64_t off=m->ip-m->plan.base;
    if(m->image && m->stack && m->ip>=m->plan.base && m->ip<m->stack_base &&
       m->plan.image_bytes>=K5Window && off<=m->plan.image_bytes-K5Window &&
       m->plan.count && (s->permissions&CW_X) && s->size>=K5Window &&
       off>=s->rva && off-s->rva<=s->size-K5Window)
        return m->image+(size_t)off;
    return cw_memory(m,m->ip,K5Window,CW_X);
}
#endif

static int batch(CwMachine *m,int windows_bootstrap,CwPageIO *pages,unsigned *count) {
    const unsigned char *code=NULL;
    m->last_guest_ip=m->ip;
#ifndef RYZ_K5_SCALAR
    if(*count>1 && m->ip<CW_THUNK_BASE){
        unsigned char copy[K5Window];
        unsigned span=0,done;
        if(pages){
            if(pages->code_window)
                span=pages->code_window(pages->context,m->ip,copy,sizeof copy);
        }else{
            code=code_span(m);
            if(code)span=K5Window;
        }
        if(span>CW_THUNK_BASE-m->ip)span=(unsigned)(CW_THUNK_BASE-m->ip);
        if(span && span<=K5Window){
            done=k5execute(m,pages?copy:code,span,*count,&m->last_guest_ip);
            if(done){
                *count=done;
                return CW_OK;
            }
        }
    }
#endif
    *count=1;
    return tick(m,windows_bootstrap,pages,code);
}

int cw_cpu_batch(CwMachine *m,CwPageIO *pages,unsigned *count) {
    if(!m || !count || !*count || (pages && !pages->transfer))return CW_HEADER;
    return batch(m,pages!=NULL,pages,count);
}

/* Stop only between complete instructions or API calls. The caller owns
   the terminal status and cleanup, including when the deadline is reached. */
static int run_until(CwMachine *m,uint32_t deadline) {
    int status;
    while(m->instructions<deadline){
        /* Core K5 can group instructions up to this slice boundary. */
        unsigned n=deadline-m->instructions;
        m->instructions++;
        if(m->ip>=CW_THUNK_BASE)status=cw_api_dispatch(m);
        else{
            status=batch(m,1,NULL,&n);
            m->instructions+=n-1;
        }
        if(status || m->exited)return status;
    }
    return CW_OK;
}

/* Read-ahead is still available to the guest. Large-record jobs earn
   another slice only from input consumed during the current slice.
   Output and prior excess input cannot sustain an idle or printing loop. */
static uint32_t transferred(const CwStdin *in) {
    uint32_t consumed=in->received-in->buffered+in->position;
    return in->pool.large_records?consumed:consumed+in->sent;
}

static int run_bounded(CwMachine *m,uint32_t budget,uint32_t slices,const CwStdin *in) {
    uint32_t deadline=budget,previous=0,current;
    int status=CW_BUDGET;
    if(!m || !m->image || !m->stack)return CW_HEADER;
    if(m->status)return m->status;
    if(m->exited)return CW_OK;
    if(budget && budget<=CW_STEP_LIMIT(m->plan.profile_flags)){
        for(;;){
            status=run_until(m,deadline);
            if(status || m->exited)break;
            status=CW_BUDGET;
            if(!in || !--slices || in->fault)break;
            current=transferred(in);
            if(current<previous+(in->pool.large_records?CW_RECORD_PROGRESS:CW_SLICE_IO))break;
            /* The maximum deadline is 12 * 16777216, within uint32_t. */
            previous=current;
            deadline+=budget;
        }
    }
    cw_files_close_all(m);
    return m->status=status;
}

int cw_run(CwMachine *m,uint32_t budget) {
    return run_bounded(m,budget,1,NULL);
}

int cw_run_slices(CwMachine *m,uint32_t budget,uint32_t slices) {
    CwServices *s;
    CwStdin *in;
    if(!m || !slices || cw_present ||
       !(s=m->services) || s->bound_machine!=m ||
       (s->files && !cw_inputs_attached(m)) || m->instructions ||
       m->status || m->exited || !(in=s->standard_input) || !in->stream_limit ||
       in->received || in->sent || in->lines_left || in->fault)return CW_API;
    if(in->pool.large_records){
        if(slices>CW_RECORD_SLICES || m->plan.profile_flags!=CW_PROFILE_TRACE ||
           !in->pool.limit || in->pool.limit!=cw_record_pool_bytes(in->stream_limit))return CW_API;
    }else if(slices>CW_MAX_SLICES)return CW_API;
    return run_bounded(m,budget,slices,in);
}

const char *cw_status_name(int status) {
    static const char *const names[]={"ok","bad-header","unsupported-image","bounds","unsafe-mapping","bad-relocation","memory-fault","unsupported-opcode","instruction-budget","abi-violation","api-policy","integer-divide-error","crt-contract","unimplemented-export"};
    return status>=0 && (unsigned int)status<sizeof(names)/sizeof(names[0])?names[status]:"unknown";
}
