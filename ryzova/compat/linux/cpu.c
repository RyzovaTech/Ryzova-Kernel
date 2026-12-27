/* SPDX-License-Identifier: GPL-3.0-only */
/* Bounded integer AMD64 interpreter. Unsupported encodings fail closed. */
#include "process.h"
int (*ryz_x11_call)(RyzCpu *);
int (*ryz_linux_present)(const unsigned char *,unsigned int);
#define CF 1U
#define PF 4U
#define AF 16U
#define ZF 64U
#define SF 128U
#define OF 2048U
typedef RyzCpu Cpu;
#define CPU_LIMIT(c) ((c)->result->instruction_limit ? (c)->result->instruction_limit : RYZ_PROCESS_STEPS)
typedef struct Operand {
    int reg, high, rip;
    uint64_t address;
} Operand;
/* 6c emits a call for the width mask in the instruction loop. */
#define mask(width) ((width)==8 ? UINT64_MAX : (UINT64_C(1)<<((width)*8))-1)
/* A read-only operand may borrow its owner's page for this instruction.
 * No pointer is retained across a guest store, syscall or scheduling point. */
static const unsigned char *read_operand(Cpu *c,uint64_t at,unsigned int size,unsigned int flags)
{
    RyzLinuxMemory *m=c->m;
    uint64_t off=at-m->base;
    if(m->vm && off<m->size && size<=RYZ_PAGE-(off%RYZ_PAGE)){
        size_t page=(size_t)(off/RYZ_PAGE);
        unsigned int tag=m->vm->state[page];
        if(tag>RYZ_READY && (m->vm->pages[page]&(RYZ_MAP|flags))==(RYZ_MAP|flags))
            return m->vm->peer[tag-RYZ_READY-1]->cow_bytes+(size_t)off;
    }
    if(!ryz_memory_access(m,at,size,flags))return NULL;
    return m->bytes+(size_t)off;
}
static uint64_t load(Cpu *c,uint64_t at,unsigned int size,unsigned int flags)
{
    uint64_t v=0;
    unsigned int i;
    const unsigned char *b=read_operand(c,at,size,flags);
    if(!b){
        unsigned char buf[8];
        if(!c->m->pager || size>8 || !c->m->transfer(c->m->pager,at,buf,size,flags)){
            c->fault=1;
            return 0;
        }
        for(i=0;i<size;i++)v|=(uint64_t)buf[i]<<(8*i);
        return v;
    }
    /* Decode common widths without a per-byte loop or unaligned casts. */
    if(size==1 || size==2 || size==4 || size==8){
        if(size==1)return b[0];
        v=b[0]|((uint64_t)b[1]<<8);
        if(size==2)return v;
        v|=((uint64_t)b[2]<<16)|((uint64_t)b[3]<<24);
        if(size==4)return v;
        return v|((uint64_t)b[4]<<32)|((uint64_t)b[5]<<40)|
               ((uint64_t)b[6]<<48)|((uint64_t)b[7]<<56);
    }
    for(i=0;i<size;i++) v|=(uint64_t)b[i]<<(i*8);
    return v;
}
static void store(Cpu *c,uint64_t at,unsigned int size,uint64_t v)
{
    unsigned int i;
    if(c->fault)return;
    if(!ryz_memory_access(c->m,at,size,RYZ_WRITE|256U)){
        unsigned char buf[8];
        if(!c->m->pager || size>8){c->fault=1;return;}
        for(i=0;i<size;i++)buf[i]=(unsigned char)(v>>(8*i));
        if(!c->m->transfer(c->m->pager,at,buf,size,RYZ_WRITE))c->fault=1;
        return;
    }
    if(size==1 || size==2 || size==4 || size==8){
        unsigned char *b=c->m->bytes+(size_t)(at-c->m->base);
        b[0]=(unsigned char)(v>>0);
        if(size==1)return;
        b[1]=(unsigned char)(v>>8);
        if(size==2)return;
        b[2]=(unsigned char)(v>>16);
        b[3]=(unsigned char)(v>>24);
        if(size==4)return;
        b[4]=(unsigned char)(v>>32);
        b[5]=(unsigned char)(v>>40);
        b[6]=(unsigned char)(v>>48);
        b[7]=(unsigned char)(v>>56);
        return;
    }
    for(i=0;i<size;i++) c->m->bytes[(size_t)(at-c->m->base)+i]=(unsigned char)(v>>(i*8));
}
static uint64_t fetch(Cpu *c,unsigned int n)
{
    uint64_t v,off=c->cur-c->m->base;
    /* step established a readable executable window for this instruction.
     * File-backed and cross-page fetches still use the full access path. */
    if(c->cur<=c->code_end && n<=c->code_end-c->cur &&
       (n==1 || n==2 || n==4 || n==8)){
        unsigned char *p=c->m->bytes+(size_t)off;
        v=p[0];
        if(n>=2)v|=(uint64_t)p[1]<<8;
        if(n>=4)v|=(uint64_t)p[2]<<16|(uint64_t)p[3]<<24;
        if(n==8)v|=(uint64_t)p[4]<<32|(uint64_t)p[5]<<40|
                   (uint64_t)p[6]<<48|(uint64_t)p[7]<<56;
    }else
        v=load(c,c->cur,n,RYZ_EXEC);
    c->cur+=n;
    if(c->cur-c->ip>15) c->fault=1;
    return v;
}
/* Only a live, single-page, executable span can take this byte path.
 * code_end is recomputed before every instruction and capped at ip+15. */
#define NEXT_BYTE(c) ((c)->cur<(c)->code_end ? (unsigned int)(c)->m->bytes[(size_t)((c)->cur++-(c)->m->base)] : (unsigned int)fetch(c,1))
static Operand regop(Cpu *c,unsigned int index,unsigned int size)
{
    Operand o;
    o.high=o.rip=0;o.address=0; o.reg=(int)index;
    if(size==1 && !c->rex_present && index>=4 && index<8){ o.reg-=4; o.high=1; }
    return o;
}
static Operand decode(Cpu *c,unsigned int *reg,unsigned int *group,unsigned int size)
{
    unsigned int b=NEXT_BYTE(c), mod=b>>6, rm=b&7, sib, base, index, scale;
    Operand o;
    *group=(b>>3)&7;
    *reg=*group+((c->rex&4)?8:0);
    o.high=o.rip=0;
    o.address=0;
    if(mod==3){
        /* Build the register operand directly in the decode result. */
        o.reg=(int)(rm+((c->rex&1)?8:0));
        if(size==1 && !c->rex_present && o.reg>=4 && o.reg<8){
            o.reg-=4;
            o.high=1;
        }
        return o;
    }
    o.reg=-1;
    if(rm==4){
        sib=NEXT_BYTE(c); base=sib&7; index=(sib>>3)&7; scale=sib>>6;
        if(index!=4 || (c->rex&2)) o.address=c->r[index+((c->rex&2)?8:0)]<<scale;
        if(mod==0 && base==5) o.address+=(uint64_t)(int64_t)(int32_t)fetch(c,4);
        else o.address+=c->r[base+((c->rex&1)?8:0)];
    }else if(mod==0 && rm==5){ o.rip=1; o.address=(uint64_t)(int64_t)(int32_t)fetch(c,4); }
    else o.address=c->r[rm+((c->rex&1)?8:0)];
    if(mod==1) o.address+=(uint64_t)(int64_t)(int8_t)NEXT_BYTE(c);
    if(mod==2) o.address+=(uint64_t)(int64_t)(int32_t)fetch(c,4);
    return o;
}
static uint64_t address(Cpu *c,Operand o){ return o.address+(o.rip?c->cur:0); }
static uint64_t get(Cpu *c,Operand o,unsigned int size)
{
    if(o.reg>=0) return (c->r[o.reg]>>(o.high?8:0))&mask(size);
    return load(c,address(c,o)+c->segment,size,RYZ_READ);
}
static void put(Cpu *c,Operand o,unsigned int size,uint64_t v)
{
    uint64_t bits=mask(size);
    unsigned int shift=o.high?8:0;
    if(c->fault)return;
    if(o.reg<0) store(c,address(c,o)+c->segment,size,v);
    else if(size==4 || size==8) c->r[o.reg]=v&bits;
    else c->r[o.reg]=(c->r[o.reg]&~(bits<<shift))|((v&bits)<<shift);
}
static void vector_move(Cpu *c,Operand operand,unsigned int reg,int to_operand)
{
    unsigned char temporary[16];
    uint64_t at;
    unsigned int i;
    if(c->fault)return;
    if(to_operand){
        for(i=0;i<16;i++)temporary[i]=c->xmm[reg][i];
        if(operand.reg>=0){for(i=0;i<16;i++)c->xmm[operand.reg][i]=temporary[i];}
        else{
            at=address(c,operand)+c->segment;
            if(c->m->pager){
                if(!c->m->transfer(c->m->pager,at,temporary,16,RYZ_WRITE))c->fault=1;
                return;
            }
            if(!ryz_memory_access(c->m,at,16,RYZ_WRITE|256U)){c->fault=1;return;}
            memcpy(c->m->bytes+(size_t)(at-c->m->base),temporary,16);
        }
    }else{
        if(operand.reg>=0){for(i=0;i<16;i++)temporary[i]=c->xmm[operand.reg][i];}
        else{
            at=address(c,operand)+c->segment;
            if(c->m->pager){
                if(!c->m->transfer(c->m->pager,at,temporary,16,RYZ_READ)){c->fault=1;return;}
            }else{
                const unsigned char *p=read_operand(c,at,16,RYZ_READ);
                if(!p){c->fault=1;return;}
                memcpy(temporary,p,16);
            }
        }
        for(i=0;i<16;i++)c->xmm[reg][i]=temporary[i];
    }
}
static uint32_t vector_u32(const unsigned char *p)
{
    return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static int vector_read(Cpu *c,Operand o,unsigned char *data,int aligned)
{
    uint64_t at;
    if(c->fault)return 0;
    if(o.reg>=0)memcpy(data,c->xmm[o.reg],16);
    else{
        at=address(c,o)+c->segment;
        if(c->m->pager){
            if((aligned && (at&15)) || !c->m->transfer(c->m->pager,at,data,16,RYZ_READ)){c->fault=1;return 0;}
            return 1;
        }
        {
            const unsigned char *p=(aligned && (at&15))?NULL:read_operand(c,at,16,RYZ_READ);
            if(!p){c->fault=1;return 0;}
            memcpy(data,p,16);
        }
    }
    return 1;
}
static void vector_bytes(Cpu *c, Operand o, unsigned int reg, unsigned int opcode)
{
    unsigned char data[16];
    unsigned int i;
    if(!vector_read(c,o,data,opcode!=0xef && opcode!=0x57))return;
    if(opcode==0xd4 || opcode==0xfb){
        for(i=0;i<16;i+=8){
            unsigned int j;
            uint64_t a=(uint64_t)vector_u32(c->xmm[reg]+i)|((uint64_t)vector_u32(c->xmm[reg]+i+4)<<32);
            uint64_t b=(uint64_t)vector_u32(data+i)|((uint64_t)vector_u32(data+i+4)<<32);
            uint64_t result=opcode==0xd4?a+b:a-b;
            for(j=0;j<8;j++)c->xmm[reg][i+j]=(unsigned char)(result>>(8*j));
        }
    }
    else if(opcode==0xfa || opcode==0xfe){
        for(i=0;i<16;i+=4){
            uint32_t a=vector_u32(c->xmm[reg]+i),b=vector_u32(data+i);
            uint32_t result=opcode==0xfe?a+b:a-b;
            memcpy(c->xmm[reg]+i,&result,4);
        }
    }
    else if(opcode==0xf8)for(i=0;i<16;i++)c->xmm[reg][i]=(unsigned char)(c->xmm[reg][i]-data[i]);
    else if(opcode==0xde){
        for(i=0;i<16;i++)if(data[i]>c->xmm[reg][i])c->xmm[reg][i]=data[i];
    }
    else if(opcode==0xda){
        for(i=0;i<16;i++)if(data[i]<c->xmm[reg][i])c->xmm[reg][i]=data[i];
    }
    else if(opcode==0xdb)for(i=0;i<16;i++)c->xmm[reg][i]&=data[i];
    else if(opcode==0xeb)for(i=0;i<16;i++)c->xmm[reg][i]|=data[i];
    else if(opcode==0x66){
        for(i=0;i<16;i+=4){
            uint32_t a=vector_u32(c->xmm[reg]+i)^UINT32_C(0x80000000);
            uint32_t b=vector_u32(data+i)^UINT32_C(0x80000000);
            memset(c->xmm[reg]+i,a>b?255:0,4);
        }
    }
    else if(opcode==0x74 || opcode==0x76){
        unsigned int width=opcode==0x74?1:4;
        for(i=0;i<16;i+=width)
            memset(c->xmm[reg]+i,memcmp(c->xmm[reg]+i,data+i,width)==0?255:0,width);
    }
    else for(i=0;i<16;i++)c->xmm[reg][i]^=data[i];
}
static uint64_t scalar_bits(Cpu *c,Operand operand)
{
    uint64_t bits;
    if(operand.reg<0)return get(c,operand,8);
    memcpy(&bits,c->xmm[operand.reg],8);
    return bits;
}

static float scalar_single(Cpu *c,Operand operand)
{
    uint32_t bits;
    float value;
    if(operand.reg<0)bits=(uint32_t)get(c,operand,4);
    else bits=vector_u32(c->xmm[operand.reg]);
    memcpy(&value,&bits,4);
    return value;
}

static double bits_double(uint64_t bits)
{
    double value;
    memcpy(&value,&bits,8);
    return value;
}

/* Binary64 comparison without relying on the host compiler's NaN handling. */
static unsigned int scalar_compare(uint64_t a,uint64_t b)
{
    const uint64_t sign=UINT64_C(0x8000000000000000);
    const uint64_t infinity=UINT64_C(0x7ff0000000000000);
    uint64_t left=a&~sign,right=b&~sign;
    if(left>infinity || right>infinity)return CF|PF|ZF;
    if(a==b || !(left|right))return ZF;
    if((a^b)&sign)return a&sign?CF:0;
    return ((left<right)!=((a&sign)!=0))?CF:0;
}

static uint64_t scalar_arithmetic(unsigned int op,uint64_t a,uint64_t b)
{
    double left=bits_double(a),right=bits_double(b),value;
    uint64_t bits;
    switch(op){
    case 0x58:value=left+right;break;
    case 0x59:value=left*right;break;
    case 0x5c:value=left-right;break;
    default:value=left/right;break;
    }
    memcpy(&bits,&value,8);
    return bits;
}
static uint64_t resultflags(Cpu *c,uint64_t v,unsigned int size)
{
    unsigned int parity;
    v&=mask(size);
    c->flags&=~(uint64_t)(CF|PF|AF|ZF|SF|OF);
    if(v==0) c->flags|=ZF;
    if((v>>(size*8-1))&1) c->flags|=SF;
    /* XOR-fold the low byte, then look up odd parity for the nibble. */
    parity=(unsigned int)v;
    parity=(0x6996U>>((parity^(parity>>4))&15U))&1U;
    if(parity==0) c->flags|=PF;
    return v;
}
static uint64_t arithmetic(Cpu *c,unsigned int group,uint64_t a,uint64_t b,unsigned int size)
{
    uint64_t v, full, bits=mask(size), sign=UINT64_C(1)<<(size*8-1);
    int carry=0, overflow=0, adjust=0;
    uint64_t carryin=(group==2 || group==3)?((c->flags&CF)!=0):0;
    a&=bits; b&=bits;
    if(group==0 || group==2){
        full=a+b; v=(full+carryin)&bits;
        carry=size==8?(full<a || v<(full&bits)):(full+carryin)>bits;
        overflow=(~(a^b)&(a^v)&sign)!=0;
        adjust=((a^b^v)&16)!=0;
    }else if(group==5 || group==7 || group==3){
        v=(a-b-carryin)&bits; carry=a<b || (carryin && a==b);
        overflow=((a^b)&(a^v)&sign)!=0; adjust=((a^b^v)&16)!=0;
    }else if(group==1) v=a|b;
    else if(group==6) v=a^b;
    else v=a&b;
    v=resultflags(c,v,size);
    if(carry) c->flags|=CF;
    if(overflow) c->flags|=OF;
    if(adjust) c->flags|=AF;
    return v;
}
static uint64_t multiply(Cpu *c,uint64_t a,uint64_t b,unsigned int size)
{
    uint64_t bits=mask(size), sign=UINT64_C(1)<<(size*8-1), am,bm,limit,value;
    int negative;
    a&=bits;b&=bits;negative=((a^b)&sign)!=0;
    am=(a&sign)?(-a)&bits:a;bm=(b&sign)?(-b)&bits:b;
    limit=negative?sign:sign-1;
    value=(a*b)&bits;
    c->flags&=~(uint64_t)(CF|OF);
    if(bm!=0 && am>limit/bm)c->flags|=CF|OF;
    return value;
}
/* Exact unsigned 64 x 64 product, also used for x87 significands on 6c. */
static void wide_product(uint64_t a,uint64_t b,uint64_t *high,uint64_t *low)
{
    uint64_t t,w0,w1,w2;
    w0=(a&mask(4))*(b&mask(4));
    t=(a>>32)*(b&mask(4))+(w0>>32);w1=t&mask(4);w2=t>>32;
    w1+=(a&mask(4))*(b>>32);
    *high=(a>>32)*(b>>32)+w2+(w1>>32);*low=(w1<<32)|(w0&mask(4));
}

#include "x87.h"

/* SQRTSD with default MXCSR. Extract two bits at a time from a 106-bit
 * radicand. After the last digit, round up iff remainder > floor(root). */
static uint64_t scalar_sqrt(uint64_t bits)
{
    XReal v=fp_binary(bits,8);
    uint64_t m,r=0,root=0,trial;
    int i;
    if(!v.sig)return bits;
    if(v.exp==FP_SPECIAL && v.sig!=FP_ONE)return bits|(UINT64_C(1)<<51);
    if(v.neg)return UINT64_C(0xfff8000000000000);
    if(v.exp==FP_SPECIAL)return bits;
    m=v.sig>>11;
    if(v.exp%2){m<<=1;v.exp--;}
    for(i=52;i>=0;i--){
        r<<=2;
        if(i>=26)r|=(m>>(2*(i-26)))&3;
        trial=(root<<2)+1;root<<=1;
        if(r>=trial){r-=trial;root|=1;}
    }
    if(r>root)root++;
    return ((uint64_t)(v.exp/2+1022)<<52)+root;
}

static void multiply_pair(Cpu *c,uint64_t b,unsigned int size,int is_signed)
{
    uint64_t bits=mask(size),a=c->r[0]&bits,low,high,t,sign=UINT64_C(1)<<(size*8-1);
    b&=bits;
    if(size<8){t=a*b;low=t&bits;high=(t>>(size*8))&bits;}
    else wide_product(a,b,&high,&low);
    if(is_signed){if(a&sign)high=(high-b)&bits;if(b&sign)high=(high-a)&bits;}
    c->flags&=~(uint64_t)(CF|OF);
    if(is_signed?(high!=((low&sign)?bits:0)):(high!=0))c->flags|=CF|OF;
    if(size==1)put(c,regop(c,0,2),2,low|(high<<8));
    else{put(c,regop(c,0,size),size,low);put(c,regop(c,2,size),size,high);}
}
static int divide(Cpu *c, uint64_t divisor, unsigned int size, int is_signed)
{
    unsigned int n=size*8, i;
    uint64_t bits=mask(size), sign=UINT64_C(1)<<(n-1), low,high,q=0,r,bit;
    int negative=0, dnegative=0;
    low=c->r[0]&bits; high=size==1?(c->r[0]>>8)&255:c->r[2]&bits;
    divisor&=bits;
    if(divisor==0)return 0;
    if(is_signed){
        negative=(high&sign)!=0; dnegative=(divisor&sign)!=0;
        if(negative){ low=(-low)&bits;high=(~high+(low==0))&bits; }
        if(dnegative)divisor=(-divisor)&bits;
    }
    if(high>=divisor)return 0;
    r=high;
    for(i=n;i>0;i--){
        bit=r>>(n-1);r=((r<<1)|((low>>(i-1))&1))&bits;
        if(bit || r>=divisor){r=(r-divisor)&bits;q|=UINT64_C(1)<<(i-1);}
    }
    if(is_signed){
        if(q>((negative!=dnegative)?sign:sign-1))return 0;
        if(negative!=dnegative)q=(-q)&bits;
        if(negative)r=(-r)&bits;
    }
    put(c,regop(c,0,size),size,q);
    if(size==1)c->r[0]=(c->r[0]&~UINT64_C(0xff00))|(r<<8);
    else put(c,regop(c,2,size),size,r);
    return 1;
}
static int condition(Cpu *c, unsigned int n)
{
    unsigned int flags = (unsigned int)c->flags;
    int value;

    /* Paired conditions differ only by inversion. Read just the flags
       required for the selected branch, SETcc or CMOVcc. */
    switch((n & 15) >> 1){
    case 0: value = (flags & OF) != 0; break;
    case 1: value = (flags & CF) != 0; break;
    case 2: value = (flags & ZF) != 0; break;
    case 3: value = (flags & (CF | ZF)) != 0; break;
    case 4: value = (flags & SF) != 0; break;
    case 5: value = (flags & PF) != 0; break;
    default:
        value = ((flags & SF) != 0) != ((flags & OF) != 0);
        if(n & 2)
            value = value || (flags & ZF);
        break;
    }
    return value ^ (n & 1);
}
static void push(Cpu *c,uint64_t v){ store(c,c->r[4]-8,8,v); if(!c->fault)c->r[4]-=8; }
static uint64_t pop(Cpu *c){ uint64_t v=load(c,c->r[4],8,RYZ_READ); if(!c->fault)c->r[4]+=8; return v; }

#define PAGED_IOV_MAX 16U
#define PAGED_OUTPUT_MAX 1048576U

/* Treat write as a single span. Stage the entire request before the first
 * output byte, even if a later transfer faults or evicts an earlier page. */
static int paged_output(Cpu *c,int64_t *answer)
{
    unsigned char bytes[RYZ_PAGE];
    uint64_t base=c->r[6],n=c->r[2],count=1,total=0,i,entry;
    if((c->r[7]!=1 && c->r[7]!=2) || !c->p->write_output)
        return RYZ_VM_SYSCALL_UNSUPPORTED;
    if(c->r[0]==20){
        count=n;
        if(count>PAGED_IOV_MAX)return RYZ_VM_SYSCALL_UNSUPPORTED;
        if(base>UINT64_MAX-count*16)return RYZ_VM_MAP_ERROR;
    }
    for(i=0;i<count;i++){
        if(c->r[0]==20){
            /* AMD64 iovec contains two little-endian 64-bit guest words. */
            entry=c->r[6]+16*i;
            base=load(c,entry,8,RYZ_READ);
            n=load(c,entry+8,8,RYZ_READ);
            if(c->fault)return RYZ_VM_MAP_ERROR;
        }
        if(!n)continue;
        if(n>RYZ_PAGE-total || c->p->output_bytes>PAGED_OUTPUT_MAX-total-n)
            return RYZ_VM_SYSCALL_UNSUPPORTED;
        if(!c->m->transfer(c->m->pager,base,bytes+(size_t)total,(size_t)n,RYZ_READ))
            return RYZ_VM_MAP_ERROR;
        total+=n;
    }
    *answer=0;
    if(total){
        *answer=c->p->write_output(c->p->write_context,(int)c->r[7],bytes,(size_t)total);
        if(*answer>(int64_t)total)return RYZ_VM_SYSCALL_UNSUPPORTED;
        if(*answer>0)c->p->output_bytes+=(uint64_t)*answer;
    }
    return RYZ_VM_OK;
}

/* The paged profile exposes no contiguous pointers to legacy syscalls. */
static int paged_call(Cpu *c)
{
    int status;
    int64_t answer=0;
    if(c->r[0]==60 || c->r[0]==231){
        c->paged_exit_group=c->r[0]==231;
        c->p->exited=1;
        c->p->exit_status=(uint8_t)c->r[7];
    }else if(c->r[0]==1 || c->r[0]==20){
        status=paged_output(c,&answer);
        if(status!=RYZ_VM_OK)return status;
    }else return RYZ_VM_SYSCALL_UNSUPPORTED;
    c->r[1]=c->cur;
    c->r[11]=c->flags;
    c->r[0]=(uint64_t)answer;
    c->result->syscall_count++;
    return RYZ_VM_OK;
}

/* Only for permission checks. Paged loads and stores still use transfer. */
static int operand_access(RyzLinuxMemory *m,uint64_t at,unsigned size,unsigned rights)
{
    if(m->pager)return m->transfer(m->pager,at,NULL,size,rights);
    return ryz_memory_access(m,at,size,rights);
}

static int guest_syscall(Cpu *c)
{
    RyzLinuxRegs r;
    uint64_t nr=c->r[0], value;
    int64_t answer;
    if(nr==158 || nr==218){
        answer=-22;
        if(nr==218){
            if(c->r[7]==0 || operand_access(c->m,c->r[7],4,RYZ_WRITE)){
                c->tid_address=c->r[7]; answer=(int64_t)c->p->ns.pid;
            }else answer=-14;
        }else if(c->r[7]==0x1002 || c->r[7]==0x1001){
            value=c->r[6];
            if(value==0 || operand_access(c->m,value,1,RYZ_READ)){
                if(c->r[7]==0x1002)c->fsbase=value;else c->gsbase=value;
                answer=0;
            }else answer=-1;
        }else if(c->r[7]==0x1003 || c->r[7]==0x1004){
            if(operand_access(c->m,c->r[6],8,RYZ_WRITE)){
                store(c,c->r[6],8,c->r[7]==0x1003?c->fsbase:c->gsbase); answer=0;
            }else answer=-14;
        }
        c->r[1]=c->cur;c->r[11]=c->flags;c->r[0]=(uint64_t)answer;
        c->result->syscall_count++;
        return RYZ_VM_OK;
    }
    if(c->m->pager){
        int state=paged_call(c);
        if(state!=RYZ_VM_SYSCALL_UNSUPPORTED || !c->p->job_call)return state;
        /* The sparse runner supplies its own closed set of process calls.
         * Never fall through to the contiguous-arena dispatcher. */
        r.rax=nr;r.rdi=c->r[7];r.rsi=c->r[6];r.rdx=c->r[2];
        r.r10=c->r[10];r.r8=c->r[8];r.r9=c->r[9];
        state=c->p->job_call(c->p->job_context,c,&r,&answer);
        if(state!=RYZ_VM_OK)return state;
        c->r[1]=c->cur;c->r[11]=c->flags;c->r[0]=(uint64_t)answer;
        c->result->syscall_count++;
        return RYZ_VM_OK;
    }
    r.rax=nr;r.rdi=c->r[7];r.rsi=c->r[6];r.rdx=c->r[2];r.r10=c->r[10];r.r8=c->r[8];r.r9=c->r[9];
    if((RYZ_EPOLL_WAIT(nr) || nr==97 || nr==160 || nr==302 || nr==109 || nr==112 || nr==121 || nr==124 || nr==7 || nr==56 || nr==202 || nr==273 || nr==274 || nr==24 || nr==60 || nr==231 || nr==15 || nr==35 || nr==36 || nr==37 || nr==38 || nr==128 || nr==230 || nr==34 || nr==57 || nr==58 || nr==59 || nr==61 || nr==62 || nr==127 || nr==130 || nr==131 || nr==200 || nr==234) && c->p->job_call){
        int state=c->p->job_call(c->p->job_context,c,&r,&answer);
        if(state==RYZ_CPU_BLOCKED)return state;
        if(state==RYZ_CPU_EXECUTED){c->result->syscall_count++;return RYZ_VM_OK;}
        if(state!=RYZ_VM_OK)return state;
        c->r[1]=c->cur;c->r[11]=c->flags;c->r[0]=(uint64_t)answer;c->result->syscall_count++;return RYZ_VM_OK;
    }
    if((nr==17 || nr==18 || nr==25 || nr==28 || nr==319 || nr==328 ||
        nr==22 || nr==293 || nr==213 || nr==233 || nr==283 || nr==284 ||
        nr==286 || nr==287 || nr==290 || nr==291) && c->p->world){
        answer=ryz_linux_syscall(c->p,&r);
        if(answer==RYZ_LINUX_BLOCKED)return RYZ_CPU_BLOCKED;
        c->r[1]=c->cur;c->r[11]=c->flags;c->r[0]=(uint64_t)answer;c->result->syscall_count++;return RYZ_VM_OK;
    }
    if(!(c->p->world && (nr==21 || nr==26 || nr==74 || nr==75 || nr==76 || nr==77 || nr==81 || nr==82 || nr==83 || nr==84 || nr==86 || nr==265 || nr==87 || nr==88 || nr==89 || nr==266 || nr==267 || nr==90 || nr==91 || nr==95 || nr==217 || nr==258 || nr==263 || nr==280 || nr==228 || nr==229 || nr==201 || nr==318 || nr==324 || nr==19 || (c->p->world->resources && nr==157 && r.rdi==RYZ_FS_RESTRICT) || (nr>=41 && nr<=55) || nr==288)) && nr!=7 && nr!=32 && nr!=33 && nr!=292 && nr!=40 && nr!=2 && nr!=8 && nr!=80 && nr!=63 && nr!=79 && nr!=105 && nr!=106 && (nr<117 || nr>119) && nr!=13 && nr!=14 && nr!=110 && nr!=111 && nr!=4 && nr!=5 && nr!=6 && nr!=262 && nr!=107 && nr!=108 && nr!=0 && nr!=1 && nr!=3 && nr!=9 && nr!=10 && nr!=11 && nr!=12 &&
       nr!=16 && nr!=20 && nr!=72 && nr!=39 && nr!=60 && nr!=102 && nr!=104 && nr!=186 && nr!=231 && nr!=257 && nr!=334)
        return RYZ_VM_SYSCALL_UNSUPPORTED;
    r.rax=nr; r.rdi=c->r[7]; r.rsi=c->r[6]; r.rdx=c->r[2];
    r.r10=c->r[10]; r.r8=c->r[8]; r.r9=c->r[9];
    answer=ryz_linux_syscall(c->p,&r);
    if(answer==RYZ_LINUX_BLOCKED)return RYZ_CPU_BLOCKED;
    c->r[1]=c->cur; c->r[11]=c->flags;
    c->r[0]=(uint64_t)answer;
    c->result->syscall_count++;
    return RYZ_VM_OK;
}
/* Report the interpreter's baseline instead of the host CPU's features. */
static void guest_cpuid(Cpu *c)
{
    uint32_t leaf=(uint32_t)c->r[0];

    c->r[0]=c->r[1]=c->r[2]=c->r[3]=0;
    if(leaf==0){
        c->r[0]=1;
        c->r[3]=UINT32_C(0x6f7a7952); /* Ryzo */
        c->r[2]=UINT32_C(0x6f436176); /* vaCo */
        c->r[1]=UINT32_C(0x7461706d); /* mpat */
    }
}
#include "paged_shell.h"

#define K5_CPU Cpu
#define K5_ALU arithmetic
#ifdef RYZ_PLAN9
#include <ryzexec.h>
#else
#include "../../../sys/include/ryzexec.h"
#endif
#include "app_exec.h"

/* Workers see a copy of resident executable bytes. A memory access,
 * syscall, clock read or unsupported instruction stops before retirement. */
unsigned
ryz_cpu_burst(RyzBurst *b,unsigned budget)
{
#ifdef RYZ_K5_SCALAR
    (void)b;
    (void)budget;
    return 0;
#else
    Cpu local;
    unsigned done=0,n;
    uint64_t off;
    if(b->span>sizeof b->code)return 0;
    memset(&local,0,sizeof local);
    memcpy(local.r,b->r,sizeof b->r);
    local.ip=b->ip;
    local.flags=b->flags;
    while(done<budget){
        off=local.ip-b->base;
        if(off>=b->span)break;
        n=k5execute(&local,b->code+off,b->span-(unsigned)off,budget-done,&b->last);
        if(!n)break;
        done+=n;
    }
    memcpy(b->r,local.r,sizeof b->r);
    b->ip=local.ip;
    b->flags=local.flags;
    return done;
#endif
}

static int step(Cpu *c,unsigned *counted)
{
    unsigned int op, op2=0, n, reg=0, group=0, size, type, count;
    uint64_t a,b,v=0,target=0,saved,off,span;
    int jump=0, rv, locked=0, address32=0;
    Operand rm, rr;
    c->cur=c->ip; c->rex=c->rex_present=0; c->size=4;
    c->repeat=0;c->operand16=0; c->segment=0;
    /* No instruction window survives a return to the scheduler. */
    off=c->ip-c->m->base;
    span=0;
    if(!c->m->file_count && c->ip>=c->m->base && off<c->m->size &&
       (!c->m->vm || c->m->vm->state[off/RYZ_PAGE]==RYZ_READY) &&
       (VM_PAGES(c->m)[off/RYZ_PAGE]&(RYZ_MAP|RYZ_EXEC))==(RYZ_MAP|RYZ_EXEC)){
        span=RYZ_PAGE-off%RYZ_PAGE;
        if(span>c->m->size-off)span=c->m->size-off;
    }
#ifndef RYZ_K5_SCALAR
    if(*counted>1 && !c->fault && c->ip<RYZ_X11_BASE){
        unsigned char copy[K5Window];
        const unsigned char *code=copy;
        unsigned bytes=0,done;
        if(span){
            code=c->m->bytes+(size_t)off;
            bytes=span>K5Window?K5Window:(unsigned)span;
        }else if(c->m->pager && c->m->code_window)
            bytes=c->m->code_window(c->m->pager,c->ip,copy,sizeof copy);
        if(bytes>RYZ_X11_BASE-c->ip)bytes=(unsigned)(RYZ_X11_BASE-c->ip);
        if(bytes && bytes<=K5Window){
            /* Quiet jobs on every contiguous profile use the same checked
             * stack and memory operations. Pager workers stay register-only. */
            if(span && !c->m->pager && c->m->world)
                done=app_execute(c,code,bytes,*counted);
            else done=k5execute(c,code,bytes,*counted,&c->result->last_rip);
            if(done){
                *counted=done;
                c->cur=c->ip;
                return c->fault?RYZ_VM_MAP_ERROR:RYZ_VM_OK;
            }
        }
    }
#endif
    *counted=1;
    if(span>15)span=15;
    c->code_end=c->ip+span;
    for(;;){
        op=NEXT_BYTE(c);
        if(c->fault)return RYZ_VM_MAP_ERROR;
        if(op>=0x40 && op<=0x4f){c->rex=op&15;c->rex_present=1;continue;}
        switch(op){
        case 0xf0: locked=1; break;
        case 0x67: address32=1; break;
        case 0x66: c->size=2; c->operand16=1; break;
        case 0xf3: case 0xf2: c->repeat=(int)op; break;
        case 0x2e: case 0x3e: case 0x26: case 0x36: c->segment=0; break;
        case 0x64: c->segment=c->fsbase; break;
        case 0x65: c->segment=c->gsbase; break;
        default: goto opcode;
        }
        /* A legacy prefix supersedes any preceding REX prefix. */
        c->rex=c->rex_present=0;
    }
opcode:
    if(c->rex&8)c->size=8;
    if(c->fault) return RYZ_VM_MAP_ERROR;
    size=c->size;
    /* Support addr32 only for direct CALL and LEA. */
    if(address32 && op!=0xe8 && op!=0x8d)return RYZ_VM_OPCODE_UNSUPPORTED;
    if(locked && !(op<=0x31 && ((op&7)<=1)) && op!=0xfe && op!=0xff && op!=0x86 && op!=0x87 && op!=0x09 && op!=0x80 && op!=0x81 && op!=0x83 && op!=0x0f)return RYZ_VM_OPCODE_UNSUPPORTED;
    if(size==2 && ((op>=0x50 && op<=0x5f) || op==0x68 || op==0x6a ||
                   op==0xe8 || op==0xc3 || op==0xc9 || op==0x63))
        return RYZ_VM_OPCODE_UNSUPPORTED;
    switch(op){
    case 0xcd:{
        int event;
        if(!ryz_linux_present || c->cur-c->ip!=1 || fetch(c,1)!=0x72 || c->fault ||
           c->r[0]!=0x315a5952U)return RYZ_VM_OPCODE_UNSUPPORTED;
        if(c->m->pager || c->r[6]<16 || c->r[6]>65536 ||
           !ryz_memory_access(c->m,c->r[7],c->r[6],RYZ_READ))return RYZ_VM_MAP_ERROR;
        event=ryz_linux_present(c->m->bytes+(size_t)(c->r[7]-c->m->base),(unsigned)c->r[6]);
        if(event<0)return RYZ_VM_MAP_ERROR;
        c->r[0]=(unsigned)event;
        break;
    }
    case 0xd8: case 0xd9: case 0xda: case 0xdb:
    case 0xdc: case 0xdd: case 0xde: case 0xdf:
        if(c->repeat || c->operand16)return RYZ_VM_OPCODE_UNSUPPORTED;
        rm=decode(c,&reg,&group,8);
        if(c->fault)return RYZ_VM_MAP_ERROR;
        rv=x87_step(c,op,group,rm);
        if(rv!=RYZ_VM_OK)return rv;
        break;
    case 0xf8:
        c->flags&=~UINT64_C(1);
        break;
    case 0xf9:
        c->flags|=1;
        break;
    case 0xf5:
        c->flags^=1;
        break;
    case 0x9c:
        push(c,c->flags);
        break;
    case 0x9d: {v=pop(c);if(!c->fault)c->flags=(v&UINT64_C(0x250dd5))|0x202;}
        break;
    case 0xfc:
        c->flags&=~UINT64_C(1024);
        break;
    case 0xfd:
        c->flags|=1024;
        break;
    case 0xa4: case 0xa5: case 0xaa: case 0xab: {
        uint64_t iterations=c->repeat?c->r[1]:1, j, delta;
        if(op==0xaa || op==0xa4)size=1;
        if(iterations>CPU_LIMIT(c)-c->result->executed_steps)
            return RYZ_VM_STEP_LIMIT;
        delta=(c->flags&1024)?(uint64_t)-(int64_t)size:size;
        for(j=0;j<iterations;j++){
            a=op==0xaa || op==0xab?c->r[0]:load(c,c->r[6]+c->segment,size,RYZ_READ);
            if(c->fault)break;
            store(c,c->r[7],size,a);
            if(c->fault)break;
            c->r[7]+=delta;
            if(op==0xa4 || op==0xa5)c->r[6]+=delta;
            if(c->repeat)c->r[1]--;
            c->extra_steps++;
        }
    }
        break;
    case 0x50: case 0x51: case 0x52: case 0x53:
    case 0x54: case 0x55: case 0x56: case 0x57:
        push(c,c->r[op-0x50+((c->rex&1)?8:0)]);
        break;
    case 0x58: case 0x59: case 0x5a: case 0x5b:
    case 0x5c: case 0x5d: case 0x5e: case 0x5f: { v=pop(c); if(!c->fault)c->r[op-0x58+((c->rex&1)?8:0)]=v; }
        break;
    case 0x68: case 0x6a: { v=fetch(c,op==0x68?4:1); v=op==0x68?(uint64_t)(int64_t)(int32_t)v:(uint64_t)(int64_t)(int8_t)v; push(c,v); }
        break;
    case 0xb8: case 0xb9: case 0xba: case 0xbb:
    case 0xbc: case 0xbd: case 0xbe: case 0xbf: { v=fetch(c,size); put(c,regop(c,op-0xb8+((c->rex&1)?8:0),size),size,v); }
        break;
    case 0xb0: case 0xb1: case 0xb2: case 0xb3:
    case 0xb4: case 0xb5: case 0xb6: case 0xb7: { v=fetch(c,1); put(c,regop(c,op-0xb0+((c->rex&1)?8:0),1),1,v); }
        break;
    case 0x86: case 0x87: {
        if(op==0x86)size=1;
        rm=decode(c,&reg,&group,size);rr=regop(c,reg,size);
        if(locked && rm.reg>=0)return RYZ_VM_OPCODE_UNSUPPORTED;
        if(rm.reg<0 && !operand_access(c->m,address(c,rm)+c->segment,size,RYZ_READ|RYZ_WRITE))return RYZ_VM_MAP_ERROR;
        a=get(c,rm,size);b=get(c,rr,size);
        if(!c->fault){put(c,rm,size,b);put(c,rr,size,a);}
    }
        break;
    case 0x88: case 0x89: case 0x8a: case 0x8b:
    case 0x8d: {
        if(op==0x88 || op==0x8a) size=1;
        rm=decode(c,&reg,&group,size);
        if(locked && rm.reg>=0)return RYZ_VM_OPCODE_UNSUPPORTED;
        /* Full-register MOV/LEA needs no high-byte operand or register merge.
         * Keep every memory access on the normal checked load/store path. */
        if(size>=4){
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(op==0x89){
                v=c->r[reg]&mask(size);
                if(rm.reg>=0)c->r[rm.reg]=v;
                else store(c,address(c,rm)+c->segment,size,v);
            }else{
                if(op==0x8d){
                    if(rm.reg>=0)return RYZ_VM_OPCODE_UNSUPPORTED;
                    v=address(c,rm);
                    if(address32)v=(uint32_t)v;
                }else if(rm.reg>=0)v=c->r[rm.reg];
                else v=load(c,address(c,rm)+c->segment,size,RYZ_READ);
                if(!c->fault)c->r[reg]=v&mask(size);
            }
            break;
        }
        rr=regop(c,reg,size);
        if(op==0x8d){ if(rm.reg>=0)return RYZ_VM_OPCODE_UNSUPPORTED; v=address(c,rm); put(c,rr,size,address32?(uint32_t)v:v); }
        else if(op==0x88 || op==0x89){ v=get(c,rr,size); if(!c->fault)put(c,rm,size,v); }
        else { v=get(c,rm,size); if(!c->fault)put(c,rr,size,v); }
    }
        break;
    case 0xc6: case 0xc7: {
        if(op==0xc6)size=1;
        rm=decode(c,&reg,&group,size); if(group!=0)return RYZ_VM_OPCODE_UNSUPPORTED;
        v=fetch(c,size==8?4:size); if(size==8)v=(uint64_t)(int64_t)(int32_t)v;
        if(!c->fault)put(c,rm,size,v);
    }
        break;
    case 0x63: {
        rm=decode(c,&reg,&group,4); v=get(c,rm,4);
        if(!c->fault)put(c,regop(c,reg,size),size,(uint64_t)(int64_t)(int32_t)v);
    }
        break;
    case 0x69: case 0x6b: {
        rm=decode(c,&reg,&group,size);
        b=fetch(c,op==0x6b?1:(size==8?4:size));
        if(op==0x6b)b=(uint64_t)(int64_t)(int8_t)b;
        else if(size==8)b=(uint64_t)(int64_t)(int32_t)b;
        a=get(c,rm,size);
        if(!c->fault)put(c,regop(c,reg,size),size,multiply(c,a,b,size));
    }
        break;
    case 0x00: case 0x01: case 0x02: case 0x03:
    case 0x08: case 0x09: case 0x0a: case 0x0b:
    case 0x10: case 0x11: case 0x12: case 0x13:
    case 0x18: case 0x19: case 0x1a: case 0x1b:
    case 0x20: case 0x21: case 0x22: case 0x23:
    case 0x28: case 0x29: case 0x2a: case 0x2b:
    case 0x30: case 0x31: case 0x32: case 0x33:
    case 0x38: case 0x39: case 0x3a: case 0x3b:
    case 0x84: case 0x85: {
        type=op==0x84 || op==0x85?8:op>>3;
        if((op&1)==0)size=1;
        rm=decode(c,&reg,&group,size);
        if(locked && rm.reg>=0)return RYZ_VM_OPCODE_UNSUPPORTED;
        if(size>=4 && rm.reg>=0 && !c->fault){
            unsigned int dst=rm.reg,src=reg;
            if((op&2) && type!=8){dst=reg;src=rm.reg;}
            v=arithmetic(c,type,c->r[dst],c->r[src],size);
            if(type!=7 && type!=8)c->r[dst]=v&mask(size);
            break;
        }
        rr=regop(c,reg,size);
        if((op&2) && type!=8){ Operand tmp=rm; rm=rr; rr=tmp; }
        a=get(c,rm,size); b=get(c,rr,size);
        if(!c->fault){ v=arithmetic(c,type,a,b,size); if(type!=7 && type!=8)put(c,rm,size,v); }
    }
        break;
    case 0x80: case 0x81: case 0x83: {
        if(op==0x80)size=1;
        rm=decode(c,&reg,&group,size);
        if(locked && (rm.reg>=0 || group==7))return RYZ_VM_OPCODE_UNSUPPORTED;
        b=fetch(c,op==0x83?1:(size==8?4:size));
        if(op==0x83)b=(uint64_t)(int64_t)(int8_t)b;
        else if(size==8)b=(uint64_t)(int64_t)(int32_t)b;
        a=get(c,rm,size);
        if(!c->fault){ v=arithmetic(c,group,a,b,size); if(group!=7)put(c,rm,size,v); }
    }
        break;
    case 0x04: case 0x05: case 0x0c: case 0x0d:
    case 0x14: case 0x15: case 0x1c: case 0x1d:
    case 0x24: case 0x25: case 0x2c: case 0x2d:
    case 0x34: case 0x35: case 0x3c: case 0x3d:
    case 0xa8: case 0xa9: {
        if((op&1)==0)size=1;
        type=(op==0xa8 || op==0xa9)?8:op>>3;
        b=fetch(c,size==8?4:size); if(size==8)b=(uint64_t)(int64_t)(int32_t)b;
        rr=regop(c,0,size); a=get(c,rr,size);
        if(!c->fault){ v=arithmetic(c,type,a,b,size); if(type!=7 && type!=8)put(c,rr,size,v); }
    }
        break;
    case 0xc0: case 0xc1: case 0xd0: case 0xd1:
    case 0xd2: case 0xd3: {
        if(op==0xc0 || op==0xd0 || op==0xd2)size=1;
        rm=decode(c,&reg,&group,size);
        if(group!=0 && group!=1 && group!=4 && group!=5 && group!=7)return RYZ_VM_OPCODE_UNSUPPORTED;
        count=op==0xc0 || op==0xc1?(unsigned int)fetch(c,1):(op==0xd0 || op==0xd1?1:(unsigned int)c->r[1]);
        count&=size==8?63:31; a=get(c,rm,size); n=size*8;
        if(count!=0 && !c->fault && group<=1){
            unsigned int rotate=count%n;
            v=a;
            if(rotate)v=group==0?((a<<rotate)|(a>>(n-rotate))):((a>>rotate)|(a<<(n-rotate)));
            v&=mask(size);c->flags&=~(uint64_t)CF;
            type=group==0?(unsigned int)(v&1):(unsigned int)(v>>(n-1));
            if(type)c->flags|=CF;
            if(count==1){c->flags&=~(uint64_t)OF;if(group==0?(((v>>(n-1))&1)!=type):(((v>>(n-1))^(v>>(n-2)))&1))c->flags|=OF;}
            put(c,rm,size,v);
        }else if(count!=0 && !c->fault){
            saved=c->flags; b=(a>>(n-1))&1;
            if(group==4){ v=count>=n?0:a<<count; type=count>n?0:(unsigned int)((a>>(n-count))&1); }
            else { type=count>n?0:(unsigned int)((a>>(count-1))&1); v=count>=n?0:a>>count;
                if(group==7 && b) v|=count>=n?mask(size):mask(size)^(mask(size)>>count); }
            v=resultflags(c,v,size); if(type)c->flags|=CF;
            if(count==1 && ((group==4 && (((v>>(n-1))&1)!=type)) || (group==5 && b)))c->flags|=OF;
            (void)saved; put(c,rm,size,v);
        }
    }
        break;
    case 0xfe: case 0xff: {
        if(op==0xfe)size=1;
        rm=decode(c,&reg,&group,op==0xfe?1:8);
        if(locked && (group>1 || rm.reg>=0))return RYZ_VM_OPCODE_UNSUPPORTED;
        if(op==0xfe && group>1)return RYZ_VM_OPCODE_UNSUPPORTED;
        if(group<=1){ a=get(c,rm,size); saved=c->flags&CF; v=arithmetic(c,group==0?0:5,a,1,size); c->flags=(c->flags&~(uint64_t)CF)|saved; if(!c->fault)put(c,rm,size,v); }
        else if(group==2 || group==4){ if(size==2)return RYZ_VM_OPCODE_UNSUPPORTED; target=get(c,rm,8); if(group==2 && !c->fault)push(c,c->cur); jump=1; }
        else if(group==6){ if(size==2)return RYZ_VM_OPCODE_UNSUPPORTED; a=get(c,rm,8); if(!c->fault)push(c,a); }
        else return RYZ_VM_OPCODE_UNSUPPORTED;
    }
        break;
    case 0xf6: case 0xf7: {
        if(op==0xf6)size=1;
        rm=decode(c,&reg,&group,size);
        if(group==0){ b=fetch(c,size==8?4:size); if(size==8)b=(uint64_t)(int64_t)(int32_t)b; a=get(c,rm,size); if(!c->fault)arithmetic(c,8,a,b,size); }
        else if(group==2 || group==3){ a=get(c,rm,size); if(!c->fault){ v=group==2?~a:arithmetic(c,5,0,a,size); put(c,rm,size,v); } }
        else if(group==4 || group==5){
            a=get(c,rm,size);if(!c->fault)multiply_pair(c,a,size,group==5);
        }
        else if(group==6 || group==7){
            a=get(c,rm,size);
            if(!c->fault && !divide(c,a,size,group==7))return RYZ_VM_ARITHMETIC_ERROR;
        }
        else return RYZ_VM_OPCODE_UNSUPPORTED;
    }
        break;
    case 0xe8: case 0xe9: case 0xeb: {
        v=fetch(c,op==0xeb?1:4); v=op==0xeb?(uint64_t)(int64_t)(int8_t)v:(uint64_t)(int64_t)(int32_t)v;
        target=c->cur+v; jump=1; if(op==0xe8 && !c->fault)push(c,c->cur);
    }
        break;
    case 0x70: case 0x71: case 0x72: case 0x73:
    case 0x74: case 0x75: case 0x76: case 0x77:
    case 0x78: case 0x79: case 0x7a: case 0x7b:
    case 0x7c: case 0x7d: case 0x7e: case 0x7f: { v=(uint64_t)(int64_t)(int8_t)NEXT_BYTE(c); target=c->cur+v; jump=condition(c,op); }
        break;
    case 0xc3: { target=pop(c); jump=1; }
        break;
    case 0xc9: { c->r[4]=c->r[5]; c->r[5]=pop(c); }
        break;
    case 0x98: { v=size==8?(uint64_t)(int64_t)(int32_t)c->r[0]:(size==4?(uint64_t)(int64_t)(int16_t)c->r[0]:(uint64_t)(int64_t)(int8_t)c->r[0]); put(c,regop(c,0,size),size,v); }
        break;
    case 0x99: { put(c,regop(c,2,size),size,(c->r[0]>>(size*8-1))&1?mask(size):0); }
        break;
    case 0x90: case 0x91: case 0x92: case 0x93:
    case 0x94: case 0x95: case 0x96: case 0x97: {
        reg=op-0x90+((c->rex&1)?8:0);
        if(reg){
            rr=regop(c,reg,size);
            rm=regop(c,0,size);
            a=get(c,rr,size);b=get(c,rm,size);
            put(c,rm,size,a);put(c,rr,size,b);
        }
    }
        break;
    case 0x0f: {
        op2=NEXT_BYTE(c);
        if(locked && op2!=0xc0 && op2!=0xc1 && op2!=0xb0 && op2!=0xb1)return RYZ_VM_OPCODE_UNSUPPORTED;
        if(op2==5){
            if(c->fault)return RYZ_VM_MAP_ERROR;
            rv=c->m->pager?pg_shell_call(c):guest_syscall(c);
            if(rv!=RYZ_VM_OK)return rv;
        }
        else if(op2==0x31){
            /* RDTSC uses the bounded 32-bit guest step count, never host time. */
            c->r[0]=c->result->executed_steps;
            c->r[2]=0;
        }
        else if(op2==0xa2)guest_cpuid(c);
        else if(op2==0xae && !c->repeat && !c->operand16){
            /* STMXCSR exposes only the guest default masked, nearest-even
             * mode. No host control state or sticky exceptions leak in. */
            rm=decode(c,&reg,&group,4);
            if(group==3 && rm.reg<0)put(c,rm,4,0x1f80);
            else if(c->m->vm && rm.reg==0 && group>=5 && !c->rex_present){
                /* LFENCE, MFENCE and SFENCE. The VM jobs scheduler orders
                 * guest accesses serially. Publish pending shared writes. */
                if(group!=5)ryz_memory_commit(c->m,0);
            }else return RYZ_VM_OPCODE_UNSUPPORTED;
        }
        else if(op2==0x1e && c->repeat){
            n=(unsigned int)fetch(c,1);
            /* RDSSP leaves the destination untouched when CET is disabled. */
            if(n!=0xfa && !(c->repeat==0xf3 && !c->operand16 && (n&0xf8)==0xc8))
                return RYZ_VM_OPCODE_UNSUPPORTED;
        }
        else if(op2>=0x80 && op2<=0x8f){ v=(uint64_t)(int64_t)(int32_t)fetch(c,4); target=c->cur+v; jump=condition(c,op2); }
        else if(op2>=0xc8 && op2<=0xcf){
            if(size==2)return RYZ_VM_OPCODE_UNSUPPORTED;
            rr=regop(c,(op2-0xc8)+((c->rex&1)?8:0),size);a=get(c,rr,size);v=0;
            for(n=0;n<size;n++){v=(v<<8)|(a&255);a>>=8;}
            put(c,rr,size,v);
        }
        else if(op2==0xa4 || op2==0xa5 || op2==0xac || op2==0xad){
            /* SHLD/SHRD, used by musl smoothsort for a two-word bitmap. */
            rm=decode(c,&reg,&group,size);
            n=size*8;
            count=(unsigned)((op2&1)?c->r[1]:fetch(c,1))&(size==8?63:31);
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(count>n)return RYZ_VM_OPCODE_UNSUPPORTED; /* undefined for word */
            a=get(c,rm,size);b=get(c,regop(c,reg,size),size);
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(count){
                if(op2&8){
                    v=(a>>count)|(b<<(n-count));
                    saved=a>>(count-1);
                }else{
                    v=(a<<count)|(b>>(n-count));
                    saved=a>>(n-count);
                }
                v=resultflags(c,v,size);
                if(saved&1)c->flags|=CF;
                if(count==1 && ((v^a)>>(n-1)))c->flags|=OF;
                put(c,rm,size,v);
            }else if(rm.reg>=0 && size==4)put(c,rm,size,a);
        }
        else if(op2==0xc0 || op2==0xc1){
            if(op2==0xc0)size=1;
            rm=decode(c,&reg,&group,size);rr=regop(c,reg,size);
            if(locked && rm.reg>=0)return RYZ_VM_OPCODE_UNSUPPORTED;
            if(rm.reg<0 && !operand_access(c->m,address(c,rm)+c->segment,size,RYZ_READ|RYZ_WRITE))return RYZ_VM_MAP_ERROR;
            a=get(c,rm,size);b=get(c,rr,size);
            if(!c->fault){v=arithmetic(c,0,a,b,size);put(c,rr,size,a);put(c,rm,size,v);}
        }
        else if(op2==0xb0 || op2==0xb1){
            if(op2==0xb0)size=1;
            rm=decode(c,&reg,&group,size);
            if(locked && rm.reg>=0)return RYZ_VM_OPCODE_UNSUPPORTED;
            if(rm.reg<0 && !operand_access(c->m,address(c,rm)+c->segment,size,RYZ_WRITE))return RYZ_VM_MAP_ERROR;
            a=get(c,regop(c,0,size),size);b=get(c,rm,size);
            if(!c->fault){
                arithmetic(c,7,a,b,size);
                if(a==b)put(c,rm,size,get(c,regop(c,reg,size),size));
                else put(c,regop(c,0,size),size,b);
            }
        }
        else if((op2==0x6e || op2==0x7e) && c->operand16 && !c->repeat){
            n=(c->rex&8)?8:4;rm=decode(c,&reg,&group,n);
            if(op2==0x6e){v=get(c,rm,n);if(!c->fault){memset(c->xmm[reg],0,16);for(count=0;count<n;count++)c->xmm[reg][count]=(unsigned char)(v>>(count*8));}}
            else{v=0;for(count=0;count<n;count++)v|=(uint64_t)c->xmm[reg][count]<<(count*8);put(c,rm,n,v);}
        }
        else if((op2==0xd6 && c->operand16 && !c->repeat) || (op2==0x7e && c->repeat==0xf3)){
            unsigned char bytes[8];
            rm=decode(c,&reg,&group,8);
            if(op2==0xd6){
                memcpy(bytes,c->xmm[reg],8);
                if(rm.reg>=0){memset(c->xmm[rm.reg],0,16);memcpy(c->xmm[rm.reg],bytes,8);}
                else{v=0;for(count=0;count<8;count++)v|=(uint64_t)bytes[count]<<(count*8);put(c,rm,8,v);}
            }else{
                if(rm.reg>=0)memcpy(bytes,c->xmm[rm.reg],8);
                else{v=get(c,rm,8);for(count=0;count<8;count++)bytes[count]=(unsigned char)(v>>(count*8));}
                if(!c->fault){memset(c->xmm[reg],0,16);memcpy(c->xmm[reg],bytes,8);}
            }
        }
        else if((op2==0x6f || op2==0x7f) && (c->operand16 || c->repeat==0xf3)){
            rm=decode(c,&reg,&group,16);
            if(c->operand16 && rm.reg<0 && ((address(c,rm)+c->segment)&15))return RYZ_VM_MAP_ERROR;
            vector_move(c,rm,reg,op2==0x7f);
        }
        else if(((op2>=0x60 && op2<=0x62) || op2==0x6a || op2==0x6c) && c->operand16 && !c->repeat){
            unsigned char bytes[8];
            unsigned int half=op2==0x6a?8:0;
            rm=decode(c,&reg,&group,16);
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(rm.reg>=0)memcpy(bytes,c->xmm[rm.reg]+half,8);
            else{
                a=address(c,rm)+c->segment;
                if(op2!=0x6c && ((a&15) || !operand_access(c->m,a,16,RYZ_READ)))return RYZ_VM_MAP_ERROR;
                v=load(c,a+half,8,RYZ_READ);
                for(count=0;count<8;count++)bytes[count]=(unsigned char)(v>>(count*8));
            }
            if(!c->fault && op2!=0x6c){
                unsigned char left[8];
                unsigned int width=op2==0x6a?4:1U<<(op2-0x60);
                memcpy(left,c->xmm[reg]+half,8);
                for(count=0;count<8;count+=width){
                    memcpy(c->xmm[reg]+2*count,left+count,width);
                    memcpy(c->xmm[reg]+2*count+width,bytes+count,width);
                }
            }else if(!c->fault)memcpy(c->xmm[reg]+8,bytes,8);
        }
        else if((op2==0x10 || op2==0x11) && (c->repeat==0xf2 || c->repeat==0xf3) && !c->operand16){
            unsigned int width=c->repeat==0xf3?4:8;
            rm=decode(c,&reg,&group,width);
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(rm.reg>=0){
                if(op2==0x10)memmove(c->xmm[reg],c->xmm[rm.reg],width);
                else memmove(c->xmm[rm.reg],c->xmm[reg],width);
            }else if(op2==0x10){
                v=get(c,rm,width);
                if(!c->fault){
                    memcpy(c->xmm[reg],&v,width);
                    memset(c->xmm[reg]+width,0,16-width);
                }
            }else{
                v=0;
                memcpy(&v,c->xmm[reg],width);
                put(c,rm,width,v);
            }
        }
        else if((op2==0x12 || op2==0x16) && !c->repeat){
            unsigned int half=op2==0x16?8:0;
            rm=decode(c,&reg,&group,8);
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(rm.reg>=0){
                if(c->operand16)return RYZ_VM_OPCODE_UNSUPPORTED;
                memcpy(c->xmm[reg]+half,c->xmm[rm.reg]+(8-half),8);
            }
            else{
                v=load(c,address(c,rm)+c->segment,8,RYZ_READ);
                if(!c->fault)for(count=0;count<8;count++)c->xmm[reg][half+count]=(unsigned char)(v>>(count*8));
            }
        }
        else if(op2==0x2a && c->repeat==0xf3 && !c->operand16){
            float value;
            rm=decode(c,&reg,&group,size);
            v=get(c,rm,size);
            if(!c->fault){
                value=size==8?(float)(int64_t)v:(float)(int32_t)v;
                memcpy(c->xmm[reg],&value,4);
            }
        }
        else if(op2==0x5a && (c->repeat==0xf3 || c->repeat==0xf2) && !c->operand16){
            if(c->repeat==0xf3){
                double wide;
                rm=decode(c,&reg,&group,4);
                wide=scalar_single(c,rm);
                if(!c->fault)memcpy(c->xmm[reg],&wide,8);
            }else{
                float narrow;
                rm=decode(c,&reg,&group,8);
                narrow=(float)bits_double(scalar_bits(c,rm));
                if(!c->fault)memcpy(c->xmm[reg],&narrow,4);
            }
        }
        else if((op2==0x58 || op2==0x59 || op2==0x5c || op2==0x5e) && c->repeat==0xf3 && !c->operand16){
            float left,right,value;
            rm=decode(c,&reg,&group,4);
            right=scalar_single(c,rm);
            if(!c->fault){
                memcpy(&left,c->xmm[reg],4);
                switch(op2){
                case 0x58:value=left+right;break;
                case 0x59:value=left*right;break;
                case 0x5c:value=left-right;break;
                default:value=left/right;break;
                }
                memcpy(c->xmm[reg],&value,4);
            }
        }
        else if(op2==0x2a && c->repeat==0xf2 && !c->operand16){
            double value;
            rm=decode(c,&reg,&group,size);
            v=get(c,rm,size);
            if(!c->fault){
                value=size==8?(double)(int64_t)v:(double)(int32_t)v;
                memcpy(c->xmm[reg],&value,8);
            }
        }
        else if(op2==0x2c && c->repeat==0xf2 && !c->operand16){
            rm=decode(c,&reg,&group,8);
            a=scalar_bits(c,rm);
            if(!c->fault){
                if(!fp_to_integer(fp_binary(a,8),size,3,&v))
                    v=UINT64_C(1)<<(size*8-1);
                put(c,regop(c,reg,size),size,v);
            }
        }
        else if(op2==0x51 && c->repeat==0xf2 && !c->operand16){
            rm=decode(c,&reg,&group,8);
            a=scalar_bits(c,rm);
            if(!c->fault){v=scalar_sqrt(a);memcpy(c->xmm[reg],&v,8);}
        }
        else if((op2==0x2e || op2==0x2f) && !c->repeat){
            rm=decode(c,&reg,&group,c->operand16?8:4);
            if(c->operand16){
                b=scalar_bits(c,rm);
                memcpy(&a,c->xmm[reg],8);
            }else{
                uint32_t left=vector_u32(c->xmm[reg]);
                uint32_t right=rm.reg<0?(uint32_t)get(c,rm,4):vector_u32(c->xmm[rm.reg]);
                /* Align sign and classify binary32 infinities and NaNs. */
                a=(uint64_t)left<<32;
                b=(uint64_t)right<<32;
                if((left&0x7fffffffU)>0x7f800000U)a=UINT64_C(0x7ff8000000000000);
                if((right&0x7fffffffU)>0x7f800000U)b=UINT64_C(0x7ff8000000000000);
            }
            if(!c->fault){
                c->flags=(c->flags&~(uint64_t)(CF|PF|AF|ZF|SF|OF))|scalar_compare(a,b);
            }
        }
        else if((op2==0x58 || op2==0x59 || op2==0x5c || op2==0x5e || op2==0x5d || op2==0x5f) && c->repeat==0xf2 && !c->operand16){
            rm=decode(c,&reg,&group,8);
            b=scalar_bits(c,rm);
            if(!c->fault){
                memcpy(&a,c->xmm[reg],8);
                if(op2==0x5d || op2==0x5f)
                    v=scalar_compare(a,b)==(op2==0x5d?CF:0)?a:b;
                else v=scalar_arithmetic(op2,a,b);
                memcpy(c->xmm[reg],&v,8);
            }
        }
        else if(op2==0x70 && c->operand16 && !c->repeat){
            unsigned char bytes[16];
            rm=decode(c,&reg,&group,16);
            n=(unsigned int)fetch(c,1);
            if(!vector_read(c,rm,bytes,1))return RYZ_VM_MAP_ERROR;
            for(count=0;count<4;count++)memcpy(c->xmm[reg]+4*count,bytes+4*((n>>(2*count))&3),4);
        }
        else if(op2==0x73 && c->operand16 && !c->repeat){
            rm=decode(c,&reg,&group,16);
            if(rm.reg<0 || (group!=2 && group!=3 && group!=6 && group!=7))return RYZ_VM_OPCODE_UNSUPPORTED;
            count=(unsigned int)fetch(c,1);
            if(c->fault)return RYZ_VM_MAP_ERROR;
            if(group==2 || group==6){
                /* PSRLQ/PSLLQ shift two independent unsigned 64-bit lanes.
                 * Counts above 63 clear both lanes rather than wrapping. */
                for(n=0;n<16;n+=8){
                    memcpy(&v,c->xmm[rm.reg]+n,8);
                    v=count>=64?0:(group==2?v>>count:v<<count);
                    memcpy(c->xmm[rm.reg]+n,&v,8);
                }
            }else if(group==3){
                if(count>16)count=16;
                memmove(c->xmm[rm.reg],c->xmm[rm.reg]+count,16-count);
                memset(c->xmm[rm.reg]+16-count,0,count);
            }else{
                if(count>16)count=16;
                memmove(c->xmm[rm.reg]+count,c->xmm[rm.reg],16-count);
                memset(c->xmm[rm.reg],0,count);
            }
        }
        else if(op2==0xd7 && c->operand16 && !c->repeat){
            rm=decode(c,&reg,&group,16);
            if(rm.reg<0)return RYZ_VM_OPCODE_UNSUPPORTED;
            for(count=0;count<16;count++)v|=(uint64_t)(c->xmm[rm.reg][count]>>7)<<count;
            put(c,regop(c,reg,4),4,v);
        }
        else if(op2==0x66 || op2==0x74 || op2==0x76 || op2==0xd4 || op2==0xda || op2==0xde || op2==0xdb || op2==0xeb || op2==0xef || op2==0xf8 || op2==0xfa || op2==0xfe || op2==0xfb || op2==0x57){
            if((op2!=0x57 && !c->operand16) || c->repeat)return RYZ_VM_OPCODE_UNSUPPORTED;
            rm=decode(c,&reg,&group,16);vector_bytes(c,rm,reg,op2);
        }
        else if(op2==0x10 || op2==0x11 || op2==0x28 || op2==0x29){
            if(c->repeat)return RYZ_VM_OPCODE_UNSUPPORTED;
            rm=decode(c,&reg,&group,16);
            if((op2==0x28 || op2==0x29) && rm.reg<0 && ((address(c,rm)+c->segment)&15))return RYZ_VM_MAP_ERROR;
            vector_move(c,rm,reg,(op2&1)!=0);
        }
        else if(op2==0xa3 || op2==0xab || op2==0xb3 || op2==0xbb || op2==0xba){
            int64_t index, word, remainder;
            rm=decode(c,&reg,&group,size);
            if(op2==0xba){
                if(group<4)return RYZ_VM_OPCODE_UNSUPPORTED;
                b=fetch(c,1);type=group-4;
            }else{
                b=c->r[reg]&mask(size);type=op2==0xa3?0:(op2==0xab?1:(op2==0xb3?2:3));
                if(rm.reg<0){
                    index=size==8?(int64_t)b:(size==4?(int64_t)(int32_t)b:(int64_t)(int16_t)b);
                    word=index/(int64_t)(size*8);remainder=index%(int64_t)(size*8);
                    if(remainder<0){word--;remainder+=size*8;}
                    rm.address+=(uint64_t)(word*(int64_t)size);b=(uint64_t)remainder;
                }
            }
            b%=size*8;a=get(c,rm,size);
            if(!c->fault){
                c->flags=(c->flags&~(uint64_t)CF)|((a>>b)&1);
                if(type){v=type==1?a|(UINT64_C(1)<<b):(type==2?a&~(UINT64_C(1)<<b):a^(UINT64_C(1)<<b));put(c,rm,size,v);}
            }
        }
        else if(op2==0xbc || op2==0xbd){
            if(c->repeat)return RYZ_VM_OPCODE_UNSUPPORTED;
            rm=decode(c,&reg,&group,size);v=get(c,rm,size);
            if(!c->fault){
                c->flags=(c->flags & ~UINT64_C(64))|(v==0?64:0);
                if(v){
                    n=op2==0xbc?0:size*8-1;
                    if(op2==0xbc){while(((v>>n)&1)==0)n++;}
                    else{while(((v>>n)&1)==0)n--;}
                    put(c,regop(c,reg,size),size,n);
                }
            }
        }
        else if(op2==0xaf){
            rm=decode(c,&reg,&group,size);rr=regop(c,reg,size);
            a=get(c,rr,size);b=get(c,rm,size);
            if(!c->fault)put(c,rr,size,multiply(c,a,b,size));
        }
        else if(op2==0xb6 || op2==0xb7 || op2==0xbe || op2==0xbf){
            n=(op2&1)?2:1; rm=decode(c,&reg,&group,n); v=get(c,rm,n);
            if(op2==0xbe)v=(uint64_t)(int64_t)(int8_t)v;
            if(op2==0xbf)v=(uint64_t)(int64_t)(int16_t)v;
            if(!c->fault)put(c,regop(c,reg,size),size,v);
        }else if(op2>=0x90 && op2<=0x9f){ rm=decode(c,&reg,&group,1); if(!c->fault)put(c,rm,1,(uint64_t)condition(c,op2)); }
        else if(op2>=0x40 && op2<=0x4f){ rm=decode(c,&reg,&group,size); v=get(c,rm,size); if(!c->fault){ if(condition(c,op2))put(c,regop(c,reg,size),size,v); else if(size==4)c->r[reg]&=mask(4); } }
        else if(op2==0x1f){ rm=decode(c,&reg,&group,size); (void)rm; if(group!=0)return RYZ_VM_OPCODE_UNSUPPORTED; }
        else return RYZ_VM_OPCODE_UNSUPPORTED;
    }
        break;
    default:
        return RYZ_VM_OPCODE_UNSUPPORTED;
    }
    if(c->fault) return RYZ_VM_MAP_ERROR;
    c->ip=jump?target:c->cur;
    return RYZ_VM_OK;
}
void ryz_cpu_init(RyzCpu *c,RyzLinuxProcess *p,RyzLinuxMemory *m,uint64_t entry,uint64_t stack,RyzVmResult *result)
{
    memset(c,0,sizeof(*c));c->p=p;c->m=m;c->ip=entry;c->r[4]=stack;c->flags=0x202;c->result=result;
    c->x87.control=RYZ_X87_DEFAULT;
}
/* A quiet job can run to the next scheduler poll. Stop on each syscall
 * (including exec), fault or budget boundary. Time is still per instruction,
 * including blocked calls. The caller accounts for the final tick. */
static int run_slice(RyzCpu *c,unsigned int *quantum,uint64_t *clock,int batch)
{
    int rv;
    unsigned n,room;
    uint32_t calls=c->result->syscall_count;
    for(;;){
        if(c->result->executed_steps>=CPU_LIMIT(c))return RYZ_VM_STEP_LIMIT;
        if(c->m->file_dirty)ryz_memory_commit(c->m,1);
        n=1;
        if(batch){
            room=quantum?64-(*quantum&63):K5Ticks;
            n=CPU_LIMIT(c)-c->result->executed_steps;
            if(n>room)n=room;
        }
        c->m->bus_valid=0;
        c->result->last_rip=c->ip;c->result->executed_steps++;c->extra_steps=0;
        if(c->ip>=RYZ_X11_BASE && ryz_x11_call)return ryz_x11_call(c);
        rv=step(c,&n);if(rv==RYZ_CPU_MOVED)return rv;
        if(n>1){
            /* The caller charges the final tick, just as for scalar steps. */
            c->result->executed_steps+=n-1;
            if(quantum && clock){
                *quantum+=n-1;
                *clock=UINT64_MAX-*clock<n-1?UINT64_MAX:*clock+(n-1);
            }
        }
        if(c->m->file_dirty)ryz_memory_commit(c->m,1);
        c->result->executed_steps+=c->extra_steps;
        if(rv!=RYZ_VM_OK || !quantum || !clock || (*quantum&63)==63 ||
           c->result->syscall_count!=calls)return rv;
        if(*clock<UINT64_MAX)(*clock)++;
        (*quantum)++;
    }
}

int ryz_cpu_slice(RyzCpu *c,unsigned int *quantum,uint64_t *clock)
{
    return run_slice(c,quantum,clock,quantum && clock);
}
int ryz_cpu_tick(RyzCpu *c)
{
    return run_slice(c,NULL,NULL,0);
}
int ryz_cpu_run(RyzLinuxProcess *p,RyzLinuxMemory *m,uint64_t entry,uint64_t stack,RyzVmResult *result)
{
    RyzCpu c;int rv;
    ryz_cpu_init(&c,p,m,entry,stack,result);
    for(;;){
        rv=run_slice(&c,NULL,NULL,1);if(rv!=RYZ_VM_OK)return rv;
        if(p->exited){
            if(c.tid_address && operand_access(m,c.tid_address,4,RYZ_WRITE))
                store(&c,c.tid_address,4,0);
            result->exited=1;result->exit_status=p->exit_status;return RYZ_VM_OK;}
    }
}
