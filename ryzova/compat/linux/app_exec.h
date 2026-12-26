/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZ_K5_SCALAR
/* Continue a register burst through ordinary full-width moves and stack
 * traffic. The caller supplies a single live executable page window, with
 * no file bindings or pager. All data accesses still use load/store.
 * Never keep the window across a branch out of range or a scheduler poll. */
static unsigned
app_execute(Cpu *c,const unsigned char *code,unsigned bytes,unsigned budget)
{
    uint64_t start=c->ip,pos,next,v;
    unsigned done=0,n,op,rex,reg,group,width;
    Operand rm;
    while(done<budget && (pos=c->ip-start)<bytes){
        n=k5execute(c,code+pos,bytes-(unsigned)pos,budget-done,&c->result->last_rip);
        done+=n;
        pos=c->ip-start;
        /* REX + opcode + ModRM + SIB + disp32 is the longest case.
         * At an edge let scalar fetch resolve the next page normally. */
        if(done==budget || pos>=bytes || bytes-pos<8)break;
        op=code[pos++];
        rex=0;
        if(op>=0x40 && op<=0x4f){rex=op;op=code[pos++];}
        next=start+pos;
        if(op>=0x50 && op<=0x5f){
            reg=(op&7)+((rex&1)<<3);
            if(op<0x58)push(c,c->r[reg]);
            else{
                v=pop(c);
                if(!c->fault)c->r[reg]=v;
            }
        }else if(op==0xc3)next=pop(c);
        else if(op==0xe8 || op==0xe9){
            v=code[pos]|((uint64_t)code[pos+1]<<8)|
              ((uint64_t)code[pos+2]<<16)|((uint64_t)code[pos+3]<<24);
            next+=4;
            if(op==0xe8)push(c,next);
            next+=(uint64_t)(int64_t)(int32_t)v;
        }else if((op==0x8b || op==0x89 || op==0x8d) && code[pos]<0xc0){
            width=(rex&8)?8:4;
            c->cur=next;
            c->code_end=c->ip+8;
            c->rex=rex&15;
            rm=decode(c,&reg,&group,width);
            next=c->cur;
            v=address(c,rm);
            if(op==0x89)store(c,v,width,c->r[reg]);
            else{
                if(op==0x8b)v=load(c,v,width,RYZ_READ);
                if(!c->fault)c->r[reg]=v&mask(width);
            }
        }else break;
        c->result->last_rip=c->ip;
        done++;
        if(c->fault)break;
        c->ip=next;
    }
    return done;
}
#endif
