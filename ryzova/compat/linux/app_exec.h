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
        /* Reserve eight bytes for REX + opcode + ModRM + SIB + disp32.
         * Two-byte loads below check for one additional byte. At an
         * edge the scalar decoder resolves the next page normally. */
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
        else if(op==0x0f && code[pos]>=0x80 && code[pos]<=0x8f){
            /* Near conditional branches have a signed rel32 displacement.
             * The eight-byte guard also covers a leading REX byte. */
            unsigned cc=code[pos++];
            next+=5;
            if(condition(c,cc)){
                v=code[pos]|((uint64_t)code[pos+1]<<8)|
                  ((uint64_t)code[pos+2]<<16)|((uint64_t)code[pos+3]<<24);
                next+=(uint64_t)(int64_t)(int32_t)v;
            }
        }else if(!rex && op==0xf3 && code[pos]==0x0f &&
                 code[pos+1]==0x1e && code[pos+2]==0xfa){
            next+=3; /* ENDBR64, the same no-op as the scalar path. */
        }else if(op==0xe8 || op==0xe9){
            v=code[pos]|((uint64_t)code[pos+1]<<8)|
              ((uint64_t)code[pos+2]<<16)|((uint64_t)code[pos+3]<<24);
            next+=4;
            if(op==0xe8)push(c,next);
            next+=(uint64_t)(int64_t)(int32_t)v;
        }else if(op==0x63 || (op==0x0f && bytes-pos>=7 &&
                 (code[pos]==0xb6 || code[pos]==0xb7 || code[pos]==0xbe || code[pos]==0xbf))){
            /* MOVSXD, MOVZX and MOVSX. The high byte registers are
             * available only without REX. A failed read leaves dst intact. */
            unsigned src=4;
            if(op==0x0f){
                op=code[pos];
                next++;
                src=(op&1)?2:1;
            }
            c->cur=next;
            c->code_end=next+6;
            c->rex=rex&15;
            c->rex_present=rex!=0;
            rm=decode(c,&reg,&group,src);
            next=c->cur;
            v=get(c,rm,src);
            if(op==0x63)v=(uint64_t)(int64_t)(int32_t)v;
            if(op==0xbe)v=(uint64_t)(int64_t)(int8_t)v;
            if(op==0xbf)v=(uint64_t)(int64_t)(int16_t)v;
            if(!c->fault)c->r[reg]=v&mask((rex&8)?8:4);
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
