/* SPDX-License-Identifier: GPL-3.0-only */
/* Synchronous INIT_ONCE. Zero means uninitialized, one means busy.
 * A completed word stores the aligned guest context with bit 1 set.
 * Recursive, contended and asynchronous waits are outside this profile. */
#define CliOnceReturn (CW_CRT_RETURN+16)
static int
cli_once(Scale *s,char *name,uint64_t *a,uint64_t *result)
{
    unsigned char b[8];
    CwMachine *m=&s->machine;
    CliTask *t=&s->cli->tasks[s->cli->current];
    CliOnce *call;
    uint64_t state,sp=m->r[4];
    unsigned flags=(unsigned)a[1];
    int begin=!strcmp(name,"InitOnceBeginInitialize");
    if((a[0]&7) || !transfer(s,a[0],b,8,CW_R) || !transfer(s,a[0],NULL,8,CW_W))return CW_MEMORY;
    state=rd_u64(b);
    *result=1;
    if(!strcmp(name,"InitOnceComplete")){
        if(state!=1 || (flags!=0 && flags!=4) || (a[2]&3) || (flags && a[2]))
            return cli_file_error(s,result,0,87);
        putle(b,flags?0:a[2]|2,8);
        return transfer(s,a[0],b,8,CW_W)?CW_OK:CW_MEMORY;
    }
    if(begin && flags>1)return cli_file_error(s,result,0,87);
    if(a[3] && !transfer(s,a[3],NULL,8,CW_W))return CW_MEMORY;
    if((state&3)==2){
        putle(b,state-2,8);
        if(a[3] && !transfer(s,a[3],b,8,CW_W))return CW_MEMORY;
        if(begin && !storecount(s,a[2],0))return CW_MEMORY;
        return CW_OK;
    }
    if(begin && flags)return cli_file_error(s,result,0,31);
    if(state)return CW_API;
    putle(b,1,8);
    if(!transfer(s,a[0],b,8,CW_W))return CW_MEMORY;
    if(begin)return storecount(s,a[2],1)?CW_OK:CW_MEMORY;

    /* Invoke the guest initializer with 32 bytes of shadow space,
     * a return token and an eight-byte context output on its own stack. */
    if(t->depth==CliOnceDepth)return CW_BOUNDS;
    if(sp<m->stack_base+2*SPage+48 || !transfer(s,a[1],NULL,1,CW_X) ||
       !transfer(s,sp,b,8,CW_R))return CW_MEMORY;
    call=&t->once[t->depth++];
    call->ret=rd_u64(b);call->sp=sp;call->at=a[0];call->out=a[3];
    putle(b,CliOnceReturn,8);
    if(!transfer(s,sp-48,b,8,CW_W))return CW_MEMORY;
    putle(b,0,8);
    if(!transfer(s,sp-8,b,8,CW_W))return CW_MEMORY;
    m->ip=a[1];m->r[4]=sp-48;m->r[2]=a[2];m->r[8]=sp-8;
    return CW_CRT_PENDING;
}

static int
cli_once_return(Scale *s)
{
    CwMachine *m=&s->machine;
    CliTask *t=&s->cli->tasks[s->cli->current];
    CliOnce *call;
    unsigned char b[8];
    uint64_t state=0;
    if(!t->depth)return CW_ABI;
    call=&t->once[--t->depth];
    if(m->r[4]!=call->sp-40)return CW_ABI;
    if(!transfer(s,call->at,b,8,CW_R) || rd_u64(b)!=1)return CW_API;
    if((uint32_t)m->r[0]){
        if(!transfer(s,call->sp-8,b,8,CW_R))return CW_MEMORY;
        if(rd_u64(b)&3)return CW_API;
        if(call->out && !transfer(s,call->out,b,8,CW_W))return CW_MEMORY;
        state=rd_u64(b)|2;
    }
    putle(b,state,8);
    if(!transfer(s,call->at,b,8,CW_W))return CW_MEMORY;
    m->r[0]=state!=0;m->r[4]=call->sp+8;m->ip=call->ret;
    if(call->ret>=CW_TLS_RETURN)return cw_bootstrap_return(m,call->ret,call->sp);
    return CW_OK;
}
