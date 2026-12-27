/* SPDX-License-Identifier: GPL-3.0-only */
/* Internal to m8_start.c. Both execution profiles use the same decoder.
 * Keep a copied operand live for just one instruction, including SIMD
 * pairs and stores split across two physical pager frames. */
typedef struct ArmOperand ArmOperand;
struct ArmOperand {
    Mac21IO *io;
    Word at;
    unsigned int pending;
    unsigned char data[32];
};

static const unsigned char *
arm_load(ArmOperand *a,const Mac8Image *plan,unsigned char *arena,unsigned char *stack,
         Word at,unsigned int bytes,int services)
{
    if(!a->io)return guest_read(plan,arena,stack,at,bytes,services);
    if(bytes>sizeof a->data ||
       !a->io->transfer(a->io->context,at,a->data,bytes,Mac8Read))return 0;
    return a->data;
}

static unsigned char *
arm_store(ArmOperand *a,const Mac8Image *plan,unsigned char *arena,unsigned char *stack,
          Word at,unsigned int bytes,int services)
{
    if(!a->io)return guest_write(plan,arena,stack,at,bytes,services);
    if(!bytes || bytes>sizeof a->data || a->pending)return 0;
    a->at=at;
    a->pending=bytes;
    return a->data;
}

static int
arm_stack(Mac21IO *io,Thread *thread,Word sp)
{
    return io?(sp<=io->top && io->top-sp<=StackBytes):pt_span(thread,sp,0);
}

int
mac21_register(Mac21IO *io)
{
    OcRuntime *rt=malloc(sizeof *rt);
    if(!rt)return 0;
    memset(rt,0,sizeof *rt);
    rt->io=io;
    rt->used=OcNames*OcWidth;
    if(!oc_register_image(rt)){
        free(rt);
        return 0;
    }
    io->registered=rt->classes;
    io->objc=rt;
    return 1;
}

const char *
mac26_selector(Mac21IO *io,Word key)
{
    return io->objc?oc_string(io->objc,key):0;
}

int
mac21_call(Mac21IO *io,const char *name,Word *args,Word *result)
{
    int action;
    if(!io->objc)return 0;
    io->calls++;
    action=oc_call(io->objc,0,0,name,args,args[1],args[2],args[3],result);
    if(action==OcDispatch){
        io->messages++;
        return Mac21Tail;
    }
    return action==1?Mac21Return:0;
}
