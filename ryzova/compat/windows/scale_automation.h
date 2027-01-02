/* SPDX-License-Identifier: GPL-3.0-only */
/* OleAut32 Automation strings carry a byte count just before their data.
 * Use a distinct allocation kind and check this guest-writable prefix. */
enum { CliBstr=1 };

static int
cli_bstr_length(Scale *s,uint64_t at,unsigned *len)
{
    uint64_t offset=at-CliHeap;
    CliBlock *b;
    if(!at){*len=0;return CW_OK;}
    if(offset%CliLimit!=4 || offset/CliLimit>=CliBlocks)return CW_API;
    b=&s->cli->blocks[(unsigned)(offset/CliLimit)];
    if(b->kind!=CliBstr || !b->data)return CW_API;
    *len=rd_u32(b->data);
    if((*len&1) || *len>b->length-6)return CW_API;
    return CW_OK;
}

static int
cli_bstr_new(Scale *s,uint64_t src,unsigned units,uint64_t *value)
{
    uint64_t x[4];
    unsigned char bytes[4];
    int rc;
    if(units>32767)return CW_BOUNDS;
    x[0]=CliHeapID;x[1]=0;x[2]=units*2+6;x[3]=0;
    rc=cli_allocate(s,"HeapAlloc",x,value,CliBstr);
    if(rc || !*value)return rc;
    putle(bytes,units*2,4);
    if(!transfer(s,*value,bytes,4,CW_W))return CW_MEMORY;
    *value+=4;
    if(src && units){
        uint64_t args[3];
        args[0]=*value;args[1]=src;args[2]=units*2;
        return cli_crt_memory(s,"memmove",args,value);
    }
    return CW_OK;
}

static int
cli_bstr_free(Scale *s,uint64_t at)
{
    uint64_t x[4],result;
    if(!at)return CW_OK;
    x[0]=CliHeapID;x[1]=0;x[2]=at-4;x[3]=0;
    return cli_allocate(s,"HeapFree",x,&result,CliBstr);
}

static int
cli_variant_scalar(unsigned type)
{
    return type<=8 || type==10 || type==11 || (type>=16 && type<=23) || type==64;
}

static int
cli_automation(Scale *s,char *f,uint64_t *a,uint64_t *result)
{
    unsigned char b[24],old[24];
    unsigned n;
    int rc;
    *result=0;
    if(!strcmp(f,"SysAllocStringLen"))return cli_bstr_new(s,a[0],(unsigned)a[1],result);
    if(!strcmp(f,"SysAllocString")){
        if(!a[0])return CW_OK;
        for(n=0;n<=32767;n++){
            if(s->cli->crt.work>CliReadLimit-2)return CW_BOUNDS;
            s->cli->crt.work+=2;
            if(!transfer(s,a[0]+2*n,b,2,CW_R))return CW_MEMORY;
            if(!rd_u16(b))return cli_bstr_new(s,a[0],n,result);
        }
        return CW_BOUNDS;
    }
    if(!strcmp(f,"SysStringLen")){
        rc=cli_bstr_length(s,a[0],&n);
        if(!rc)*result=n/2;
        return rc;
    }
    if(!strcmp(f,"SysFreeString"))return cli_bstr_free(s,a[0]);
    if(strcmp(f,"VariantCopy") && strcmp(f,"VariantClear"))return CW_UNIMPLEMENTED;
    if(!transfer(s,a[0],old,24,CW_R) || !transfer(s,a[0],NULL,24,CW_W))return CW_MEMORY;
    if(!cli_variant_scalar(rd_u16(old)))return CW_API;
    memset(b,0,sizeof b);
    if(!strcmp(f,"VariantCopy")){
        if(a[0]==a[1])return CW_OK;
        if(!transfer(s,a[1],b,24,CW_R))return CW_MEMORY;
        if(!cli_variant_scalar(rd_u16(b)))return CW_API;
        if(rd_u16(b)==8 && rd_u64(b+8)){
            uint64_t copy;
            rc=cli_bstr_length(s,rd_u64(b+8),&n);
            if(rc)return rc;
            rc=cli_bstr_new(s,rd_u64(b+8),n/2,&copy);
            if(rc)return rc;
            if(!copy){*result=0x8007000eU;return CW_OK;}
            putle(b+8,copy,8);
        }
    }
    if(rd_u16(old)==8){
        rc=cli_bstr_free(s,rd_u64(old+8));
        if(rc)return rc;
    }
    return transfer(s,a[0],b,24,CW_W)?CW_OK:CW_MEMORY;
}
