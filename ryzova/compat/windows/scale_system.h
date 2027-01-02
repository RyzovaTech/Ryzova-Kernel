/* SPDX-License-Identifier: GPL-3.0-only */
/* Dynamic lookups have their own token range. Never expand the guest IAT
 * and never resolve arbitrary host library names or host pointers. */
#define CliDynamicBase (CW_CRT_RETURN+256)
static int
cli_nt_name(char *name)
{
    static char *names[]={
        "RtlGetVersion","RtlNtStatusToDosError","NtDeviceIoControlFile",
        "NtQueryInformationFile","NtSetInformationFile","NtQueryVolumeInformationFile",
        "NtQueryDirectoryFile","NtQuerySystemInformation","NtQueryInformationProcess"
    };
    unsigned i;
    for(i=0;i<sizeof names/sizeof names[0];i++)if(!strcmp(name,names[i]))return 1;
    return 0;
}

static uint64_t
cli_dynamic(Cli *c,uint64_t module,char *name)
{
    static char *sync[]={
        "InitializeConditionVariable","WakeConditionVariable","WakeAllConditionVariable",
        "InitializeSRWLock","AcquireSRWLockExclusive","ReleaseSRWLockExclusive",
        "TryAcquireSRWLockExclusive","InitOnceExecuteOnce","InitializeCriticalSectionEx"
    };
    unsigned i;
    char *dll;
    ScaleSlot *slot;
    if(module==CliNt && cli_nt_name(name))dll="ntdll.dll";
    else if(module==CliKernel){
        for(i=0;i<sizeof sync/sizeof sync[0];i++)if(!strcmp(name,sync[i]))break;
        if(i==sizeof sync/sizeof sync[0])return 0;
        dll="kernel32.dll";
    }else return 0;
    for(i=0;i<c->dynamic_count;i++)
        if(!strcmp(c->dynamic[i].module,dll) && !strcmp(c->dynamic[i].name,name))break;
    if(i==c->dynamic_count){
        if(i==sizeof c->dynamic/sizeof c->dynamic[0])return 0;
        slot=&c->dynamic[c->dynamic_count++];
        strcpy(slot->module,dll);strcpy(slot->name,name);
        slot->api=SCli;
    }
    return CliDynamicBase+16U*i;
}

static int
cli_nt(Scale *s,char *name,uint64_t *a,uint64_t *result)
{
    unsigned char info[284];
    unsigned n;
    if(!cli_nt_name(name))return CW_UNIMPLEMENTED;
    if(!strcmp(name,"RtlGetVersion")){
        if(!transfer(s,a[0],info,4,CW_R))return CW_MEMORY;
        n=rd_u32(info);
        if(n!=276 && n!=284){*result=0xc000000dU;return CW_OK;}
        memset(info+4,0,n-4);
        putle(info+4,s->win.peb.os_major_version,4);
        putle(info+12,19045,4);putle(info+16,2,4);
        if(n==284)info[282]=1;
        if(!transfer(s,a[0],info,n,CW_W))return CW_MEMORY;
        *result=0;
    }else if(!strcmp(name,"RtlNtStatusToDosError")){
        switch((unsigned)a[0]){
        case 0:*result=0;break;
        case 0xc000000dU:*result=87;break;
        case 0xc0000022U:*result=5;break;
        case 0xc00000bbU:*result=50;break;
        default:*result=317;break;
        }
    }else *result=0xc00000bbU; /* STATUS_NOT_SUPPORTED, never forward NT operations. */
    return CW_OK;
}

/* Process-local Winsock initialization and byte-order helpers. The
 * virtual network stays offline. No service creates a host socket. */
static int
cli_winsock(Scale *s,char *name,uint64_t *a,uint64_t *result)
{
    unsigned char data[408];
    unsigned x=(unsigned)a[0];
    if(!strcmp(name,"WSAStartup")){
        if((x&65535)!=0x202){*result=10092;return CW_OK;}
        memset(data,0,sizeof data);
        putle(data,0x02020202U,4);
        strcpy((char *)data+16,"Ryzova Winsock 2.2");
        strcpy((char *)data+273,"Offline");
        if(!transfer(s,a[1],data,sizeof data,CW_W))return CW_MEMORY;
        s->cli->winsock++;
        *result=0;
    }else if(!strcmp(name,"WSACleanup")){
        if(!s->cli->winsock)return cli_file_error(s,result,UINT32_MAX,10093);
        s->cli->winsock--;*result=0;
    }else if(!strcmp(name,"WSAGetLastError"))*result=s->win.teb.last_error;
    else if(!strcmp(name,"WSASetLastError")){s->win.teb.last_error=x;*result=0;}
    else if(!strcmp(name,"socket"))
        return cli_file_error(s,result,UINT64_MAX,s->cli->winsock?10050:10093);
    else if(!strcmp(name,"htons") || !strcmp(name,"ntohs"))*result=((x&255)<<8)|((x>>8)&255);
    else if(!strcmp(name,"htonl") || !strcmp(name,"ntohl"))
        *result=(x>>24)|((x>>8)&0xff00)|((x<<8)&0xff0000)|(x<<24);
    else return CW_UNIMPLEMENTED;
    return CW_OK;
}

/* Compare major, minor and service pack as a single ordered version.
 * Restrict mixed operators and other attributes to explicit errors. */
static int
cli_verify_version(Scale *s,uint64_t *a,uint64_t *result)
{
    unsigned char info[284];
    unsigned mask=(unsigned)a[1],i,op=0;
    unsigned order[4]={1,0,5,4};
    unsigned requested[4],have[4];
    int cmp=0;
    if(!transfer(s,a[0],info,sizeof info,CW_R))return CW_MEMORY;
    if(rd_u32(info)!=sizeof info || !mask || (mask&~0x33U))return cli_file_error(s,result,0,87);
    requested[0]=rd_u32(info+4);requested[1]=rd_u32(info+8);
    requested[2]=rd_u16(info+276);requested[3]=rd_u16(info+278);
    have[0]=s->win.peb.os_major_version;have[1]=have[2]=have[3]=0;
    for(i=0;i<4;i++)if(mask&(1U<<order[i])){
        unsigned cond=(unsigned)(a[2]>>(3*order[i]))&7;
        if(!cond || cond>5 || (op && cond!=op))return cli_file_error(s,result,0,87);
        op=cond;
        if(!cmp && have[i]!=requested[i])cmp=have[i]>requested[i]?1:-1;
    }
    if((op==1 && !cmp) || (op==2 && cmp>0) || (op==3 && cmp>=0) ||
       (op==4 && cmp<0) || (op==5 && cmp<=0)){*result=1;return CW_OK;}
    return cli_file_error(s,result,0,1150);
}
