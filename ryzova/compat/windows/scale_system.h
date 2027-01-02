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
        "SleepConditionVariableCS","InitializeConditionVariable","WakeConditionVariable","WakeAllConditionVariable",
        "InitializeSRWLock","AcquireSRWLockExclusive","ReleaseSRWLockExclusive",
        "TryAcquireSRWLockExclusive","AcquireSRWLockShared","ReleaseSRWLockShared",
        "TryAcquireSRWLockShared","InitOnceExecuteOnce","InitializeCriticalSectionEx"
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

/* Only handles already opened in the private file table are eligible.
 * Use the same synthetic metadata as GetFileInformationByHandleEx. */
static int
cli_nt_info(Scale *s,int volume,uint64_t *a,uint64_t *result)
{
    unsigned char b[104+2*CW_PATH_LIMIT],ios[16];
    unsigned len=(unsigned)a[3],i,n=0;
    uint64_t kind,size;
    CliInputs *fs=s->cli->files;
    CliOpen *h=fs?cli_handle(fs,a[0],CliDisk):NULL;
    CliNode *node;
    if(!cli_args(s,&kind,1))return CW_ABI;
    if(!h){*result=0xc0000008U;return CW_OK;}
    node=&fs->nodes[h->node];
    memset(b,0,sizeof b);
    *result=0;
    if(volume && (unsigned)kind==4){ /* FileFsDeviceInformation */
        putle(b,7,4);n=8;
    }else if(volume && (unsigned)kind==1){ /* FileFsVolumeInformation */
        putle(b+8,1,4);n=18;
    }else if(!volume && (unsigned)kind==18 && len>=100){ /* FileAllInformation */
        size=node->file?node->file->size:0;
        for(i=0;i<32;i+=8)putle(b+i,cli_timestamp(node,i/8),8);
        putle(b+32,cli_attrs(node),4);
        putle(b+40,(size+4095U)&~UINT64_C(4095),8);putle(b+48,size,8);
        b[56]=1;b[61]=!node->file;
        putle(b+64,h->node+1,8);
        putle(b+76,0x80|h->readable|(h->writable<<1),4);
        putle(b+80,h->cursor->position,8);
        putle(b+100,'\\',2);
        for(i=0;node->path[i];i++)
            putle(b+102+2*i,node->path[i]=='/'?'\\':node->path[i],2);
        putle(b+96,2*(i+1),4);
        n=102+2*i;
        if(n>len){n=len;*result=0x80000005U;} /* name was truncated */
    }else *result=!volume && (unsigned)kind==18?0xc0000004U:0xc00000bbU;
    if(n>len){n=0;*result=0xc0000004U;}
    if(!transfer(s,a[1],NULL,16,CW_W) || (n && !transfer(s,a[2],b,n,CW_W)))return CW_MEMORY;
    putle(ios,*result,8);putle(ios+8,n,8);
    if(!transfer(s,a[1],ios,sizeof ios,CW_W))return CW_MEMORY;
    return CW_OK;
}

static int
cli_nt(Scale *s,char *name,uint64_t *a,uint64_t *result)
{
    unsigned char info[284];
    unsigned n;
    if(!cli_nt_name(name))return CW_UNIMPLEMENTED;
    if(!strcmp(name,"NtQueryVolumeInformationFile") || !strcmp(name,"NtQueryInformationFile"))
        return cli_nt_info(s,!strcmp(name,"NtQueryVolumeInformationFile"),a,result);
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
        case 0xc0000008U:*result=6;break;
        case 0xc000000dU:*result=87;break;
        case 0xc0000011U:*result=38;break;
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

/* Guest-only completion packets. No kernel handles, file associations
 * or host I/O. A port number is never reissued in the same process. */
#define CliPortBase UINT64_C(0x600000500)
/* Reserve one packet for the resumed task before it can be stolen.
 * Recheck all guest destinations at delivery, even after a wait. */
static int
cli_deliver(Scale *s,CliPort *p,CliTask *task)
{
    unsigned char b[32];
    uint64_t *dst=task->completion;
    CliPacket *packet=&p->queue[p->head];
    if(task->extended){
        memset(b,0,sizeof b);
        putle(b,packet->key,8);putle(b+8,packet->overlapped,8);
        putle(b+24,packet->bytes,4);
        if(!transfer(s,dst[0],b,sizeof b,CW_W) || !storecount(s,dst[2],1))return CW_MEMORY;
    }else{
        if(!storecount(s,dst[0],packet->bytes))return CW_MEMORY;
        putle(b,packet->key,8);
        if(!transfer(s,dst[1],b,8,CW_W))return CW_MEMORY;
        putle(b,packet->overlapped,8);
        if(!transfer(s,dst[2],b,8,CW_W))return CW_MEMORY;
    }
    p->head=(p->head+1)%CliPackets;
    p->count--;
    return CW_OK;
}

static int
cli_port(Scale *s,char *name,uint64_t *a,uint64_t *result)
{
    Cli *c=s->cli;
    CliPort *p;
    CliPacket *packet;
    CliTask *task=&c->tasks[c->current];
    uint64_t extra[2],index=a[0]-CliPortBase;
    unsigned i;
    unsigned char zero[8]={0};
    int ex=!strcmp(name,"GetQueuedCompletionStatusEx");
    *result=1;
    if(!strcmp(name,"CreateIoCompletionPort")){
        if(a[0]!=UINT64_MAX || a[1] || a[2])return cli_file_error(s,result,0,87);
        if(c->ports==CliPorts)return cli_file_error(s,result,0,8);
        *result=CliPortBase+c->ports;
        c->port[c->ports++].live=1;
        return CW_OK;
    }
    if(index>=c->ports || !c->port[index].live)return cli_file_error(s,result,0,6);
    p=&c->port[index];
    if(!strcmp(name,"CloseHandle")){
        for(i=0;i<=c->started;i++)if(c->tasks[i].wait==a[0])return CW_API;
        p->live=0;
    }else if(!strcmp(name,"PostQueuedCompletionStatus")){
        if(p->count==CliPackets)return cli_file_error(s,result,0,8);
        packet=&p->queue[(p->head+p->count++)%CliPackets];
        packet->bytes=(unsigned)a[1];packet->key=a[2];packet->overlapped=a[3];
        i=cli_wake(c,a[0],0);
        if(i)return cli_deliver(s,p,&c->tasks[i-1]);
    }else{
        if(!cli_args(s,extra,ex?2:1))return CW_ABI;
        if(ex && (!(unsigned)a[2] || (unsigned)extra[1]))return cli_file_error(s,result,0,87);
        if(!transfer(s,a[1],NULL,ex?32:4,CW_W) || (!ex && !transfer(s,a[2],NULL,8,CW_W)) ||
           !transfer(s,a[3],NULL,ex?4:8,CW_W))return CW_MEMORY;
        memcpy(task->completion,a+1,sizeof task->completion);
        task->extended=ex;
        if(p->count)return cli_deliver(s,p,task);
        if((unsigned)extra[0]==UINT32_MAX)return cli_block(c,a[0]);
        if((unsigned)extra[0])return CW_API;
        if(!transfer(s,a[3],zero,ex?4:8,CW_W))return CW_MEMORY;
        return cli_file_error(s,result,0,258);
    }
    return CW_OK;
}

/* Wait only with a singly held critical section. Sleepers are distinct
 * from lock entrants until wake, then reacquire before returning to x64. */
static int
cli_condition(Scale *s,char *name,uint64_t *a)
{
    Cli *c=s->cli;
    unsigned i,j;
    unsigned char b[8]={0};
    if((a[0]&7) || !transfer(s,a[0],NULL,8,CW_W))return CW_MEMORY;
    if(name[0]=='I'){
        for(i=0;i<=c->started;i++)if(c->tasks[i].condition==a[0])return CW_API;
        return transfer(s,a[0],b,8,CW_W)?CW_OK:CW_MEMORY;
    }
    if(!transfer(s,a[0],b,8,CW_R) || rd_u64(b))return CW_API;
    if(name[0]=='S'){
        CliTask *task=&c->tasks[c->current];
        if(!c->mt || (unsigned)a[2]!=UINT32_MAX || a[0]==a[1])return CW_API;
        for(j=0;j<CliLocks;j++)if(c->locks[j].at==a[1])break;
        if(j==CliLocks || c->locks[j].owner!=c->current || c->locks[j].depth!=1 ||
           cli_lock(s,"LeaveCriticalSection",a[1])!=CW_OK)return CW_API;
        task->condition=a[0];task->critical=a[1];
        return cli_block(c,UINT64_MAX);
    }
    for(i=0;i<=c->started;i++){
        CliTask *task=&c->tasks[i];
        if(task->condition!=a[0])continue;
        for(j=0;j<CliLocks;j++)if(c->locks[j].at==task->critical)break;
        if(j==CliLocks || task->wait!=UINT64_MAX)return CW_API;
        task->condition=0;
        if(c->locks[j].depth)task->wait=task->critical;
        else{
            c->locks[j].depth=1;c->locks[j].owner=i;
            task->wait=0;c->wakes++;
        }
        if(!strcmp(name,"WakeConditionVariable"))break;
    }
    return CW_OK;
}
