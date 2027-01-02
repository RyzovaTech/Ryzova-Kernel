/* SPDX-License-Identifier: GPL-3.0-only */
/* Separate address reservations from committed storage for -large.
 * Slot boundaries are never crossed. Only committed data pages are
 * accessible, with the same live and cumulative caps as VirtualAlloc. */
static void
cli_drop_reservation(Cli *c,CliReservation *r)
{
    unsigned i;
    for(i=0;i<r->pages;i++)if(r->data[i]){
        free(r->data[i]);
        c->vm_live-=SPage;
    }
    free(r->data);free(r->protection);
    memset(r,0,sizeof *r);
}

static int
cli_reserved_io(Cli *c,uint64_t offset,unsigned char *buf,size_t len,unsigned right)
{
    CliReservation *r=&c->reserved[offset/CliSpan];
    unsigned at=(unsigned)(offset%CliSpan),end,i;
    if(right==CW_X || at>=r->pages*SPage || len>r->pages*SPage-at)return 0;
    end=at+(unsigned)len;
    for(i=at/SPage;i*SPage<end;i++)
        if(!r->data[i] || (right==CW_W && r->protection[i]!=4))return 0;
    while(buf && at<end){
        unsigned n=SPage-at%SPage;
        unsigned char *p=r->data[at/SPage]+at%SPage;
        if(n>end-at)n=end-at;
        if(right==CW_W)memcpy(p,buf,n);
        else memcpy(buf,p,n);
        at+=n;buf+=n;
    }
    return 1;
}

static int
cli_reserve(Scale *s,uint64_t *a,uint64_t *result,int release)
{
    Cli *c=s->cli;
    unsigned type=(unsigned)a[2],i,first,last,n=0;
    uint64_t off=a[0]-CliReserveBase;
    CliReservation *r;
    if(!release && type==0x2000){
        if(a[0] || !a[1] || a[1]>CliSpan || ((unsigned)a[3]!=1 && (unsigned)a[3]!=4))
            return cli_file_error(s,result,0,87);
        for(i=0;i<CliReservations;i++)if(!c->reserved[i].data)break;
        if(i==CliReservations)return cli_file_error(s,result,0,8);
        r=&c->reserved[i];
        n=((unsigned)a[1]+SPage-1)/SPage;
        /* Cap cumulative page-table work even for repeated reserve/release. */
        if(n>1024U*1024*1024/SPage-c->reserve_work)return CW_BOUNDS;
        c->reserve_work+=n;
        r->data=calloc(n,sizeof *r->data);
        if(!r->data)return cli_file_error(s,result,0,8);
        r->protection=calloc(n,1);
        if(!r->protection){
            free(r->data);r->data=NULL;
            return cli_file_error(s,result,0,8);
        }
        r->pages=n;
        *result=CliReserveBase+(uint64_t)i*CliSpan;
        return CW_OK;
    }
    if(off/CliSpan>=CliReservations)return cli_file_error(s,result,0,487);
    r=&c->reserved[off/CliSpan];
    off%=CliSpan;
    if(!r->data || off>=r->pages*SPage || a[1]>r->pages*SPage-off)
        return cli_file_error(s,result,0,487);
    if(release && type==0x8000 && !off && !a[1]){
        cli_drop_reservation(c,r);
        *result=1;
        return CW_OK;
    }
    if(!a[1] || (release?type!=0x4000:(type!=0x1000 || ((unsigned)a[3]!=2 && (unsigned)a[3]!=4))))
        return cli_file_error(s,result,0,87);
    first=(unsigned)off/SPage;
    last=((unsigned)(off+a[1])+SPage-1)/SPage;
    if(release){
        for(i=first;i<last;i++)if(r->data[i]){
            free(r->data[i]);r->data[i]=NULL;c->vm_live-=SPage;
        }
        *result=1;
        return CW_OK;
    }
    for(i=first;i<last;i++)if(!r->data[i])n+=SPage;
    if(n>CliVmLimit-c->vm_live)return cli_file_error(s,result,0,8);
    if(n>4*CliVmLimit-c->vm_work)return CW_BOUNDS;
    for(i=first;i<last;i++)if(!r->data[i]){
        r->data[i]=calloc(1,SPage);
        if(!r->data[i])return CW_MEMORY; /* stop and release the entire guest */
        c->vm_live+=SPage;c->vm_work+=SPage;
    }
    memset(r->protection+first,(unsigned)a[3],last-first);
    if(c->vm_peak<c->vm_live)c->vm_peak=c->vm_live;
    *result=a[0]-off%SPage;
    return CW_OK;
}
