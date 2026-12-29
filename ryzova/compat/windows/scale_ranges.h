/* SPDX-License-Identifier: GPL-3.0-only */
/* Synchronous disk handles only. A guest OVERLAPPED is a pair of status
 * words, a 64-bit offset and a null event. No host lock or pointer escapes. */
static void
cli_release_ranges(CliInputs *fs,CliCursor *owner)
{
    unsigned i;
    for(i=0;i<CliRanges;i++)
        if(fs->ranges[i].owner==owner)fs->ranges[i].owner=NULL;
}

static int
cli_range_call(Scale *s,uint64_t *a,uint64_t *result,int lock)
{
    CliInputs *fs=s->cli->files;
    CliOpen *h=cli_handle(fs,a[0],CliDisk);
    CliRange *r,*slot=NULL;
    uint64_t x[2],len,start,end,ov;
    unsigned i,flags=(unsigned)a[1],exclusive=(flags&2)!=0;
    unsigned char b[32];
    if(!h)return cli_file_error(s,result,0,6);
    if(!h->readable && !h->writable)return cli_file_error(s,result,0,5);
    if(!cli_args(s,x,lock?2:1))return CW_ABI;
    if((lock && ((flags&~3U) || (unsigned)a[2])) || (!lock && flags))
        return cli_file_error(s,result,0,87);
    ov=x[lock?1:0];
    if(!transfer(s,ov,b,32,CW_R) || !transfer(s,ov,NULL,16,CW_W))return CW_MEMORY;
    if(rd_u64(b+24))return cli_file_error(s,result,0,50);
    start=rd_u64(b+16);
    len=lock?((x[0]<<32)|(unsigned)a[3]):((a[3]<<32)|(unsigned)a[2]);
    end=start+len;
    if(!len || end<=start || (start>>63))return cli_file_error(s,result,0,87);
    for(i=0;i<CliRanges;i++){
        r=&fs->ranges[i];
        if(!r->owner){
            if(lock && !slot)slot=r;
            continue;
        }
        if(r->node!=h->node || r->end<=start || end<=r->start)continue;
        if(!lock){
            /* When both kinds cover the exact range, release exclusive first. */
            if(r->owner==h->cursor && start==r->start && end==r->end &&
               (!slot || r->exclusive))slot=r;
        }else if(exclusive || (r->exclusive && r->owner!=h->cursor))
            return cli_file_error(s,result,0,(flags&1)?33:50);
    }
    if(!slot)return cli_file_error(s,result,0,lock?36:158);
    memset(b,0,16);
    if(!transfer(s,ov,b,16,CW_W))return CW_MEMORY;
    if(lock){
        slot->owner=h->cursor;
        slot->node=h->node;
        slot->start=start;
        slot->end=end;
        slot->exclusive=exclusive;
        fs->locks++;
    }else{
        slot->owner=NULL;
        fs->unlocks++;
    }
    *result=1;
    return CW_OK;
}

/* Duplicate handles share an open file description. Independent opens do
 * not. Shared locks prevent even their owner from writing the region. */
static int
cli_blocked(CliInputs *fs,CliOpen *h,uint64_t pos,unsigned n,int writing)
{
    unsigned i;
    if(!h || !n)return 0;
    for(i=0;i<CliRanges;i++){
        CliRange *r=&fs->ranges[i];
        if(r->owner && r->node==h->node && pos<r->end && pos+n>r->start &&
           (r->exclusive?r->owner!=h->cursor:writing))return 1;
    }
    return 0;
}

static int
cli_disk_io(Scale *s,CliOpen *h,uint64_t *a,uint64_t ov,uint64_t *result,int writing)
{
    CliInputs *fs=s->cli->files;
    unsigned char b[32];
    unsigned n=(unsigned)a[2],status=0;
    uint64_t pos;
    int rc;
    if(!transfer(s,a[3],NULL,4,CW_W))return CW_MEMORY;
    if(ov && (!transfer(s,ov,b,32,CW_R) || !transfer(s,ov,NULL,16,CW_W)))return CW_MEMORY;
    if(!storecount(s,a[3],0))return CW_MEMORY;
    if(!h)return cli_file_error(s,result,0,6);
    if(!(writing?h->writable:h->readable) || !fs->nodes[h->node].file)
        return cli_file_error(s,result,0,5);
    pos=h->cursor->position;
    if(ov){
        if(rd_u64(b+24))return cli_file_error(s,result,0,50);
        pos=rd_u64(b+16);
        if(pos>>63)return cli_file_error(s,result,0,87);
    }
    if(cli_blocked(fs,h,pos,n,writing))return cli_file_error(s,result,0,33);
    h->cursor->position=pos;
    rc=writing?cli_file_write(s,h,a[1],n):cli_file_read(s,a[0],a[1],&n);
    if(rc)return rc;
    if(ov){
        if(writing)fs->offset_writes++;
        else fs->offset_reads++;
        if(!writing && !n && (unsigned)a[2])status=0xc0000011U;
        putle(b,status,8);
        putle(b+8,n,8);
        if(!transfer(s,ov,b,16,CW_W))return CW_MEMORY;
        if(status)return cli_file_error(s,result,0,38);
    }
    *result=1;
    return storecount(s,a[3],n)?CW_OK:CW_MEMORY;
}
