/* SPDX-License-Identifier: GPL-3.0-only */
/* K3 first-page admission, shared by ryzwork and the native runners.
 * Freestanding AMD64 images only. The caller supplies min(file,4096)
 * bytes. No host pointer, import, service or executable mapping is granted. */
#ifndef RYZ_DEMAND_H
#define RYZ_DEMAND_H
typedef struct DemandImage DemandImage;
struct DemandImage {
    RyzMemWord entry;
    PgSegment loads[RyzMemRegions];
    unsigned count;
};

static unsigned
dm16(const unsigned char *p)
{
    return p[0] | (unsigned)p[1]<<8;
}

static unsigned
dm32(const unsigned char *p)
{
    return dm16(p) | dm16(p+2)<<16;
}

static RyzMemWord
dm64(const unsigned char *p)
{
    return dm32(p) | (RyzMemWord)dm32(p+4)<<32;
}

/* Only the page-rounded spans reserve virtual space. Permissions and
 * file backing stop at the exact byte boundary. */
static int
dm_add(DemandImage *image,RyzMemSpace *map,RyzMemWord length,RyzMemWord va,
       RyzMemWord bytes,RyzMemWord off,RyzMemWord raw,unsigned rights)
{
    RyzMemWord rounded;
    PgSegment *r;
    unsigned i;

    if(va<65536 || va%PgSize || va>=0x7fff00000000ULL ||
       !bytes || bytes>0x7fff00000000ULL-va || raw>bytes ||
       off>length || raw>length-off || !rights || image->count>=RyzMemRegions)
        return 0;
    for(i=0;i<image->count;i++){
        r=&image->loads[i];
        if(raw && r->file_bytes && off<r->file_offset+r->file_bytes && r->file_offset<off+raw)
            return 0;
    }
    rounded=(bytes+PgSize-1)&~(RyzMemWord)(PgSize-1);
    if(!ryzmem_map(map,va,rounded,rights))return 0;
    r=&image->loads[image->count++];
    r->map_start=r->address=va;
    r->map_end=va+rounded;
    r->file_offset=off;
    r->file_bytes=raw;
    r->memory_bytes=bytes;
    r->flags=((rights&RyzMemRead)?PgR:0) | ((rights&RyzMemWrite)?PgW:0) |
             ((rights&RyzMemExec)?PgX:0);
    return 1;
}

/* Console PE32+ at its preferred base. Only the explicit private linker may take
 * images with directories. It validates their contents before pg_start. */
enum { DmPlain, DmClient, DmLibrary };
static int
dm_pe(DemandImage *image,const unsigned char *h,RyzMemWord length,int kind)
{
    RyzMemSpace map;
    RyzMemWord base,va;
    unsigned pe,count,headers,entry,size,i,flags,rights,rva,bytes,raw,off,align;
    const unsigned char *o,*s;
    int backed=0;

    if(length<64 || h[0]!='M' || h[1]!='Z')return 0;
    pe=dm32(h+60);
    if(pe<64 || pe>PgSize-264 || pe+264>length || dm32(h+pe)!=0x4550 ||
       dm16(h+pe+4)!=0x8664 || dm16(h+pe+20)!=240 ||
       (dm16(h+pe+22)&0x3002)!=(kind==DmLibrary?0x2002:2))return 0;
    count=dm16(h+pe+6);
    o=h+pe+24;
    entry=dm32(o+16);
    base=dm64(o+24);
    size=dm32(o+56);
    headers=dm32(o+60);
    align=dm32(o+36);
    if(!count || count>16 || dm16(o)!=0x20b || dm16(o+68)!=3 ||
       dm32(o+32)!=PgSize || align<512 || align>PgSize || (align&(align-1)) ||
       !size || size%PgSize || base%65536 || base>=0x7fff00000000ULL ||
       size>0x7fff00000000ULL-base || headers>PgSize || headers%align ||
       headers<pe+264+40*count || dm32(o+108)>16)return 0;
    for(i=0;i<16;i++){
        rva=dm32(o+112+8*i);
        bytes=dm32(o+116+8*i);
        if(!rva && !bytes)continue;
        if(kind==DmPlain || i>=dm32(o+108) || !rva || !bytes ||
           rva>=size || bytes>size-rva ||
           (i!=1 && i!=12 && i!=13 && !(kind==DmLibrary && (i==0 || i==5)) &&
            !(i==3 && dm32(o+216))))return 0;
    }
    if(dm32(o+152) && (dm16(h+pe+22)&1))return 0;
    if(kind==DmLibrary && (entry || !dm32(o+112)))return 0;
    if(kind==DmClient && !dm32(o+120) && !dm32(o+216))return 0;
    ryzmem_space(&map,size);
    if(!dm_add(image,&map,length,base,headers,0,headers,RyzMemRead))return 0;
    for(i=0;i<count;i++){
        s=o+240+i*40;
        bytes=dm32(s+8);
        rva=dm32(s+12);
        raw=dm32(s+16);
        off=dm32(s+20);
        flags=dm32(s+36);
        rights=((flags&0x40000000U)?RyzMemRead:0) |
               ((flags&0x80000000U)?RyzMemWrite:0) |
               ((flags&0x20000000U)?RyzMemExec:0);
        va=base+rva;
        if(!bytes || rva>=size || bytes>size-rva || raw>size-rva ||
           (raw && (off%align || raw%align)) || dm32(s+24) || dm16(s+32) ||
           !dm_add(image,&map,length,va,bytes>raw?bytes:raw,off,raw,rights))
            return 0;
        if((rights&RyzMemExec) && entry>=rva && entry-rva<raw && entry-rva<bytes)
            backed=1;
    }
    image->entry=base+entry;
    if(kind==DmLibrary)return 1;
    return backed && ryzmem_access(&map,image->entry,1,RyzMemExec);
}

/* Thin fixed-address Mach-O. Accept LC_SEGMENT_64 plus a single LC_MAIN.
 * No dyld, relocation records, chained fixups or imported entry points. */
static int
dm_mach(DemandImage *image,const unsigned char *h,RyzMemWord length)
{
    RyzMemSpace map;
    RyzMemWord va,bytes,off,raw,entry=0,text=0,text_bytes=0,guard=0,start,n;
    unsigned count,end,at,i,j,size,kind,rights,sections,flags;
    const unsigned char *cmd,*sec;

    if(length<32 || dm32(h)!=0xfeedfacfU || dm32(h+4)!=0x01000007U ||
       dm32(h+8)!=3 || dm32(h+12)!=2 || (dm32(h+24)&~1U) || dm32(h+28))
        return 0;
    count=dm32(h+16);
    if(!count || count>19 || dm32(h+20)>PgSize-32)return 0;
    end=32+dm32(h+20);
    if(end>length)return 0;
    ryzmem_space(&map,ryzmem_bytes(RyzMemMaxMiB));
    at=32;
    for(i=0;i<count;i++){
        if(end-at<8)return 0;
        cmd=h+at;
        kind=dm32(cmd);
        size=dm32(cmd+4);
        if(size<8 || size>end-at)return 0;
        at+=size;
        if(kind==0x80000028U){
            if(entry || size!=24 || dm64(cmd+16))return 0;
            entry=dm64(cmd+8);
            if(entry<end)return 0;
            continue;
        }
        if(kind!=0x19 || size<72)return 0;
        va=dm64(cmd+24);
        bytes=dm64(cmd+32);
        off=dm64(cmd+40);
        raw=dm64(cmd+48);
        rights=dm32(cmd+60);
        sections=dm32(cmd+64);
        if(sections>32 || size!=72+80*sections || dm32(cmd+68) ||
           dm32(cmd+56)!=rights || off%PgSize || bytes%PgSize)return 0;
        if(!va){
            if(i || !bytes || rights || sections || raw || off ||
               memcmp(cmd+8,"__PAGEZERO",11))return 0;
            guard=bytes;
            continue;
        }
        if(va<guard || !dm_add(image,&map,length,va,bytes,off,raw,rights))return 0;
        if(rights&RyzMemExec){
            if(text || off || raw<end || memcmp(cmd+8,"__TEXT",7))return 0;
            text=va;
            text_bytes=raw;
        }
        for(j=0;j<sections;j++){
            sec=cmd+72+80*j;
            start=dm64(sec+32);
            n=dm64(sec+40);
            flags=dm32(sec+64)&255;
            if(memcmp(sec+16,cmd+8,16) || dm32(sec+56) || dm32(sec+60) ||
               start<va || n>bytes || start-va>bytes-n)return 0;
            if(flags==1){
                if(dm32(sec+48) || start-va<raw)return 0;
            }else if(flags || n>raw || start-va>raw-n || off+(start-va)!=dm32(sec+48))
                return 0;
        }
    }
    if(at!=end || !text || !entry || entry>=text_bytes)return 0;
    image->entry=text+entry;
    return ryzmem_access(&map,image->entry,1,RyzMemExec);
}

static int
dm_plan(DemandImage *image,int mac,const unsigned char *h,RyzMemWord length)
{
    memset(image,0,sizeof *image);
    return mac?dm_mach(image,h,length):dm_pe(image,h,length,DmPlain);
}
#endif
