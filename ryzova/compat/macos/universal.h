/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared by header routing and executable admission. No whole-container read. */
#ifndef RYZ_UNIVERSAL_H
#define RYZ_UNIVERSAL_H
#ifdef RYZ_PLAN9
typedef uvlong FatOffset;
#else
#ifdef MAC_PLAN9
typedef uvlong FatOffset;
#else
typedef unsigned long long FatOffset;
#endif
#endif
static unsigned
fat_be32(unsigned char *p)
{
    return (unsigned)p[0]<<24 | (unsigned)p[1]<<16 | (unsigned)p[2]<<8 | p[3];
}
static FatOffset
fat_be64(unsigned char *p)
{
    return (FatOffset)fat_be32(p)<<32 | fat_be32(p+4);
}

static int
fat_read(int fd,FatOffset off,unsigned char *buf,unsigned n)
{
    long got;
    while(n){
        got=pread(fd,buf,n,off);
        if(got<=0)return 0;
        off+=got;
        buf+=got;
        n-=got;
    }
    return 1;
}

/* 0 thin or other, -1 malformed/unsupported universal, 1 selected.
 * Accept canonical big-endian FAT32 and FAT64. Prefer AMD64 over ARM64. */
static int
fat_select(int fd,FatOffset bytes,FatOffset limit,FatOffset *base,FatOffset *size)
{
    unsigned char hdr[32],thin[8];
    FatOffset off[32],length[32];
    unsigned magic,n,width,i,j,cpu,align,rank=0,priority,seen=0;

    *base=0;
    *size=bytes;
    if(bytes<4 || !fat_read(fd,0,hdr,4))return 0;
    magic=fat_be32(hdr);
    if(magic!=0xcafebabeU && magic!=0xcafebabfU)return 0;
    if(bytes<8 || !fat_read(fd,4,hdr,4))return -1;
    n=fat_be32(hdr);
    width=magic==0xcafebabeU?20:32;
    if(!n || n>32 || 8+n*width>bytes)return -1;
    for(i=0;i<n;i++){
        if(!fat_read(fd,8+i*width,hdr,width))return -1;
        cpu=fat_be32(hdr);
        off[i]=width==20?fat_be32(hdr+8):fat_be64(hdr+8);
        length[i]=width==20?fat_be32(hdr+12):fat_be64(hdr+16);
        align=fat_be32(hdr+(width==20?16:24));
        if(align>31 || (width==32 && fat_be32(hdr+28)) ||
           off[i]<8+n*width || off[i]>bytes || !length[i] ||
           length[i]>bytes-off[i] || off[i]%((FatOffset)1<<align))return -1;
        for(j=0;j<i;j++)
            if(off[i]<off[j]+length[j] && off[j]<off[i]+length[i])return -1;
        priority=cpu==0x01000007?2:cpu==0x0100000c?1:0;
        if(!priority)continue;
        if((seen&priority) || length[i]<32 || !fat_read(fd,off[i],thin,8) ||
           fat_be32(thin)!=0xcffaedfeU || thin[4]!=(cpu&255) ||
           thin[5]!=0 || thin[6]!=0 || thin[7]!=1)return -1;
        seen|=priority;
        if(priority>rank && length[i]<=limit){
            rank=priority;
            *base=off[i];
            *size=length[i];
        }
    }
    return rank?1:-1;
}
#endif
