/* SPDX-License-Identifier: GPL-3.0-only */
/* sfnt tables are big endian. Keep each view inside its parent, even for
 * subtable-relative offsets. No font instructions or host font lookups. */
static unsigned
t28_u16(const unsigned char *p)
{
    return (unsigned)p[0]*256+p[1];
}

static int
t28_s16(const unsigned char *p)
{
    return (int)(t28_u16(p)^32768)-32768;
}

static unsigned
t28_u32(const unsigned char *p)
{
    return (t28_u16(p)<<16)|t28_u16(p+2);
}

static int
t28_view(T28Table src,unsigned at,unsigned n,T28Table *dst)
{
    if(at>src.n || n>src.n-at)return 0;
    dst->p=src.p+at;
    dst->n=n;
    return 1;
}

static int
t28_table(T28Table file,const char *tag,unsigned min,T28Table *out)
{
    unsigned i,n=t28_u16(file.p+4);
    const unsigned char *rec=file.p+12;
    for(i=0;i<n;i++,rec+=16){
        if(memcmp(rec,tag,4))continue;
        return t28_u32(rec+12)>=min && t28_view(file,t28_u32(rec+8),t28_u32(rec+12),out);
    }
    return 0;
}

static int
t28_cmap(T28Table map,T28Table *dst)
{
    unsigned i,n=t28_u16(map.p+2),platform,encoding,at,type,count;
    const unsigned char *r;
    T28Table view;
    if(n>128 || n>(map.n-4)/8)return 0;
    for(i=0;i<n;i++){
        r=map.p+4+8*i;
        platform=t28_u16(r);
        encoding=t28_u16(r+2);
        if(platform && !(platform==3 && (encoding==1 || encoding==10)))continue;
        at=t28_u32(r+4);
        if(at>map.n-4)continue;
        r=map.p+at;
        type=t28_u16(r);
        if(type==12 && map.n-at>=16 && t28_view(map,at,t28_u32(r+4),&view) && view.n>=16){
            count=t28_u32(r+12);
            if(count && count<=(view.n-16)/12){*dst=view;return 1;}
        }
        if(type==4 && t28_view(map,at,t28_u16(r+2),&view) && view.n>=24){
            count=t28_u16(r+6);
            if(count && !(count&1) && count<=(view.n-16)/4)*dst=view;
        }
    }
    return dst->n!=0;
}

static unsigned
t28_map(T28Face *face,unsigned code)
{
    const unsigned char *p,*rec;
    unsigned lo=0,hi,mid,start,n,off,gid,delta;
    if(!face)return code>=32 && code<=126?code:0;
    p=face->cmap.p;
    if(t28_u16(p)==12){
        n=hi=t28_u32(p+12);
        while(lo<hi){
            mid=lo+(hi-lo)/2;
            if(t28_u32(p+20+12*mid)<code)lo=mid+1;
            else hi=mid;
        }
        if(lo==n)return 0;
        rec=p+16+lo*12;
        start=t28_u32(rec);
        gid=t28_u32(rec+8);
        if(start>code || gid>=face->glyphs || code-start>=face->glyphs-gid)return 0;
        return gid+code-start;
    }
    if(code>65535)return 0;
    n=hi=t28_u16(p+6)/2;
    while(lo<hi){
        mid=(lo+hi)/2;
        if(t28_u16(p+14+2*mid)<code)lo=mid+1;
        else hi=mid;
    }
    if(lo==n)return 0;
    start=t28_u16(p+16+2*n+2*lo);
    if(start>code)return 0;
    delta=t28_u16(p+16+4*n+2*lo);
    off=16+6*n+2*lo;
    gid=code;
    if(t28_u16(p+off)){
        off+=t28_u16(p+off)+2*(code-start);
        if(off>face->cmap.n-2 || !(gid=t28_u16(p+off)))return 0;
    }
    gid=(gid+delta)&65535;
    return gid<face->glyphs?gid:0;
}

static void
t28_name(T28Table name,unsigned which,char *out)
{
    unsigned i,j,n=t28_u16(name.p+2),base=t28_u16(name.p+4),at,len;
    const unsigned char *p;
    if(n>512 || n>(name.n-6)/12)return;
    for(i=0;i<n;i++){
        p=name.p+6+12*i;
        if(t28_u16(p+6)!=which || (t28_u16(p)!=0 && t28_u16(p)!=3))continue;
        at=base+t28_u16(p+10);
        len=t28_u16(p+8);
        if(!len || (len&1) || len>190 || at>name.n || len>name.n-at)continue;
        for(j=0;j<len;j+=2){
            unsigned c=t28_u16(name.p+at+j);
            if(c<32 || c>126)break;
        }
        if(j!=len)continue;
        for(j=0;j<len;j+=2)out[j/2]=name.p[at+j+1];
        out[len/2]=0;
        return;
    }
}

static unsigned
t28_offset(T28Face *f,unsigned gid)
{
    return f->wide?t28_u32(f->loca.p+4*gid):2*t28_u16(f->loca.p+2*gid);
}

static int
t28_parse(T28Face *f,unsigned char *bytes,unsigned size)
{
    T28Table file,head,hhea,maxp,t;
    unsigned n,i,prev=0,off;
    file.p=bytes;file.n=size;
    if(size<12 || (t28_u32(bytes)!=65536 && memcmp(bytes,"true",4)))return 0;
    n=t28_u16(bytes+4);
    if(!n || n>128 || n>(size-12)/16 ||
       !t28_table(file,"head",54,&head) || t28_u32(head.p+12)!=0x5f0f3cf5 ||
       !t28_table(file,"hhea",36,&hhea) || !t28_table(file,"maxp",6,&maxp))return 0;
    f->em=t28_u16(head.p+18);
    f->wide=t28_u16(head.p+50);
    f->glyphs=t28_u16(maxp.p+4);
    f->metrics=t28_u16(hhea.p+34);
    if(f->em<16 || f->em>16384 || f->wide>1 || !f->metrics || f->metrics>f->glyphs ||
       !t28_table(file,"hmtx",2*(f->glyphs+f->metrics),&f->hmtx) ||
       !t28_table(file,"loca",(f->glyphs+1)*(f->wide?4:2),&f->loca) ||
       !t28_table(file,"glyf",1,&f->glyf) || !t28_table(file,"cmap",4,&t) ||
       !t28_cmap(t,&f->cmap))return 0;
    for(i=0;i<=f->glyphs;i++){
        off=t28_offset(f,i);
        if(off<prev || off>f->glyf.n)return 0;
        prev=off;
    }
    f->ascent=t28_s16(hhea.p+4);
    f->descent=-t28_s16(hhea.p+6);
    f->gap=t28_s16(hhea.p+8);
    f->cap=f->ascent;
    f->xheight=f->ascent*2/3;
    if(t28_table(file,"OS/2",90,&t) && t28_u16(t.p)>=2){
        f->xheight=t28_s16(t.p+86);
        f->cap=t28_s16(t.p+88);
    }
    if(t28_table(file,"post",12,&t)){
        f->underline=t28_s16(t.p+8);
        f->thick=t28_s16(t.p+10);
    }
    if(t28_table(file,"name",6,&t)){
        t28_name(t,1,f->family);
        t28_name(t,6,f->name);
    }
    /* Classic horizontal format 0 pair kerning, first subtable only. */
    if(t28_table(file,"kern",18,&t) && !t28_u16(t.p) && t28_u16(t.p+2) &&
       t28_u16(t.p+8)==1 && t28_u16(t.p+6)>=14 && t28_u16(t.p+6)<=t.n-4 &&
       6*t28_u16(t.p+10)+14<=t28_u16(t.p+6))f->kern=t;
    return 1;
}

static int
t28_kern(T28Face *f,unsigned left,unsigned right)
{
    unsigned lo,hi,mid,key;
    const unsigned char *p;
    if(!f){
        if((left=='A' && (right=='V' || right=='W' || right=='Y')) ||
           ((left=='T' || left=='V' || left=='Y') && (right=='o' || right=='a')))return -80;
        return 0;
    }
    if(!f->kern.n)return 0;
    lo=0;hi=t28_u16(f->kern.p+10);
    key=(left<<16)|right;
    while(lo<hi){
        mid=(lo+hi)/2;
        p=f->kern.p+18+mid*6;
        if(t28_u32(p)==key)return t28_s16(p+4);
        if(t28_u32(p)<key)lo=mid+1;
        else hi=mid;
    }
    return 0;
}
