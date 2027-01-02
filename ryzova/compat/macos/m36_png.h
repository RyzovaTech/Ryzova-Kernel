/* SPDX-License-Identifier: GPL-3.0-only */
static unsigned
i36_crc(const unsigned char *p,unsigned n)
{
    unsigned c=~0U,i;
    while(n--){
        c^=*p++;
        for(i=0;i<8;i++)c=(c>>1)^((c&1)?0xedb88320U:0);
    }
    return ~c;
}

static unsigned
i36_filter(unsigned type,int a,int b,int c)
{
    int x,y,z;
    if(!type)return 0;
    if(type==1)return a;
    if(type==2)return b;
    if(type==3)return (a+b)/2;
    x=b-c;y=a-c;z=x+y;
    if(x<0)x=-x;
    if(y<0)y=-y;
    if(z<0)z=-z;
    return x<=y && x<=z?a:y<=z?b:c;
}

static int
i36_unpack(I36Pixels *im,unsigned char *raw,unsigned type,unsigned depth,
    const unsigned char *pal,unsigned colors,const unsigned char *alpha,unsigned alen)
{
    unsigned channels=type==6?4:type==2?3:type==4?2:1;
    unsigned stride=(im->w*channels*depth+7)/8+1,x,y,k,v,mask=(1U<<depth)-1;
    unsigned char *s,*d;
    d=im->rgba=malloc(im->w*im->h*4);
    if(!d)return 0;
    for(y=0;y<im->h;y++){
        s=raw+y*stride+1;
        if(s[-1]>4)return 0;
        for(k=0;k<stride-1;k++)
            s[k]+=i36_filter(s[-1],k>=channels?s[k-channels]:0,y?(s-stride)[k]:0,
                y && k>=channels?(s-stride)[k-channels]:0);
        for(x=0;x<im->w;x++,d+=4){
            k=x*channels;
            v=depth==8?s[k]:(s[x*depth/8]>>(8-depth-(x*depth)%8))&mask;
            d[3]=255;
            if(type==3){
                if(v>=colors)return 0;
                memmove(d,pal+3*v,3);
                if(v<alen)d[3]=alpha[v];
            }else if(type==0 || type==4){
                d[0]=d[1]=d[2]=255*v/mask;
                if(type==4)d[3]=s[k+1];
                else if(alpha && i36_be(alpha,2)==v)d[3]=0;
            }else{
                memmove(d,s+k,channels);
                if(alpha && i36_be(alpha,2)==d[0] && i36_be(alpha+2,2)==d[1] &&
                    i36_be(alpha+4,2)==d[2])d[3]=0;
            }
        }
    }
    return 1;
}

static const char i36_signature[]="\211PNG\r\n\032\n";

static int
i36_read_png(I36Pixels *im,const unsigned char *p,unsigned n)
{
    unsigned at=8,len,type=0,depth=0,channels,used=0,colors=0,alen=0,size,phase=0;
    const unsigned char *tag,*q,*pal=NULL,*alpha=NULL;
    unsigned char *idat,*raw;
    int ok=0;
    if(memcmp(p,i36_signature,8))return 0;
    idat=malloc(n);
    if(!idat)return 0;
    while(n-at>=12){
        len=i36_be(p+at,4);tag=p+at+4;q=tag+4;
        if(len>n-at-12 || i36_crc(tag,len+4)!=i36_be(q+len,4))break;
        at+=len+12;
        if(!phase){
            if(memcmp(tag,"IHDR",4) || len!=13)break;
            im->w=i36_be(q,4);im->h=i36_be(q+4,4);
            depth=q[8];type=q[9];
            if(!i36_size(im->w,im->h) || q[10] || q[11] || q[12] ||
               type>6 || type==1 || type==5 ||
               (depth!=8 && !((type==0 || type==3) && (depth==1 || depth==2 || depth==4))))break;
            phase=1;
        }else if(!memcmp(tag,"PLTE",4)){
            if(phase!=1 || pal || alpha || !len || len>768 || len%3 || !type || type==4)break;
            pal=q;colors=len/3;
            if(type==3 && colors>(1U<<depth))break;
        }else if(!memcmp(tag,"tRNS",4)){
            if(phase!=1 || alpha || !len || (type==3?len>colors:type==0?len!=2:type==2?len!=6:1))break;
            alpha=q;alen=len;
        }else if(!memcmp(tag,"IDAT",4)){
            if(phase>2 || (type==3 && !pal))break;
            phase=2;memmove(idat+used,q,len);used+=len;
        }else if(!memcmp(tag,"IEND",4)){
            if(len || at!=n || !used)break;
            channels=type==6?4:type==2?3:type==4?2:1;
            size=((im->w*channels*depth+7)/8+1)*im->h;
            raw=malloc(size);
            if(raw && i36_inflate(idat,used,raw,size))
                ok=i36_unpack(im,raw,type,depth,pal,colors,alpha,alen);
            free(raw);
            break;
        }else if(!(tag[0]&32))break;
        else if(phase==2)phase=3;
    }
    free(idat);
    return ok;
}

static void
i36_chunk(unsigned char *p,const char *tag,unsigned len)
{
    i36_store(p,len,4);
    memmove(p+4,tag,4);
    i36_store(p+8+len,i36_crc(p+4,4+len),4);
}

static unsigned
i36_write_png(I36Pixels *im,unsigned char *out,unsigned cap)
{
    unsigned stride=4*im->w,size=(stride+1)*im->h,k,y,f,best,score,n;
    unsigned char *raw,*tmp,*d,*s;
    if(cap<64)return 0;
    raw=malloc(size+stride);
    if(!raw)return 0;
    tmp=raw+size;
    for(y=0;y<im->h;y++){
        s=im->rgba+y*stride;d=raw+y*(stride+1);best=~0U;
        for(f=0;f<5;f++){
            score=0;
            for(k=0;k<stride;k++){
                tmp[k]=s[k]-i36_filter(f,k>=4?s[k-4]:0,y?(s-stride)[k]:0,
                    y && k>=4?(s-stride)[k-4]:0);
                score+=tmp[k]<128?tmp[k]:256-tmp[k];
            }
            if(score<best){best=score;d[0]=f;memmove(d+1,tmp,stride);}
        }
    }
    n=i36_deflate(out+41,cap-57,raw,size);
    free(raw);
    if(!n)return 0;
    memmove(out,i36_signature,8);
    i36_store(out+16,im->w,4);i36_store(out+20,im->h,4);
    out[24]=8;out[25]=6;
    memset(out+26,0,3);
    i36_chunk(out+8,"IHDR",13);
    i36_chunk(out+33,"IDAT",n);
    i36_chunk(out+45+n,"IEND",0);
    return n+57;
}
