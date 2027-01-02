/* SPDX-License-Identifier: GPL-3.0-only */
/* Baseline sequential, one scan. Q14 orthonormal cosine basis indexed
 * by frequency, then position. The inverse has a flat-block fast path. */
static const int j36_basis[8][8]={
    {5793,5793,5793,5793,5793,5793,5793,5793},
    {8035,6811,4551,1598,-1598,-4551,-6811,-8035},
    {7568,3135,-3135,-7568,-7568,-3135,3135,7568},
    {6811,-1598,-8035,-4551,4551,8035,1598,-6811},
    {5793,-5793,-5793,5793,5793,-5793,-5793,5793},
    {4551,-8035,1598,6811,-6811,-1598,8035,-4551},
    {3135,-7568,7568,-3135,-3135,7568,-7568,3135},
    {1598,-4551,6811,-8035,8035,-6811,4551,-1598}
};
static const unsigned j36_zig[64]={
    0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,
    41,34,27,20,13,6,7,14,21,28,35,42,49,56,57,50,43,36,29,22,15,
    23,30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63
};

typedef struct J36Plane J36Plane;
typedef struct J36Reader J36Reader;
struct J36Plane {
    unsigned id,h,v,qt,dc,ac;
    int predictor;
    unsigned char tile[256];
};
struct J36Reader {
    const unsigned char *p;
    unsigned at,n,bits,used,error,w,h,nc,mh,mv,restart;
    I36Tree huff[8];
    unsigned quant[4][64];
    J36Plane plane[3];
};

static int
j36_clamp(int v)
{
    return v<0?0:v>255?255:v;
}

static int
j36_round(double x)
{
    return (int)(x<0?x-0.5:x+0.5);
}

static void
j36_transform(int *src,int *dst,int inverse)
{
    double tmp[64],sum;
    unsigned y,x,i;
    for(y=0;y<8;y++)for(x=0;x<8;x++){
        sum=0;
        for(i=0;i<8;i++)sum+=(double)src[8*y+i]*(inverse?j36_basis[i][x]:j36_basis[x][i]);
        tmp[y*8+x]=sum;
    }
    for(y=0;y<8;y++)for(x=0;x<8;x++){
        sum=0;
        for(i=0;i<8;i++)sum+=tmp[8*i+x]*(inverse?j36_basis[i][y]:j36_basis[y][i]);
        dst[y*8+x]=j36_round(sum/268435456.0);
    }
}

static unsigned
j36_bits(J36Reader *r,unsigned n)
{
    unsigned v;
    while(r->used<n){
        if(r->at==r->n){r->error=1;return 0;}
        v=r->p[r->at++];
        if(v==255 && (r->at==r->n || r->p[r->at++])){r->error=1;return 0;}
        r->bits=r->bits*256+v;r->used+=8;
    }
    r->used-=n;
    return (r->bits>>r->used)&((1U<<n)-1);
}

static unsigned
j36_symbol(J36Reader *r,unsigned t)
{
    I36Tree *h=&r->huff[t];
    unsigned i,v=0,k=0;
    for(i=1;i<=16;i++){
        v=v*2+j36_bits(r,1);
        if(v<h->count[i])return h->sym[k+v];
        k+=h->count[i];v-=h->count[i];
    }
    r->error=1;
    return 0;
}

static int
j36_signed(J36Reader *r,unsigned n)
{
    int v;
    if(!n)return 0;
    v=j36_bits(r,n);
    return v<(1<<(n-1))?v+1-(1<<n):v;
}

static int
j36_block(J36Reader *r,J36Plane *c,unsigned char *tile)
{
    int block[64],pixels[64];
    unsigned k,v,s,i,*q=r->quant[c->qt];
    v=j36_symbol(r,c->dc);
    if(r->error || v>11 || !q[0])return 0;
    c->predictor+=j36_signed(r,v);
    if(c->predictor< -2048 || c->predictor>2047)return 0;
    memset(block,0,sizeof block);
    block[0]=c->predictor*(int)q[0];
    for(k=1;k<64;){
        v=j36_symbol(r,c->ac);
        if(r->error)return 0;
        if(!v)break;
        if(v==240){k+=16;if(k>64)return 0;continue;}
        k+=v>>4;s=v&15;
        if(k>=64 || !s || s>10)return 0;
        i=j36_zig[k++];
        block[i]=j36_signed(r,s)*(int)q[i];
    }
    if(r->error)return 0;
    if(k==1){
        v=j36_clamp(128+j36_round(block[0]/8.0));
        for(i=0;i<8;i++)memset(tile+i*16,v,8);
    }else{
        j36_transform(block,pixels,1);
        for(i=0;i<64;i++)tile[i/8*16+i%8]=j36_clamp(128+pixels[i]);
    }
    return 1;
}

static unsigned
j36_marker(J36Reader *r)
{
    if(r->at>=r->n || r->p[r->at]!=255)return 0;
    while(r->at<r->n && r->p[r->at]==255)r->at++;
    return r->at<r->n?r->p[r->at++]:0;
}

static int
j36_scan(J36Reader *r,I36Pixels *im,const unsigned char *p,unsigned n)
{
    unsigned i,x,y,bx,by,seq=0,mcu=0;
    unsigned char *d;
    J36Plane *c;
    int v[3],cb,cr;
    if(!r->nc || n!=4+2*r->nc || *p!=r->nc || p[n-3] || p[n-2]!=63 || p[n-1])return 0;
    for(i=0;i<r->nc;i++){
        c=r->plane+i;
        if(p[1+i*2]!=c->id)return 0;
        c->dc=p[2+i*2]>>4;c->ac=4+(p[2+i*2]&15);
        if(c->dc>3 || c->ac>7 || (i && (c->h!=1 || c->v!=1)))return 0;
    }
    r->mh=r->plane[0].h;r->mv=r->plane[0].v;
    if(r->nc==1)r->plane[0].h=r->plane[0].v=r->mh=r->mv=1;
    im->w=r->w;im->h=r->h;
    im->rgba=malloc(4*r->w*r->h);
    if(!im->rgba)return 0;
    for(by=0;by<r->h;by+=8*r->mv)for(bx=0;bx<r->w;bx+=8*r->mh){
        if(r->restart && mcu && !(mcu%r->restart)){
            if(j36_marker(r)!=208+(seq++%8))return 0;
            r->used=r->bits=0;
            for(i=0;i<r->nc;i++)r->plane[i].predictor=0;
        }
        mcu++;
        for(i=0;i<r->nc;i++){
            c=r->plane+i;
            for(y=0;y<c->v;y++)for(x=0;x<c->h;x++)
                if(!j36_block(r,c,c->tile+y*128+x*8))return 0;
        }
        for(y=0;y<8*r->mv && by+y<r->h;y++)for(x=0;x<8*r->mh && bx+x<r->w;x++){
            d=im->rgba+4*((by+y)*r->w+bx+x);
            for(i=0;i<r->nc;i++){
                c=r->plane+i;
                v[i]=c->tile[(y*c->v/r->mv)*16+x*c->h/r->mh];
            }
            cb=r->nc==1?0:v[1]-128;cr=r->nc==1?0:v[2]-128;
            d[0]=j36_clamp(v[0]+j36_round(1.402*cr));
            d[1]=j36_clamp(v[0]-j36_round(0.344136*cb+0.714136*cr));
            d[2]=j36_clamp(v[0]+j36_round(1.772*cb));
            d[3]=255;
        }
    }
    return j36_marker(r)==217 && r->at==r->n;
}

static int
j36_parse(J36Reader *r,I36Pixels *im)
{
    unsigned tag,n,k,t,i,j,left;
    const unsigned char *p;
    I36Tree *h;
    J36Plane *c;
    if(j36_marker(r)!=216)return 0;
    while((tag=j36_marker(r))!=0){
        if(r->n-r->at<2)return 0;
        n=i36_be(r->p+r->at,2);
        if(n<2 || n>r->n-r->at)return 0;
        p=r->p+r->at+2;r->at+=n;n-=2;
        if(tag==192){
            if(r->nc || n<6 || p[0]!=8 || (p[5]!=1 && p[5]!=3) || n!=6U+3U*p[5])return 0;
            r->w=i36_be(p+3,2);r->h=i36_be(p+1,2);r->nc=p[5];
            if(!i36_size(r->w,r->h))return 0;
            for(i=0;i<r->nc;i++){
                c=r->plane+i;
                c->id=p[6+i*3];c->h=p[7+i*3]>>4;c->v=p[7+i*3]&15;c->qt=p[8+i*3];
                if(!c->h || !c->v || c->h>2 || c->v>2 || c->qt>3)return 0;
                for(j=0;j<i;j++)if(c->id==r->plane[j].id)return 0;
            }
        }else if(tag==219){
            while(n){
                if(n<65 || *p>3)return 0;
                t=*p++;
                for(i=0;i<64;i++){
                    if(!p[i])return 0;
                    r->quant[t][j36_zig[i]]=p[i];
                }
                p+=64;n-=65;
            }
        }else if(tag==196){
            while(n){
                if(n<17 || (*p&0xec))return 0;
                t=(*p&3)+((*p&16)?4:0);
                h=&r->huff[t];k=0;left=1;
                for(i=1;i<=16;i++){
                    h->count[i]=p[i];k+=p[i];left*=2;
                    if(left<=p[i])return 0;
                    left-=p[i];
                }
                if(!k || k>256 || n<17+k)return 0;
                for(i=0;i<k;i++)h->sym[i]=p[17+i];
                p+=17+k;n-=17+k;
            }
        }else if(tag==221){
            if(n!=2)return 0;
            r->restart=i36_be(p,2);
        }else if(tag==218)return j36_scan(r,im,p,n);
        else if(tag==238 && n>=12 && !memcmp(p,"Adobe",5) && p[11]!=1)return 0;
        else if(tag!=254 && (tag<224 || tag>239))return 0;
    }
    return 0;
}

static int
i36_read_jpeg(I36Pixels *im,const unsigned char *p,unsigned n)
{
    J36Reader *r=malloc(sizeof *r);
    int ok;
    if(!r)return 0;
    memset(r,0,sizeof *r);
    r->p=p;r->n=n;
    ok=j36_parse(r,im);
    free(r);
    return ok;
}

/* Canonical AC codes favour short runs and small coefficients. */
static const unsigned j36_short[]={0,1,2,3,4,17,18,5,33,49};
static const unsigned j36_counts[]={0,1,2,4,3,0,0,0,0,152,0,0,0,0,0,0};

static int
j36_rank(unsigned symbol)
{
    int i;
    for(i=0;i<10;i++)if(j36_short[i]==symbol)return i;
    return -1;
}

static void
j36_byte(I36Bits *b,unsigned v)
{
    if(b->at<b->n)b->out[b->at++]=v;
    else b->error=1;
}

static void
j36_word(I36Bits *b,unsigned v)
{
    j36_byte(b,v>>8);
    j36_byte(b,v);
}

static void
j36_send(I36Bits *b,unsigned v,unsigned n)
{
    unsigned c;
    b->bits=(b->bits<<n)|v;b->used+=n;
    while(b->used>=8){
        b->used-=8;
        c=(b->bits>>b->used)&255;
        j36_byte(b,c);
        if(c==255)j36_byte(b,0);
    }
}

static void
j36_emit(I36Bits *b,int v,unsigned run,int dc)
{
    unsigned n=0,k=v<0?-v:v,i,s;
    int rank;
    while(k){k>>=1;n++;}
    if(dc)j36_send(b,n,4);
    else{
        s=16*run+n;
        rank=j36_rank(s);
        if(rank>=1 && rank<=2)j36_send(b,rank+1,3);
        else if(rank>=3 && rank<=6)j36_send(b,rank+5,4);
        else if(rank>=7)j36_send(b,rank+17,5);
        else{
            k=864+run*10+n-1;
            for(i=1;i<10;i++)if(j36_short[i]<s)k--;
            j36_send(b,k,10);
        }
    }
    j36_send(b,v<0?(int)(1U<<n)-1+v:v,n);
}

static void
j36_compress(I36Bits *b,int *src,int *prev,unsigned *q)
{
    unsigned i,k,run=0;
    int v,dct[64];
    j36_transform(src,dct,0);
    v=j36_round((double)dct[0]/q[0]);
    j36_emit(b,v-*prev,0,1);
    *prev=v;
    for(i=1;i<64;i++){
        k=j36_zig[i];
        v=j36_round((double)dct[k]/q[k]);
        if(!v){run++;continue;}
        if(v>1023)v=1023;
        if(v< -1023)v=-1023;
        while(run>=16){j36_send(b,1015,10);run-=16;}
        j36_emit(b,v,run,0);
        run=0;
    }
    if(run)j36_send(b,0,2);
}

static unsigned
i36_write_jpeg(I36Pixels *im,unsigned quality,unsigned char *out,unsigned cap)
{
    static const unsigned char jfif[]="JFIF\000\001\001\000\000\001\000\001\000\000";
    unsigned x,y,i,j,u,v,k,q[64],scale,alpha;
    int rgb[3],prev[3],samples[3][64],chroma[2][64];
    unsigned h=quality<=80?2:1,bx,by,t;
    const unsigned char *s;
    I36Bits b;
    memset(&b,0,sizeof b);
    b.out=out;b.n=cap;
    j36_word(&b,0xffd8);j36_word(&b,0xffe0);j36_word(&b,16);
    for(i=0;i<14;i++)j36_byte(&b,jfif[i]);
    j36_word(&b,0xffdb);j36_word(&b,67);j36_byte(&b,0);
    scale=quality<50?5000/quality:200-2*quality;
    for(i=0;i<64;i++){
        k=j36_zig[i];j=k/8+k%8;
        q[k]=((8+j*3+j*j/2)*scale+50)/100;
        if(!q[k])q[k]=1;
        if(q[k]>255)q[k]=255;
        j36_byte(&b,q[k]);
    }
    j36_word(&b,0xffc0);j36_word(&b,17);j36_byte(&b,8);
    j36_word(&b,im->h);j36_word(&b,im->w);j36_byte(&b,3);
    for(i=1;i<=3;i++){j36_byte(&b,i);j36_word(&b,i==1 && h==2?0x2200:0x1100);}
    j36_word(&b,0xffc4);j36_word(&b,210);j36_byte(&b,0);
    for(i=1;i<=16;i++)j36_byte(&b,i==4?12:0);
    for(i=0;i<12;i++)j36_byte(&b,i);
    j36_byte(&b,16);
    for(i=0;i<16;i++)j36_byte(&b,j36_counts[i]);
    for(i=0;i<10;i++)j36_byte(&b,j36_short[i]);
    for(i=0;i<16;i++)for(j=1;j<=10;j++)
        if(j36_rank(16*i+j)<0)j36_byte(&b,16*i+j);
    j36_byte(&b,240);
    j36_word(&b,0xffda);j36_word(&b,12);j36_byte(&b,3);
    for(i=1;i<=3;i++)j36_word(&b,i*256);
    j36_word(&b,63);j36_byte(&b,0);
    memset(prev,0,sizeof prev);
    for(y=0;y<im->h;y+=8*h)for(x=0;x<im->w;x+=8*h){
        if(b.error)return 0;
        memset(chroma,0,sizeof chroma);
        for(by=0;by<h;by++)for(bx=0;bx<h;bx++){
            for(k=0;k<64;k++){
                u=x+bx*8+k%8;v=y+by*8+k/8;
                if(u>=im->w)u=im->w-1;
                if(v>=im->h)v=im->h-1;
                s=im->rgba+4*(v*im->w+u);alpha=s[3];
                for(j=0;j<3;j++)rgb[j]=(s[j]*alpha+255*(255-alpha)+127)/255;
                samples[0][k]=j36_round(.299*rgb[0]+.587*rgb[1]+.114*rgb[2])-128;
                samples[1][k]=j36_round(-.168736*rgb[0]-.331264*rgb[1]+.5*rgb[2]);
                samples[2][k]=j36_round(.5*rgb[0]-.418688*rgb[1]-.081312*rgb[2]);
                t=(by*8+k/8)/h*8+(bx*8+k%8)/h;
                for(i=0;i<2;i++)chroma[i][t]+=samples[i+1][k];
            }
            j36_compress(&b,samples[0],prev,q);
        }
        for(i=0;i<2;i++){
            if(h==2)for(k=0;k<64;k++)chroma[i][k]=j36_round(chroma[i][k]/4.0);
            j36_compress(&b,chroma[i],prev+i+1,q);
        }
    }
    if(b.used)j36_send(&b,(1U<<(8-b.used))-1,8-b.used);
    j36_word(&b,0xffd9);
    return b.error?0:b.at;
}
