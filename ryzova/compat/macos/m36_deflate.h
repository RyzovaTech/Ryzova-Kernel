/* SPDX-License-Identifier: GPL-3.0-only */
/* RFC 1950/1951. A bit reader never borrows bytes from the Adler trailer.
 * Trees store symbols in canonical length order, including incomplete
 * single-symbol alphabets. No recursion or dynamically expanding buffers. */
typedef struct I36Bits I36Bits;
typedef struct I36Tree I36Tree;
struct I36Bits {
    const unsigned char *p;
    unsigned char *out;
    unsigned n,at,bits,used,error;
};
struct I36Tree { unsigned count[17],sym[288]; };

static unsigned
i36_adler(const unsigned char *p,unsigned n)
{
    unsigned a=1,b=0;
    while(n--){a=(a+*p++)%65521;b=(b+a)%65521;}
    return b*65536+a;
}

static unsigned
i36_get(I36Bits *b,unsigned n)
{
    unsigned v;
    while(b->used<n){
        if(b->at>=b->n){b->error=1;return 0;}
        b->bits|=(unsigned)b->p[b->at++]<<b->used;
        b->used+=8;
    }
    v=b->bits&((1U<<n)-1);
    b->bits>>=n;
    b->used-=n;
    return v;
}

static int
i36_tree(I36Tree *t,unsigned *lens,unsigned n,unsigned limit)
{
    unsigned next[16],i,k=0,left=1;
    memset(t,0,sizeof *t);
    for(i=0;i<n;i++)if(lens[i])t->count[lens[i]]++;
    for(i=1;i<=limit;i++){
        next[i]=k;
        k+=t->count[i];
        left*=2;
        if(t->count[i]>left)return 0;
        left-=t->count[i];
    }
    if(left && (limit==7 || k!=t->count[1]))return 0;
    for(i=0;i<n;i++)if(lens[i])t->sym[next[lens[i]]++]=i;
    return 1;
}

static unsigned
i36_symbol(I36Bits *b,I36Tree *t)
{
    unsigned i,v=0,base=0;
    for(i=1;i<=15;i++){
        v=v*2+i36_get(b,1);
        if(v<t->count[i])return t->sym[base+v];
        v-=t->count[i];
        base+=t->count[i];
    }
    b->error=1;
    return 0;
}

static int
i36_tables(I36Bits *b,I36Tree *lit,I36Tree *dist,unsigned type)
{
    static const unsigned order[]={16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    unsigned l[320],i,n,d,c,k,j,v;
    if(type==1){
        for(i=0;i<288;i++)l[i]=i<144?8:i<256?9:i<280?7:8;
        for(;i<320;i++)l[i]=5;
        n=288;d=32;
    }else{
        n=257+i36_get(b,5);
        d=1+i36_get(b,5);
        c=4+i36_get(b,4);
        if(n>286 || d>30)return 0;
        memset(l,0,sizeof l);
        for(i=0;i<c;i++)l[order[i]]=i36_get(b,3);
        if(!i36_tree(lit,l,19,7))return 0;
        for(i=0;i<n+d;){
            k=i36_symbol(b,lit);
            if(b->error)return 0;
            if(k<16){l[i++]=k;continue;}
            if(k==16 && i==0)return 0;
            v=k==16?l[i-1]:0;
            j=k==18?11+i36_get(b,7):3+i36_get(b,k-14);
            if(j>n+d-i)return 0;
            while(j--)l[i++]=v;
        }
    }
    return l[256] && i36_tree(lit,l,n,15) && i36_tree(dist,l+n,d,15);
}

static const unsigned i36_len[]={3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
    35,43,51,59,67,83,99,115,131,163,195,227,258};
static const unsigned i36_dist[]={1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
    257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};

static int
i36_inflate(const unsigned char *p,unsigned n,unsigned char *out,unsigned size)
{
    I36Bits b;
    I36Tree lit,dist;
    unsigned end,type,k,v,len,d,at=0;
    if(n<7 || (p[0]&15)!=8 || p[0]>120 || (p[1]&32) || i36_be(p,2)%31)return 0;
    memset(&b,0,sizeof b);
    b.p=p+2;b.n=n-6;
    do{
        end=i36_get(&b,1);
        type=i36_get(&b,2);
        if(b.error || type==3)return 0;
        if(!type){
            b.bits=b.used=0;
            len=i36_get(&b,16);
            if(i36_get(&b,16)!=65535-len || b.error || len>size-at || len>b.n-b.at)return 0;
            memmove(out+at,b.p+b.at,len);
            b.at+=len;at+=len;
            continue;
        }
        if(!i36_tables(&b,&lit,&dist,type))return 0;
        for(;;){
            v=i36_symbol(&b,&lit);
            if(b.error || v>285)return 0;
            if(v==256)break;
            if(v<256){
                if(at==size)return 0;
                out[at++]=v;
                continue;
            }
            k=v-257;
            len=i36_len[k]+i36_get(&b,k<8 || k==28?0:k/4-1);
            k=i36_symbol(&b,&dist);
            if(k>=30)return 0;
            d=i36_dist[k]+i36_get(&b,k<4?0:k/2-1);
            if(b.error || len>size-at || d>at || d>(256U<<(p[0]>>4)))return 0;
            while(len--){out[at]=out[at-d];at++;}
        }
    }while(!end);
    return b.at==b.n && at==size && i36_be(p+n-4,4)==i36_adler(out,size);
}

static void
i36_put(I36Bits *b,unsigned v,unsigned n)
{
    b->bits|=v<<b->used;
    b->used+=n;
    while(b->used>=8){
        if(b->at<b->n)b->out[b->at++]=b->bits;
        else b->error=1;
        b->bits>>=8;
        b->used-=8;
    }
}

static void
i36_code(I36Bits *b,unsigned v,unsigned n)
{
    while(n--)i36_put(b,(v>>n)&1,1);
}

static void
i36_fixed(I36Bits *b,unsigned v)
{
    if(v<144)i36_code(b,v+48,8);
    else if(v<256)i36_code(b,v+256,9);
    else if(v<280)i36_code(b,v-256,7);
    else i36_code(b,v-88,8);
}

/* One candidate per hash, so repetitive inputs cannot cause a chain walk. */
static unsigned
i36_deflate(unsigned char *out,unsigned cap,const unsigned char *p,unsigned n)
{
    unsigned *last,at=0,h,k,d,len,j;
    I36Bits b;
    last=malloc(8192*sizeof *last);
    if(!last || cap<7){free(last);return 0;}
    memset(last,0,8192*sizeof *last);
    memset(&b,0,sizeof b);
    b.out=out;b.n=cap-4;
    i36_put(&b,0x0178,16);
    i36_put(&b,3,3);
    while(at<n && !b.error){
        len=d=0;
        if(n-at>=3){
            h=((p[at]*251+p[at+1])*251+p[at+2])%8192;
            j=last[h];last[h]=at+1;
            if(j && at+1-j<=32768){
                d=at+1-j;
                while(len<258 && at+len<n && p[at+len]==p[at+len-d])len++;
            }
        }
        if(len<3){i36_fixed(&b,p[at++]);continue;}
        for(k=0;k<28 && len>=i36_len[k+1];k++){}
        i36_fixed(&b,257+k);
        i36_put(&b,len-i36_len[k],k<8 || k==28?0:k/4-1);
        for(k=0;k<29 && d>=i36_dist[k+1];k++){}
        i36_code(&b,k,5);
        i36_put(&b,d-i36_dist[k],k<4?0:k/2-1);
        at+=len;
    }
    free(last);
    i36_fixed(&b,256);
    if(b.used)i36_put(&b,0,8-b.used);
    if(b.error)return 0;
    i36_store(out+b.at,i36_adler(p,n),4);
    return b.at+4;
}
