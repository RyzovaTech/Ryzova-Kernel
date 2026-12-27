/* SPDX-License-Identifier: GPL-3.0-only */
/* Page-sized staging belongs to the launch. The loader has a separate
 * scratch area, so a lazy bind during a copy cannot clobber its source. */
static int
m22_move(M20Graph *g,uint64_t dst,uint64_t src,uint64_t n,int fill)
{
    unsigned k;
    uint64_t off=0;
    unsigned char *buf=g->posix->buf;
    int reverse=fill<0 && dst>src && dst-src<n;
    if(!m22_span(g,dst,n,PgW) || (fill<0 && !m22_span(g,src,n,PgR)))return 0;
    if(fill>=0)memset(buf,fill,PgSize);
    while(n){
        k=n>PgSize?PgSize:(unsigned)n;
        if(reverse)off=n-k;
        if(fill<0 && !m22_copy(g,src+off,buf,k,PgR))return 0;
        if(!m22_copy(g,dst+off,buf,k,PgW))return 0;
        n-=k;
        off+=k;
    }
    return 1;
}

static int
m22_alloc(M20Graph *g,uint64_t old,uint64_t n,int clear,Mac21Word *r)
{
    Mac22 *p=g->posix;
    Mac8Heap *h=&p->heap;
    unsigned offset,copy=0,prev;
    if(old){
        if(old-p->area>=Mac8HeapBytes)return 0;
        prev=(unsigned)(old-p->area);
        if(!mac8_reserve_resize(h,prev,n,&offset,&copy))return 0;
        if(offset!=Mac8HeapBytes && offset!=prev){
            if(!m22_move(g,p->area+offset,old,copy,-1)){
                mac8_free(h,offset);
                return 0;
            }
            mac8_free(h,prev);
        }
    }else offset=mac8_alloc(h,n);
    if(offset==Mac8HeapBytes)return m22_errno(g,r,0,12);
    *r=p->area+offset;
    p->allocations++;
    if(h->count>p->peak)p->peak=h->count;
    if(clear && !m22_move(g,*r,0,n,0))return 0;
    return 1;
}

/* Stop at the current frame or segment boundary. In particular a NUL
 * in the last byte of a mapped page never faults the following page. */
static unsigned
m22_chunk(M20Graph *g,uint64_t at,uint64_t limit)
{
    PgSegment *s=pg_range(g->space,at,1,PgR);
    uint64_t n;
    if(!s)return 0;
    n=s->memory_bytes-(at-s->address);
    if(n>PgSize-at%PgSize)n=PgSize-at%PgSize;
    return (unsigned)(n>limit?limit:n);
}

static int
m22_scan(M20Graph *g,uint64_t at,uint64_t limit,unsigned byte,int last,
         int string,uint64_t *len,uint64_t *found)
{
    unsigned i,k;
    unsigned char *buf=g->posix->buf;
    *found=*len=0;
    while(*len<limit){
        k=m22_chunk(g,at+*len,limit-*len);
        if(!k || !m22_copy(g,at+*len,buf,k,PgR))return 0;
        for(i=0;i<k;i++,(*len)++){
            if(buf[i]==byte){
                *found=at+*len;
                if(!last)return 1;
            }
            if(string && !buf[i])return 1;
        }
    }
    return !string;
}

static int
m22_compare(M20Graph *g,uint64_t a,uint64_t b,uint64_t n,int string,Mac21Word *r)
{
    unsigned i,k,m;
    int capped=string && n>M22StringLimit;
    Mac22 *p=g->posix;
    if(capped)n=M22StringLimit;
    while(n){
        k=m22_chunk(g,a,n);
        m=m22_chunk(g,b,n);
        if(m<k)k=m;
        if(!k || !m22_copy(g,a,p->buf,k,PgR) || !m22_copy(g,b,p->other,k,PgR))return 0;
        for(i=0;i<k;i++){
            if(p->buf[i]!=p->other[i]){
                *r=(int)p->buf[i]-(int)p->other[i];
                return 1;
            }
            if(string && !p->buf[i])return 1;
        }
        a+=k;b+=k;n-=k;
    }
    return !capped;
}

static int
m22_memory(M20Graph *g,const char *name,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    uint64_t x=a[0],y=a[1],n=a[2],len,found;
    unsigned i;
    int last;
    if(!strcmp(name,"_malloc"))return m22_alloc(g,0,x,0,r);
    if(!strcmp(name,"_calloc")){
        if(y && x>Mac8HeapBytes/y)return m22_errno(g,r,0,12);
        return m22_alloc(g,0,x*y,1,r);
    }
    if(!strcmp(name,"_realloc"))return m22_alloc(g,x,y,0,r);
    if(!strcmp(name,"_free"))
        return !x || (x-p->area<Mac8HeapBytes && mac8_free(&p->heap,(unsigned)(x-p->area)));
    if(!strcmp(name,"_malloc_size")){
        for(i=0;i<p->heap.count;i++){
            if(x-p->area==p->heap.blocks[i].offset){
                *r=p->heap.blocks[i].bytes;
                break;
            }
        }
        return 1;
    }
    if(!strcmp(name,"_bzero") || !strcmp(name,"___bzero"))return m22_move(g,x,0,y,0);
    if(!strcmp(name,"_bcopy"))return m22_move(g,y,x,n,-1);
    if(!strcmp(name,"_memcmp"))return m22_compare(g,x,y,n,0,r);
    if(!strcmp(name,"_strcmp") || !strcmp(name,"_strncmp")){
        if(!strcmp(name,"_strcmp"))n=UINT64_MAX;
        return m22_compare(g,x,y,n,1,r);
    }
    if(!strcmp(name,"_memchr") || !strcmp(name,"_strchr") || !strcmp(name,"_strrchr")){
        last=!strcmp(name,"_strrchr");
        i=strcmp(name,"_memchr")!=0;
        if(!m22_scan(g,x,i?M22StringLimit:n,y&255,last,i,&len,&found))return 0;
        *r=found;
        return 1;
    }
    if(!strcmp(name,"_strlen") || !strcmp(name,"_strnlen") || !strcmp(name,"_strdup")){
        i=!strcmp(name,"_strnlen") && y<=M22StringLimit;
        if(!m22_scan(g,x,i?y:M22StringLimit,0,0,!i,&len,&found))return 0;
        if(!strcmp(name,"_strdup")){
            if(!m22_alloc(g,0,len+1,0,r))return 0;
            return !*r || m22_move(g,*r,x,len+1,-1);
        }
        *r=len;
        return 1;
    }
    if(!strcmp(name,"_strlcpy")){
        if(!m22_scan(g,y,M22StringLimit,0,0,1,&len,&found))return 0;
        *r=len;
        if(!n)return 1;
        if(len>=n)len=n-1;
        return m22_span(g,x,len+1,PgW) && m22_move(g,x,y,len,-1) &&
               m22_store(g,x+len,0,1);
    }
    if(name[1]=='_' && name[2]=='_' && n>a[3])return 0;
    *r=x;
    if(!strcmp(name,"_memset") || !strcmp(name,"___memset_chk"))
        return m22_move(g,x,0,n,y&255);
    if(!strcmp(name,"_memmove") || !strcmp(name,"_memcpy") ||
       !strcmp(name,"___memmove_chk") || !strcmp(name,"___memcpy_chk"))
        return m22_move(g,x,y,n,-1);
    return 0;
}
