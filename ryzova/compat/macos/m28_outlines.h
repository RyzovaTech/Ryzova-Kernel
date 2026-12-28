/* SPDX-License-Identifier: GPL-3.0-only */
/* A contour may start or end off-curve. Two off-curve neighbours
 * imply an on-curve midpoint, including across the closing edge. */
static int
t28_quad(Q27Path *path,const Q27Matrix *m,Q27Point control,Q27Point end)
{
    double v[4];
    v[0]=control.x;v[1]=control.y;v[2]=end.x;v[3]=end.y;
    return q27_curve(path,m,v,1);
}

static int
t28_contour(Mac28 *t,Q27Path *path,const Q27Matrix *m,unsigned i,unsigned end)
{
    Q27Point start,prev,pt;
    int pending=0;
    if(t->flags[i]&1)start=t->point[i++];
    else if(t->flags[end-1]&1)start=t->point[--end];
    else start=q27_mid(t->point[i],t->point[end-1]);
    if(!q27_vertex(path,q27_map(m,start.x,start.y),QMove))return 0;
    prev=start;
    for(;i<end;i++){
        pt=t->point[i];
        if(t->flags[i]&1){
            if(pending){
                if(!t28_quad(path,m,prev,pt))return 0;
            }else if(!q27_vertex(path,q27_map(m,pt.x,pt.y),0))return 0;
            pending=0;
        }else{
            if(pending && !t28_quad(path,m,prev,q27_mid(prev,pt)))return 0;
            pending=1;
            prev=pt;
        }
    }
    if(pending && !t28_quad(path,m,prev,start))return 0;
    q27_close(path);
    /* A fill can have many separate contours. Scan the complete glyph
     * once so opposite windings cancel and overlapping ink blends once. */
    if(t->gather){
        if(path->n>M28Ink-t->vertices || !t28_charge(t,path->n))return 0;
        memmove(t->ink+t->vertices,path->v,path->n*sizeof path->v[0]);
        t->vertices+=path->n;
        path->n=0;
    }
    t->contours++;
    return 1;
}

static int
t28_simple(Mac28 *t,Q27Path *path,const Q27Matrix *m,T28Table glyph,unsigned contours)
{
    const unsigned char *p=glyph.p;
    unsigned i,n=0,k=10,flag,repeat,axis,shortbit,same;
    int coord,delta;
    if(!contours)return 1;
    if(contours>M28Contours || glyph.n<12+contours*2)return 0;
    for(i=0;i<contours;i++,k+=2){
        t->ends[i]=t28_u16(p+k)+1;
        if(t->ends[i]<=n || t->ends[i]>M28Points)return 0;
        n=t->ends[i];
    }
    /* Skip the hint program, never execute font bytecode. */
    k+=2+t28_u16(p+k);
    if(k>glyph.n || !t28_charge(t,n))return 0;
    for(i=0;i<n;){
        if(k==glyph.n)return 0;
        flag=p[k++];
        repeat=1;
        if(flag&8){
            if(k==glyph.n)return 0;
            repeat+=p[k++];
        }
        if(repeat>n-i)return 0;
        while(repeat--)t->flags[i++]=flag;
    }
    for(axis=0;axis<2;axis++){
        shortbit=2<<axis;
        same=16<<axis;
        coord=0;
        for(i=0;i<n;i++){
            flag=t->flags[i];
            if(flag&shortbit){
                if(k==glyph.n)return 0;
                delta=p[k++];
                coord+=flag&same?delta:-delta;
            }else if(!(flag&same)){
                if(glyph.n-k<2)return 0;
                coord+=t28_s16(p+k);
                k+=2;
            }
            if(coord < -32768 || coord>32767)return 0;
            if(axis)t->point[i].y=coord;
            else t->point[i].x=coord;
        }
    }
    for(i=k=0;i<contours;i++){
        if(!t28_contour(t,path,m,k,t->ends[i]))return 0;
        k=t->ends[i];
    }
    return 1;
}

static int
t28_glyf(Mac28 *t,T28Face *f,unsigned gid,Q27Path *path,const Q27Matrix *m,unsigned depth)
{
    T28Table glyph;
    unsigned start,len,k=10,flags,child,scale,n;
    int contours;
    Q27Matrix local,part;
    Q27Point offset;
    const unsigned char *p;
    if(depth>8 || gid>=f->glyphs || ++t->components>M28Components)return 0;
    start=t28_offset(f,gid);
    len=t28_offset(f,gid+1)-start;
    if(!len)return 1;
    if(len<10 || !t28_view(f->glyf,start,len,&glyph) || !t28_charge(t,1))return 0;
    p=glyph.p;
    contours=t28_s16(p);
    if(contours>=0)return t28_simple(t,path,m,glyph,contours);
    if(contours!=-1)return 0;
    do{
        if(len-k<6)return 0;
        flags=t28_u16(p+k);
        child=t28_u16(p+k+2);
        k+=4;
        /* XY placement only. Reject point-number attachments and
         * mutually exclusive transform/offset flags. */
        scale=flags&(8|64|128);
        if(!(flags&2) || (scale&(scale-1)) || (flags&6144)==6144)return 0;
        part=q27_identity;
        if(flags&1){
            if(len-k<4)return 0;
            part.tx=t28_s16(p+k);
            part.ty=t28_s16(p+k+2);
            k+=4;
        }else{
            part.tx=(p[k]^128)-128;
            part.ty=(p[k+1]^128)-128;
            k+=2;
        }
        if(scale){
            n=scale==8?2:scale==64?4:8;
            if(len-k<n)return 0;
            part.a=t28_s16(p+k)/16384.0;
            part.d=t28_s16(p+k+n-2)/16384.0;
            if(n==8){
                part.b=t28_s16(p+k+2)/16384.0;
                part.c=t28_s16(p+k+4)/16384.0;
            }
            if(flags&2048){
                offset=q27_map(&part,part.tx,part.ty);
                part.tx=offset.x-part.tx;
                part.ty=offset.y-part.ty;
            }
            k+=n;
        }
        local=*m;
        if(!q27_concat(&local,&part) || !t28_glyf(t,f,child,path,&local,depth+1))return 0;
    }while(flags&32);
    return !(flags&256) || (len-k>=2 && t28_u16(p+k)<=len-k-2);
}

/* Ryzova Grid. Five columns per printable ASCII glyph, top bit at y=0
 * in the source grid. Transpose into contiguous spans before drawing. */
static const unsigned char t28_grid[][5]={
    {31,17,21,17,31},{0,0,0,0,0},{0,0,95,0,0},{0,7,0,7,0},
    {20,127,20,127,20},{36,42,127,42,18},{35,19,8,100,98},{54,73,85,34,80},
    {0,0,3,0,0},{0,28,34,65,0},{0,65,34,28,0},{20,8,62,8,20},
    {8,8,62,8,8},{0,64,48,0,0},{8,8,8,8,8},{0,0,64,0,0},{32,16,8,4,2},
    {62,81,73,69,62},{0,66,127,64,0},{98,81,73,73,70},{34,65,73,73,54},
    {24,20,18,127,16},{39,69,69,69,57},{60,74,73,73,48},{1,113,9,5,3},
    {54,73,73,73,54},{6,73,73,41,30},{0,0,36,0,0},{0,64,52,0,0},
    {8,20,34,65,0},{20,20,20,20,20},{0,65,34,20,8},{2,1,81,9,6},
    {62,65,93,85,30},{126,9,9,9,126},{127,73,73,73,54},{62,65,65,65,34},
    {127,65,65,34,28},{127,73,73,73,65},{127,9,9,9,1},{62,65,73,73,122},
    {127,8,8,8,127},{0,65,127,65,0},{32,64,65,63,1},{127,8,20,34,65},
    {127,64,64,64,64},{127,2,12,2,127},{127,4,8,16,127},{62,65,65,65,62},
    {127,9,9,9,6},{62,65,81,33,94},{127,9,25,41,70},{38,73,73,73,50},
    {1,1,127,1,1},{63,64,64,64,63},{31,32,64,32,31},{63,64,56,64,63},
    {99,20,8,20,99},{3,4,120,4,3},{97,81,73,69,67},{0,127,65,65,0},
    {2,4,8,16,32},{0,65,65,127,0},{4,2,1,2,4},{64,64,64,64,64},
    {0,1,2,0,0},{32,84,84,84,120},{127,72,68,68,56},{56,68,68,68,40},
    {56,68,68,72,127},{56,84,84,84,24},{8,126,9,1,2},{12,82,82,82,62},
    {127,8,4,4,120},{0,68,125,64,0},{32,64,68,61,0},{127,16,40,68,0},
    {0,65,127,64,0},{124,4,120,4,120},{124,8,4,4,120},{56,68,68,68,56},
    {124,20,20,20,8},{8,20,20,24,124},{124,8,4,4,8},{72,84,84,84,36},
    {4,63,68,64,32},{60,64,64,32,124},{28,32,64,32,28},{60,64,48,64,60},
    {68,40,16,40,68},{12,80,80,80,60},{68,100,84,76,68},{8,54,65,65,0},
    {0,0,127,0,0},{0,65,65,54,8},{8,4,8,16,8}
};

static int
t28_outline(Mac28 *t,T28Font *font,unsigned gid,Q27Path *path,Q27Matrix *m,int fill)
{
    Q27Matrix scale=q27_identity;
    const unsigned char *grid;
    unsigned x,y,start;
    double box[4];
    scale.a=scale.d=font->size/(font->face?font->face->em:1000);
    if(!q27_concat(m,&font->matrix) || !q27_concat(m,&scale))return 0;
    path->n=0;
    t->components=0;
    t->vertices=0;
    t->gather=fill && font->face!=NULL;
    if(font->face)return t28_glyf(t,font->face,gid,path,m,0);
    if((gid && gid<32) || gid>126 || !t28_charge(t,35))return 0;
    grid=t28_grid[gid?gid-31:0];
    for(y=0;y<7;y++){
        for(x=0;x<5;){
            if(!(grid[x]&(1<<y))){x++;continue;}
            start=x++;
            while(x<5 && (grid[x]&(1<<y)))x++;
            box[0]=start*100;
            box[1]=(6-y)*100;
            box[2]=(x-start)*100;
            box[3]=100;
            if(!q27_rect(path,m,box))return 0;
            t->contours++;
        }
    }
    return 1;
}
