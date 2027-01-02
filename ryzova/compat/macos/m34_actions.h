/* SPDX-License-Identifier: GPL-3.0-only */
static unsigned
d34_prev(D34Buffer *b,unsigned p)
{
    if(p)for(p--;p && (b->data[p]&192)==128;p--)
        ;
    return p;
}

static unsigned
d34_next(D34Buffer *b,unsigned p)
{
    if(p<b->length)for(p++;p<b->length && (b->data[p]&192)==128;p++)
        ;
    return p;
}

static unsigned
d34_encode(unsigned c,unsigned char *out)
{
    if(c<128){out[0]=c;return 1;}
    if(c>0x10ffff || (c>=0xd800 && c<=0xdfff))return 0;
    if(c<2048){
        out[0]=192|(c>>6);out[1]=128|(c&63);return 2;
    }
    if(c<65536){
        out[0]=224|(c>>12);out[1]=128|((c>>6)&63);out[2]=128|(c&63);return 3;
    }
    out[0]=240|(c>>18);out[1]=128|((c>>12)&63);out[2]=128|((c>>6)&63);out[3]=128|(c&63);
    return 4;
}

static void
d34_type(S33Shell *d,unsigned c)
{
    D34Edit *e=&d->volume->edit;
    D34Buffer *b=d34_current(e);
    unsigned char bytes[4];
    unsigned lo=b->cursor,hi=lo,n=0;
    if(c==0xf700 || c==0xf701){d34_position(d,0,0,c==0xf700?-1:1);return;}
    if(c==26 || c==25){d34_step(e,c==25);return;}
    if(c==0xf702 || c==2){b->cursor=d34_prev(b,lo);return;}
    if(c==0xf703 || c==6){b->cursor=d34_next(b,lo);return;}
    if(c==1 || c==5){
        if(c==1)while(lo && b->data[lo-1]!='\n')lo--;
        else while(lo<b->length && b->data[lo]!='\n')lo++;
        b->cursor=lo;return;
    }
    if(c==8 || c==127)lo=d34_prev(b,lo);
    else if(c==0xf728)hi=d34_next(b,hi);
    else{
        if(c==13)c=10;
        if((c<32 && c!=10 && c!=9) || (c>=0xf700 && c<=0xf8ff))return;
        n=d34_encode(c,bytes);
        if(!n)return;
        if(b->length+n>B32Bytes){d->notice="Document is full";return;}
    }
    if(!n && lo==hi)return;
    b=d34_change(e);
    memmove(b->data+lo+n,b->data+hi,b->length-hi+1);
    if(n)memmove(b->data+lo,bytes,n);
    b->length=b->length+n-(hi-lo);b->cursor=lo+n;
}

static int
d34_path(D34Volume *v,char *path,unsigned folder,const char *leaf)
{
    unsigned n;
    if(folder<v->folder || folder>v->folder+1 || !d34_name(leaf))return 0;
    n=strlen(v->root[folder-v->folder]);
    memmove(path,v->root[folder-v->folder],n);
    path[n]='/';
    return s33_copy(path+n+1,D34Path-n-1,leaf);
}

static void
d34_select(B32Server *s,unsigned k)
{
    S33Shell *d=s->shell;
    unsigned i;
    s33_tabset(d,d->file[k].folder+S33Apps);
    s33_layout(s);
    for(i=0;i<d->shown;i++)if(d->row[i]==k)d->selection=i;
}

static int
d34_edit(S33Shell *d,unsigned id)
{
    S33File *f=d->file+id;
    if(!id || id>d->count || f->trashed || f->picture || !d34_utf8(f->data,f->bytes)){
        d->notice="Cannot edit this file";return 0;
    }
    d34_load(&d->volume->edit,id,f->revision,f->name,f->data,f->bytes);
    d->volume->mode=D34Editor;
    return 1;
}

static int
d34_save_edit(S33Shell *d)
{
    D34Edit *e=&d->volume->edit;
    D34Buffer *b=d34_current(e);
    if(!d34_dirty(e))return 1;
    if(!d34_mutate(d,D34Save,e->id,e->revision,NULL,b->data,b->length)){
        d->notice=d->volume->blocked?"Storage error":"Changed. Use Save As";
        return 0;
    }
    e->saved=*b;e->revision=d->file[e->id].revision;
    return 1;
}

static void
d34_action(B32Server *s,unsigned op)
{
    S33Shell *d=s->shell;
    D34Volume *v=d->volume;
    unsigned id=d->shown && d->tab!=S33Apps?d->row[d->selection]:0;
    S33File *f=d->file+id;
    char path[D34Path];
    const char *leaf;
    unsigned dir=d->tab==S33Apps+v->folder+1?v->folder+1:v->folder;
    v->mode=0;
    if(op!=D34New && (!id || (f->trashed && op!=D34Trash) || (id<=v->base && op!=D34Copy))){
        d->notice="Select a writable file";return;
    }
    if(op==D34Editor){d34_edit(d,id);return;}
    if(op==D34Trash){
        if(f->trashed)op=D34Restore;
        if(!d34_mutate(d,op,id,f->revision,NULL,NULL,0))d->notice="File unavailable";
        else if(op==D34Restore)d34_select(s,id);
        return;
    }
    if(op==D34Move){
        dir=v->folder+(f->folder==v->folder);
        if(!d34_path(v,path,dir,strchr(f->name,'/')+1) ||
           !d34_mutate(d,op,id,f->revision,path,NULL,0))d->notice="Cannot move file";
        else d34_select(s,id);
        return;
    }
    v->target=op==D34New?0:id;
    v->observed=v->target?f->revision:0;
    v->mode=op;
    v->destination=id>v->base && op!=D34New?f->folder:dir;
    v->input[0]=0;
    if(op==D34Rename || op==D34Copy){
        leaf=strchr(f->name,'/');
        s33_copy(v->input,sizeof v->input,leaf?leaf+1:f->name);
    }
}

static void
d34_prompt(B32Server *s,unsigned code)
{
    S33Shell *d=s->shell;
    D34Volume *v=d->volume;
    char path[D34Path];
    D34Buffer *b=d34_current(&v->edit);
    unsigned k,n=strlen(v->input),op=v->mode;
    unsigned char bytes[4];
    if(code==27){v->mode=op==D34Save?D34Editor:0;return;}
    if(code==1){v->input[0]=0;return;}
    if(code==9 && op!=D34Rename){
        v->destination=v->folder+(v->destination==v->folder);return;
    }
    if(code==8 || code==127){
        if(n){
            while(n>1 && ((unsigned char)v->input[n-1]&192)==128)n--;
            v->input[n-1]=0;
        }
        return;
    }
    if(code!=13 && code!=10){
        if(code<32 || (code>=0xf700 && code<=0xf8ff))return;
        k=d34_encode(code,bytes);
        if(k && n+k<sizeof v->input){
            memmove(v->input+n,bytes,k);v->input[n+k]=0;
        }
        return;
    }
    if(!d34_path(v,path,v->destination,v->input)){d->notice="Invalid file name";return;}
    if(op==D34Save || op==D34New)
        k=d34_mutate(d,D34Create,0,0,path,op==D34Save?b->data:NULL,op==D34Save?b->length:0);
    else k=d34_mutate(d,op==D34Rename?D34Move:D34Copy,v->target,v->observed,path,NULL,0);
    if(!k){d->notice="Cannot create or rename";return;}
    v->mode=0;d34_select(s,k);
    if(op==D34New || op==D34Save)d34_edit(d,k);
}

static int
d34_key(B32Server *s,unsigned code)
{
    S33Shell *d=s->shell;
    D34Volume *v=d->volume;
    unsigned op=0;
    if(!v || !d->finder)return 0;
    if(v->mode==D34Confirm){
        if(code==27)v->mode=D34Editor;
        else if(code==24)v->mode=0;
        else if(code==19 && d34_save_edit(d))v->mode=0;
        return 1;
    }
    if(v->mode==D34Editor){
        if(code==27)v->mode=d34_dirty(&v->edit)?D34Confirm:0;
        else if(code==19)d34_save_edit(d);
        else if(code==18)d34_edit(d,v->edit.id);
        else if(code==15){
            v->mode=D34Save;v->destination=v->folder;v->input[0]=0;
        }else d34_type(d,code);
        return 1;
    }
    if(v->mode && v->mode!=D34Menu){d34_prompt(s,code);return 1;}
    if(code==20)op=D34New;
    if(code==5)op=D34Editor;
    if(code==18)op=D34Rename;
    if(code==3)op=D34Copy;
    if(code==2)op=D34Move;
    if(code==24)op=D34Trash;
    if(op){d34_action(s,op);return 1;}
    if(v->mode==D34Menu){v->mode=0;return 1;}
    return 0;
}

/* File panel geometry is shared with the painter. */
static unsigned d34_shortcuts[]={20,5,18,3,2,24};
static unsigned d34_controls[]={26,25,18,15,19,27};
static unsigned d34_confirm[]={27,24,19};

static int
d34_click(B32Server *s,int x,int y)
{
    S33Shell *d=s->shell;
    D34Volume *v=d->volume;
    int w=d->fw,h=d->fh;
    if(!v || !d->finder)return 0;
    x-=(int)d->fx;y-=(int)d->fy;
    if(!v->mode){
        if(x>=70 && x<=(int)s33_left(d)-4 && y>=6 && y<44){v->mode=D34Menu;return 1;}
        return 0;
    }
    if(v->mode==D34Menu){
        if(x>=12 && x<w-12 && y>=51 && y<h-12)
            d34_key(s,d34_shortcuts[2*((y-51)*3/(h-63))+(x>=w/2)]);
        else v->mode=0;
    }else if(v->mode==D34Editor){
        if(x>=0 && x<w && y>=h-46 && y<h)d34_key(s,d34_controls[x*6/w]);
        else if(x>=15 && x<w-15 && y>=52 && y<h-56)d34_position(d,x,y,0);
    }else if(v->mode==D34Confirm){
        if(x>=0 && x<w && y>=h-64 && y<h)d34_key(s,d34_confirm[x*3/w]);
    }else if(x>=0 && x<w && y>=h-56 && y<h)
        d34_key(s,x<w/3?27:x>=2*w/3?13:9);
    return 1;
}
