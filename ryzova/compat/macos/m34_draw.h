/* SPDX-License-Identifier: GPL-3.0-only */
static void
d34_button(S33Shell *d,int x,int y,int w,char *title,int strong)
{
    s33_box(d,x,y,w,31,8,strong?0x4055c9:0xe8edfc,255);
    s33_text(d,x+11,y+15,w-14,title,strong?0xffffff:0x364593,0);
}

/* Common visual rows for painting, vertical motion and pointer selection.
 * Move in UTF-8 scalars rather than indexing continuation bytes. */
static unsigned
d34_width(S33Shell *d,unsigned k)
{
    if(!k || k==10)return 0;
    if(k<32 || k>126)k=k==9?' ':'?';
    return d->font?d->font[k-32].advance:6;
}

static unsigned
d34_scroll(S33Shell *d,D34Buffer *b,int *cx,int *cy)
{
    unsigned i,n=0,rows=(d->fh-108)/23;
    int pen=34,step;
    for(i=0;;i=d34_next(b,i)){
        step=d34_width(d,b->data[i]);
        if(pen+step>(int)d->fw-33){n++;pen=34;}
        if(i>=b->cursor)break;
        if(b->data[i]==10){n++;pen=34;}else pen+=step;
    }
    *cx=pen;*cy=n;
    return n>=rows?n-rows+1:0;
}

static void
d34_position(S33Shell *d,int x,int y,int vertical)
{
    D34Buffer *b=d34_current(&d->volume->edit);
    unsigned i,prev=0;
    int cx,cy,row,pen=34,n=0,step;
    int scroll=d34_scroll(d,b,&cx,&cy);
    if(vertical){
        row=cy+vertical;x=cx;
        if(row<0)return;
    }else row=scroll+(y-52)/23;
    for(i=0;;i=d34_next(b,i)){
        step=d34_width(d,b->data[i]);
        if(pen+step>(int)d->fw-33){n++;pen=34;}
        if(n>row){b->cursor=prev;return;}
        if(n==row && (x<pen+(step+1)/2 || b->data[i]==10)){
            b->cursor=i;return;
        }
        if(i==b->length){
            if(!vertical || n==row)b->cursor=i;
            return;
        }
        prev=i;
        if(b->data[i]==10){n++;pen=34;}else pen+=step;
    }
}

static void
d34_page(S33Shell *d,int x,int y,int w,int h)
{
    D34Edit *e=&d->volume->edit;
    D34Buffer *b=d34_current(e);
    static char *actions[]={"Undo","Redo","Revert","Save as","Save","Done"};
    unsigned i,k,step,n=0,first,rows=(h-108)/23;
    int left=x+34,pen=left,base,cx,cy;
    char small[2],*status=d34_dirty(e)?"Edited":"Saved";
    s33_box(d,x+19,y+15,6,23,3,0x1aab98,255);
    s33_text(d,x+37,y+26,w-168,e->name,0x172449,1);
    s33_box(d,x+w-99,y+13,78,27,9,d34_dirty(e)?0xffecd7:0xdaf4ee,255);
    s33_text(d,x+w-80,y+26,60,status,d34_dirty(e)?0x934515:0x146451,0);
    s33_box(d,x+15,y+52,w-30,h-108,10,0xffffff,255);
    for(i=1;i<rows;i++)s33_box(d,left,y+52+i*23,w-67,1,0,0xeef0f8,255);
    first=d34_scroll(d,b,&cx,&cy);
    small[1]=0;
    for(i=0;;i=d34_next(b,i)){
        k=b->data[i];
        step=d34_width(d,k);
        if(pen+(int)step>x+w-33){n++;pen=left;}
        if(n>=first+rows)break;
        if(n>=first){
            base=y+63+23*(n-first);
            if(i==b->cursor)s33_box(d,pen-1,base-9,2,18,1,0x3d55dc,255);
            if(i<b->length && k!=10){
                small[0]=k<32 || k>126?(k==9?' ':'?'):k;
                s33_text(d,pen,base,32,small,0x283350,0);
            }
        }
        if(i==b->length)break;
        if(k==10){pen=left;n++;}else pen+=step;
    }
    for(i=0;i<6;i++)d34_button(d,x+5+i*w/6,y+h-43,w/6-10,actions[i],i==4);
}

static void
d34_panel(S33Shell *d)
{
    D34Volume *v=d->volume;
    int x=d->fx,y=d->fy,w=d->fw,h=d->fh,i,t,width,enabled;
    static char *shortcuts[]={"Ctrl T","Ctrl E","Ctrl R","Ctrl C","Ctrl B","Ctrl X"};
    unsigned k=d->shown && d->tab!=S33Apps?d->row[d->selection]:0;
    char *title,*dir;
    static char *files[]={"New document","Edit text","Rename","Copy to folder","Move to other folder","Move to Trash"};
    if(!v->mode){
        d34_button(d,x+70,y+8,s33_left(d)-75,"File",1);
        if(!d->shown && !*d->query && d->tab!=S33Recent && d->tab!=S33Stars &&
           d->tab!=S33Apps+d->folders && (d->tab==0 || d->tab>=S33Apps+v->folder)){
            t=x+s33_left(d)+12;
            s33_box(d,t,y+57,w-s33_left(d)-24,47,5,0xfafaff,255);
            s33_text(d,t+10,y+78,w-s33_left(d)-44,"Choose File to create a document",0x586687,0);
        }
        return;
    }
    s33_box(d,x,y,w,h,14,0xf5f7ff,255);
    if(v->mode==D34Editor){d34_page(d,x,y,w,h);return;}
    if(v->mode==D34Confirm){
        s33_text(d,x+25,y+34,w-50,"Save your changes?",0x172449,1);
        s33_text(d,x+25,y+75,w-50,v->edit.name,0x46577b,0);
        d34_button(d,x+13,y+h-52,w/3-21,"Keep editing",0);
        d34_button(d,x+w/3+8,y+h-52,w/3-16,"Discard",0);
        d34_button(d,x+2*w/3+8,y+h-52,w/3-21,"Save",1);
        return;
    }
    if(v->mode==D34Menu){
        s33_text(d,x+23,y+28,80,"File",0x172449,1);
        s33_text(d,x+115,y+28,w-209,k?d->file[k].name:"Choose an action",0x526188,0);
        s33_text(d,x+w-73,y+28,60,"Close",0x4055c9,0);
        for(i=0;i<6;i++){
            t=y+51+(i/2)*(h-63)/3;
            title=i==5 && k && d->file[k].trashed?"Restore":files[i];
            width=(w-24)/2;
            enabled=!i || (k && (d->file[k].trashed?i==5:(k>v->base || i==3)));
            s33_box(d,x+17+(i%2)*width,t+3,width-10,(h-63)/3-6,8,i?0xe7ecfa:0x4055c9,255);
            t+=(h-63)/6;
            s33_text(d,x+32+(i%2)*width,t,width-30,title,!enabled?0x8491ad:i?0x283862:0xffffff,0);
            if(width>=290 && enabled)
                s33_text(d,x+(1+i%2)*width-53,t,58,shortcuts[i],i?0x62759d:0xe6edff,0);
        }
        return;
    }
    title=v->mode==D34New?"New document":v->mode==D34Rename?"Rename":v->mode==D34Save?"Save as":"Copy document";
    dir=v->root[v->destination-v->folder];
    s33_text(d,x+24,y+28,w-48,title,0x172449,1);
    s33_text(d,x+24,y+64,w-48,"File name with extension",0x526188,0);
    s33_box(d,x+22,y+83,w-44,41,8,0xd2dcfa,255);
    s33_box(d,x+24,y+85,w-48,37,6,0xffffff,255);
    t=s33_text(d,x+36,y+103,w-76,v->input,0x24324d,0);
    s33_box(d,t+2,y+94,2,18,1,0x4055c9,255);
    d34_button(d,x+17,y+h-47,w/3-25,"Cancel",0);
    d34_button(d,x+w/3+8,y+h-47,w/3-16,dir,0);
    d34_button(d,x+2*w/3+8,y+h-47,w/3-25,"OK",1);
}
