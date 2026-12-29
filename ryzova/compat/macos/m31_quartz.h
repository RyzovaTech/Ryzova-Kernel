/* SPDX-License-Identifier: GPL-3.0-only */
/* Quartz global locations are top-left. Posted copies enter only the
 * current task's AppKit queue and never an operating-system input tap. */
static int
d31_event(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac30 *ui=g->posix->ui;
    Mac31 *d=ui->desktop;
    M26Value *o;
    U30Event *v,e;
    double pt[2];
    unsigned i;
    if(!strcmp(op,"CreateKeyboardEvent") || !strcmp(op,"CreateMouseEvent")){
        if(a[0])return 0;
        memset(&e,0,sizeof e);
        e.time=d->tick/1000000.0;
        if(!strcmp(op,"CreateKeyboardEvent")){
            if(a[1]>127)return 0;
            e.type=a[2]&255?10:11;e.key=(unsigned)a[1];
        }else{
            if(!q27_numbers(g,0,pt,2) || !a[1] || a[1]>7 || a[2]>1)return 0;
            e.type=(unsigned)a[1];e.button=(unsigned)a[2];e.x=pt[0];e.y=pt[1];
        }
    }else{
        o=u30_find(ui,!strcmp(op,"Post")?a[1]:a[0]);
        if(!m26_as(o,F31Event))return 0;
        v=(U30Event *)o->bytes;
        if(!strcmp(op,"GetType")){*r=v->type;return 1;}
        if(!strcmp(op,"GetFlags")){*r=v->flags;return 1;}
        if(!strcmp(op,"SetFlags")){v->flags=(unsigned)a[1];return 1;}
        if(!strcmp(op,"GetLocation")){pt[0]=v->x;pt[1]=v->y;return a29_vectors(g,pt,2);}
        if(!strcmp(op,"SetLocation")){
            if(!q27_numbers(g,0,pt,2))return 0;
            v->x=pt[0];v->y=pt[1];return 1;
        }
        if(!strcmp(op,"GetIntegerValueField")){
            if(a[1]==9)*r=v->key;
            else if(a[1]==3)*r=v->button;
            else return 0;
            return 1;
        }
        e=*v;
        if(!strcmp(op,"Post")){
            if(a[0]>2)return 0;
            if(e.type<=7){
                e.x=d31_clip(e.x,d->width);e.y=d31_clip(d->height-1-e.y,d->height);
                e.dx=e.x-d->x;e.dy=d->y-e.y;
                d->x=e.x;d->y=e.y;
                if(e.type==1 || e.type==3)d->buttons|=1U<<e.button;
                if(e.type==2 || e.type==4)d->buttons&=~(1U<<e.button);
            }else for(i=4;i<=82;i++)if(d31_keycode(i)==e.key){e.scalar=d31_scalar(i,e.flags);break;}
            return d31_post(ui,&e);
        }
        if(strcmp(op,"CreateCopy"))return 0;
    }
    o=u30_value(ui,F31Event,sizeof e);
    if(!o)return 0;
    *(U30Event *)o->bytes=e;
    return m26_result(ui->f,o,r,0);
}

static int
d31_quartz(M20Graph *g,const char *op,Mac21Word *a,Mac21Word *r)
{
    Mac31 *d=g->posix->desktop;
    double rect[4]={0,0,0,0};
    if(!strncmp(op,"Event",5))return d31_event(g,op+5,a,r);
    if(!strcmp(op,"MainDisplayID")){*r=1;return 1;}
    if(!strcmp(op,"GetActiveDisplayList") || !strcmp(op,"GetOnlineDisplayList")){
        if(!a[2] || (a[1] && !a[0])){*r=1001;return 1;}
        if(a[1] && !m22_store(g,a[1],1,4))return 0;
        return m22_store(g,a[2],1,4);
    }
    if(!strcmp(op,"CursorIsVisible")){*r=d->cursor && !d->hide && !d->suspended;return 1;}
    if(!strcmp(op,"WarpMouseCursorPosition") || !strcmp(op,"DisplayMoveCursorToPoint")){
        if((op[0]=='D' && a[0]!=1) || !q27_numbers(g,0,rect,2))return 0;
        d->x=d31_clip(rect[0],d->width);d->y=d31_clip(d->height-1-rect[1],d->height);
        return 1;
    }
    if(!strcmp(op,"DisplayBounds")){
        if(a[g->page==4096?1:0]==1){rect[2]=d->width;rect[3]=d->height;}
        if(g->page!=4096)return a29_vectors(g,rect,4);
        *r=a[0];
        return m22_copy(g,a[0],(unsigned char *)rect,sizeof rect,PgW);
    }
    if(a[0]!=1){
        if(!strcmp(op,"DisplayHideCursor") || !strcmp(op,"DisplayShowCursor"))*r=1001;
        return 1;
    }
    if(!strcmp(op,"DisplayPixelsWide"))*r=d->width;
    else if(!strcmp(op,"DisplayPixelsHigh"))*r=d->height;
    else if(!strcmp(op,"DisplayHideCursor"))d->hide++;
    else if(!strcmp(op,"DisplayShowCursor")){if(d->hide)d->hide--;}
    else *r=1;
    return 1;
}
