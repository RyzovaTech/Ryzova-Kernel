/* SPDX-License-Identifier: GPL-3.0-only */
/* AppKit-only programs have a process-local clip. Workspace clients use
 * the same broker as NSPasteboard, even when the original app has exited. */
static int
t35_clip(M20Graph *g,T35View *v,int op,Mac21Word *r)
{
    Mac30 *ui=g->posix->ui;
    T35Text *t=t35_now(v);
    T35Output *out=&v->output;
    B32Record b;
    unsigned lo=t35_start(t),hi=t35_end(t),rich=1;
    *r=0;
    if(op=='v' || op=='p'){
        if(!v->view.editable)return 1;
        if(b32_link.id){
            if(!b32_request(&b,B32Read,op=='p'?FString:T35Best,0,NULL,0,out->bytes,B32Bytes))return 0;
            if(!b.op)return 1;
            rich=b.a==T35Rich;out->n=b.n;
        }else{
            if(!ui->clipBytes)return 1;
            out->n=ui->clipBytes;
            memmove(out->bytes,ui->clip,out->n);
        }
        if(rich){
            if(!t35_decode(&v->part,out->bytes,out->n))return 1;
            if(op=='p'){
                unsigned i;
                for(i=0;i<v->part.n;i++)v->part.value[i]=(v->part.value[i]&T35Code)|(t->typing<<T35Shift);
            }
        }else if(!t35_plain(&v->part,out->bytes,out->n,t->typing))return 1;
        *r=t35_replace(v,lo,hi,1);
        return 1;
    }
    if(lo==hi || !v->view.selectable || (op=='x' && !v->view.editable))return 1;
    if(!t35_encode(out,t,lo,hi,1))return 1;
    if(b32_link.id){
        if(!b32_request(&b,B32Write,T35Rich,0,out->bytes,out->n,NULL,0))return 0;
        if(!b.op)return 1;
    }else{
        memmove(ui->clip,out->bytes,out->n);
        ui->clipBytes=out->n;
    }
    if(op=='x'){
        v->part.n=0;
        *r=t35_replace(v,lo,hi,1);
    }else *r=1;
    return 1;
}

static int
t35_command(M20Graph *g,T35View *v,const char *sel,Mac21Word *r)
{
    T35Text *t=t35_now(v);
    unsigned lo=t35_start(t),hi=t35_end(t);
    *r=0;
    if(!strcmp(sel,"copy:"))return t35_clip(g,v,'c',r);
    if(!strcmp(sel,"cut:"))return t35_clip(g,v,'x',r);
    if(!strcmp(sel,"paste:"))return t35_clip(g,v,'v',r);
    if(!strcmp(sel,"pasteAsPlainText:"))return t35_clip(g,v,'p',r);
    if(!strcmp(sel,"selectAll:")){
        if(v->view.selectable){t35_cursor(t,0,t->n);v->view.dirty=1;*r=1;}
    }else if(!strcmp(sel,"delete:")){
        v->part.n=0;
        *r=lo!=hi && t35_replace(v,lo,hi,1);
    }else if(!strcmp(sel,"undo:"))*r=t35_step(v,0);
    else if(!strcmp(sel,"redo:"))*r=t35_step(v,1);
    else if(!strcmp(sel,"toggleBoldface:"))*r=t35_toggle(v,T35Bold);
    else if(!strcmp(sel,"toggleItalics:"))*r=t35_toggle(v,T35Italic);
    else if(!strcmp(sel,"underline:"))*r=t35_toggle(v,T35Underline);
    else if(!strcmp(sel,"strikethrough:"))*r=t35_toggle(v,T35Strike);
    else if(!strcmp(sel,"ryz_heading:"))*r=t35_toggle(v,T35Heading);
#ifdef M33_SHELL
    else if(!strcmp(sel,"saveDocument:"))return t35_file(g,v,sel,0,r);
#endif
    else return -1;
    return 1;
}

static int
t35_action(M20Graph *g,T35View *v,const char *sel)
{
    Mac21Word r;
    return t35_command(g,v,sel,&r)>0;
}

static int
t35_key(M20Graph *g,T35View *v,unsigned ch,unsigned flags)
{
    T35Text *t=t35_now(v);
    unsigned lo=t35_start(t),hi=t35_end(t),pos=t->caret,row;
    int shift=(flags&M31Shift)!=0;
    if(flags&(M31Control|M31Command)){
        if(ch>='A' && ch<='Z')ch+='a'-'A';
        if(ch=='i')return t35_action(g,v,"toggleItalics:");
        if(ch=='z' && shift)ch='y';
        if(ch>='a' && ch<='z')ch-='a'-1;
        else if(ch<0xf700)return 1;
    }
    switch(ch){
    case 1:return t35_action(g,v,"selectAll:");
    case 2:return t35_action(g,v,"toggleBoldface:");
    case 3:return t35_action(g,v,"copy:");
    case 9:break;
    case 20:return t35_action(g,v,"ryz_heading:");
    case 21:return t35_action(g,v,"underline:");
    case 22:return t35_action(g,v,shift?"pasteAsPlainText:":"paste:");
    case 24:return t35_action(g,v,"cut:");
    case 25:return t35_action(g,v,"redo:");
    case 26:return t35_action(g,v,"undo:");
#ifdef M33_SHELL
    case 19:return t35_action(g,v,"saveDocument:");
#endif
    }
    if(ch>=0xf700 && ch<=0xf703){
        if(!v->view.selectable)return 1;
        if(ch<0xf702){
            t35_layout(v);row=v->row[pos];
            if(ch==0xf700)pos=row?t35_hit(v,row-1,v->x[pos]):0;
            else pos=t35_hit(v,row+1,v->x[pos]);
        }else if(!shift && lo!=hi)pos=ch==0xf702?lo:hi;
        else if(ch==0xf702){if(pos)pos--;}
        else if(pos<t->n)pos++;
        t35_cursor(t,shift?t->anchor:pos,pos);
        v->view.dirty=1;
        return 1;
    }
    if(!v->view.editable)return 1;
    v->part.n=0;
    if(ch==8 || ch==127 || ch==0xf728){
        if(lo==hi){
            if(ch==0xf728){if(hi==t->n)return 1;hi++;}
            else{if(!lo)return 1;lo--;}
        }
    }else if(!t35_append(&v->part,ch==13?10:ch,t->typing))return 1;
    t35_replace(v,lo,hi,1);
    return 1;
}

static int
t35_message(M20Graph *g,T35View *v,const char *sel,Mac21Word *a,Mac21Word *r)
{
    T35Text *t=t35_now(v);
    T35Output *out=&v->output;
    M26Value *o;
    unsigned lo=t35_start(t),hi=t35_end(t);
    int rich,op;
    *r=0;
    op=t35_command(g,v,sel,r);
    if(op>=0)return op;
    if(!strcmp(sel,"string") || !strcmp(sel,"stringValue") || !strcmp(sel,"ryz_selectedString") ||
       !strcmp(sel,"RTFFromRange:") || !strcmp(sel,"ryz_RTF")){
        rich=sel[0]=='R' || !strcmp(sel,"ryz_RTF");
        if(sel[0]=='R'){
            if(!t35_range(t,a[0],a[1],&lo,&hi))return 1;
        }else if(strcmp(sel,"ryz_selectedString")){lo=0;hi=t->n;}
        if(!t35_encode(out,t,lo,hi,rich))return 1;
        return m26_result(g->posix->foundation,m26_blob(g->posix->foundation,
                          rich?FData:FString,out->bytes,out->n),r,1);
    }
    if(!strcmp(sel,"selectedRange")){
        *r=t35_units(t,lo);
        g->io.second=t35_units(t,hi)-*r;
        g->io.pairresult=1;
    }else if(!strcmp(sel,"setSelectedRange:")){
        if(v->view.selectable && t35_range(t,a[0],a[1],&lo,&hi)){
            t35_cursor(t,lo,hi);
            v->view.dirty=1;*r=1;
        }
    }else if(!strcmp(sel,"isRichText"))*r=1;
    else if(!strcmp(sel,"isDocumentEdited"))*r=t35_dirty(v)!=0;
    else if(!strcmp(sel,"ryz_fileError"))*r=v->error;
    else if(!strcmp(sel,"ryz_typingStyle"))*r=t->typing;
    else if(!strcmp(sel,"ryz_toggleStyle:"))*r=a[0]<=T35Mask && t35_toggle(v,(unsigned)a[0]);
    else if(!strcmp(sel,"ryz_styleAtIndex:")){
        if(t35_range(t,a[0],0,&lo,&hi) && lo<t->n)*r=t->value[lo]>>T35Shift;
    }else if(!strcmp(sel,"setString:") || !strcmp(sel,"setStringValue:") ||
             !strcmp(sel,"insertText:") || !strcmp(sel,"ryz_setRTF:") ||
             !strcmp(sel,"replaceCharactersInRange:withString:") ||
             !strcmp(sel,"replaceCharactersInRange:withRTF:")){
        int range=!strncmp(sel,"replace",7),insert=sel[0]=='i';
        rich=!strcmp(sel,"ryz_setRTF:") || !strcmp(sel,"replaceCharactersInRange:withRTF:");
        if(range){
            if(!t35_range(t,a[0],a[1],&lo,&hi))return 1;
        }else if(!insert){lo=0;hi=t->n;}
        o=m26_get(g,a[range?2:0]);
        if(!m26_as(o,rich?FData:FString))return 1;
        if(rich){
            if(!t35_decode(&v->part,o->bytes,o->count))return 1;
        }else if(!t35_plain(&v->part,o->bytes,o->count,insert?t->typing:0))return 1;
        *r=t35_replace(v,lo,hi,insert);
#ifdef M33_SHELL
    }else if(!strcmp(sel,"ryz_openRTFAtPath:") || !strcmp(sel,"ryz_openOrCreateRTF:") ||
             !strcmp(sel,"ryz_saveRTFAs:")){
        return t35_file(g,v,sel,a[0],r);
#endif
    }else return -1;
    return 1;
}
