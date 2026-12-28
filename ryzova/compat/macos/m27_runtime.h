/* SPDX-License-Identifier: GPL-3.0-only */
#include "m27_geometry.h"
#include "m27_stroke.h"
#include "m27_values.h"
#include "m27_raster.h"
#include "m27_commands.h"

static int
m27_framework(const char *name)
{
    return !strcmp(name,"/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics") ||
           !strcmp(name,"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics");
}

static uint64_t
m27_bind(Mac22 *p,const char *name)
{
    unsigned i;
    if(!p || !p->options.graphics || strncmp(name,"_CG",3))return 0;
    for(i=0;i<M27Calls && i<128;i++){
        if(strcmp(name+3,m27_names[i]))continue;
        p->graphics_imports[i/64]|=UINT64_C(1)<<(i%64);
        return M27Base+16*i;
    }
    return 0;
}

static int
m27_start(M20Graph *g)
{
    Mac22 *p=g->posix;
    Mac27 *q=malloc(sizeof *q);
    if(!q)return 0;
    memset(q,0,sizeof *q);
    q->base=p->foundation->base+M26Storage;
    p->graphics=q;
    return 1;
}

static int
q27_command(M20Graph *g,const char *name,Mac21Word *a,Mac21Word *r)
{
    Mac27 *q=g->posix->graphics;
    Q27Matrix m=q27_identity;
    Q27Value *v;
    Q27Context *c;
    unsigned i,kind,info;
    unsigned char raw[4];
    double color[4];
    int gray;
    const char *op;
    if(!strcmp(name,"BitmapContextCreate")){
        if(g->page==16384)info=(unsigned)a[6];
        else{
            if(!m22_copy(g,g->io.sp+8,raw,4,PgR))return 0;
            info=dm32(raw);
        }
        return q27_context(g,a,info,r);
    }
    if(!strncmp(name,"ColorSpaceCreateDevice",22)){
        v=q27_new(q,QSpace,0);
        if(!v)return 0;
        v->info=!strcmp(name+22,"RGB")?3:1;
        *r=v->id;
        return 1;
    }
    if(!strncmp(name,"ColorCreateGeneric",18)){
        gray=!strcmp(name+18,"Gray");
        if(!q27_numbers(g,0,color,gray?2:4))return 0;
        v=q27_new(q,QColor,0);
        if(!v)return 0;
        v->info=q27_color(color,gray);
        *r=v->id;
        return 1;
    }
    if(!strncmp(name,"PathCreateWith",14)){
        q->temp.n=0;
        if(a[0] && !q27_matrix(g,a[0],&m))return 0;
        op=!strcmp(name+14,"Rect")?"AddRect":!strcmp(name+14,"RoundedRect")?
           "AddRoundedRect":"AddEllipseInRect";
        return q27_build(g,&q->temp,op,&m,a+1) && q27_copy_path(q,&q->temp,0,r);
    }
    if(!strcmp(name,"PathCreateMutable"))return q27_copy_path(q,NULL,1,r);
    if(!strcmp(name,"GradientCreateWithColorComponents"))return q27_make_gradient(g,a,r);
    if(!strncmp(name,"BitmapContext",13)){kind=QContext;i=13;}
    else if(!strncmp(name,"Context",7)){kind=QContext;i=7;}
    else if(!strncmp(name,"ColorSpace",10)){kind=QSpace;i=10;}
    else if(!strncmp(name,"Color",5)){kind=QColor;i=5;}
    else if(!strncmp(name,"Image",5)){kind=QImage;i=5;}
    else if(!strncmp(name,"Gradient",8)){kind=QGradient;i=8;}
    else if(!strncmp(name,"Path",4)){kind=QPath;i=4;}
    else return 0;
    op=name+i;
    v=q27_get(q,a[0],kind);
    if(!v)return 0;
    if(!strcmp(op,"Retain")){v->refs++;*r=v->id;return 1;}
    if(!strcmp(op,"Release"))return q27_release(q,v);
    if(kind==QSpace){
        if(!strcmp(op,"GetNumberOfComponents"))*r=v->info;
        else if(!strcmp(op,"GetModel"))*r=v->info==3;
        else return 0;
        return 1;
    }
    if(kind==QPath){
        Q27Path *path=v->ptr;
        if(!strcmp(op,"CreateCopy") || !strcmp(op,"CreateMutableCopy"))
            return q27_copy_path(q,path,op[6]=='M',r);
        if(!strcmp(op,"CreateCopyByTransformingPath") || !strcmp(op,"CreateMutableCopyByTransformingPath")){
            if(a[1] && !q27_matrix(g,a[1],&m))return 0;
            return q27_transform_copy(q,path,&m,op[6]=='M',r);
        }
        if(!strcmp(op,"IsEmpty")){*r=path->n==0;return 1;}
        if(!v->info)return 0;
        if(strcmp(op,"CloseSubpath") && a[1] && !q27_matrix(g,a[1],&m))return 0;
        return q27_build(g,path,op,&m,a+2);
    }
    if(kind==QImage)return q27_property(v->ptr,op,r);
    if(kind!=QContext)return 0;
    c=v->ptr;
    if(i==7)return q27_draw(g,c,op,a,r);
    if(!strcmp(op,"CreateImage"))return q27_snapshot(g,&c->surface,r);
    return q27_property(&c->surface,op,r);
}

static int
m27_invoke(M20Graph *g,uint64_t pc,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    unsigned i;
    if(pc%16 || pc-M27Base>=M27Calls*16)return 0;
    i=(unsigned)((pc-M27Base)/16);
    if(i>=128 || !(p->graphics_imports[i/64]&(UINT64_C(1)<<(i%64))))return 0;
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    p->calls++;
    p->graphics->calls++;
    *r=0;
    if(!q27_command(g,m27_names[i],a,r)){
        if(!g->error)g->error="graphics-service";
        return 0;
    }
    return Mac21Return;
}

static void
m27_finish(Mac22 *p)
{
    Mac27 *q=p->graphics;
    unsigned live=q->live,i,level=0;
    Q27Value *v;
    Q27Context *c;
    for(i=0;i<M27Slots;i++){
        v=q->values+i;
        if(!v->refs)continue;
        if(v->kind==QContext){
            c=v->ptr;
            level+=c->level;
        }
        if(v->refs>v->pins){
            v->refs=v->pins+1;
            q27_drop(q,v);
        }
    }
    if(!p->task){
#ifdef CW_PLAN9
        fprint(2,"M27_GRAPHICS cg_calls=%ud cg_live=%ud cg_peak=%ud cg_bytes=%ud cg_left=%ud cg_work=%ud cg_depth=%ud draws=%ud clips=%ud saves=%ud restores=%ud snapshots=%ud curves=%ud blits=%ud gradients=%ud pixels=%ud\n",
#else
        fprintf(stderr,"M27_GRAPHICS cg_calls=%u cg_live=%u cg_peak=%u cg_bytes=%u cg_left=%u cg_work=%u cg_depth=%u draws=%u clips=%u saves=%u restores=%u snapshots=%u curves=%u blits=%u gradients=%u pixels=%u\n",
#endif
                q->calls,live,q->peak,q->high,q->memory,q->work,level,q->draws,q->clips,q->saves,q->restores,
                q->images,q->curves,q->blits,q->gradients,q->pixels);
    }
    free(q);
}
