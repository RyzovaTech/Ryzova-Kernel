/* SPDX-License-Identifier: GPL-3.0-only */
static const char *m28_names[]={
    "CGDataProviderCreateWithData","CGDataProviderCreateWithCFData",
    "CGDataProviderRetain","CGDataProviderRelease",
    "CGFontCreateWithDataProvider","CGFontRetain","CGFontRelease",
    "CGContextSetTextPosition","CGContextSetTextMatrix","CGContextSetTextDrawingMode",
    "CGContextSetCharacterSpacing",
    "CTFontCreateWithName","CTFontCreateWithGraphicsFont","CTFontCreateCopyWithAttributes",
    "CTFontGetSize","CTFontGetUnitsPerEm","CTFontGetGlyphCount",
    "CTFontCopyFamilyName","CTFontCopyPostScriptName","CTFontGetAscent","CTFontGetDescent",
    "CTFontGetLeading","CTFontGetXHeight","CTFontGetCapHeight","CTFontGetUnderlinePosition",
    "CTFontGetUnderlineThickness","CTFontGetGlyphsForCharacters","CTFontGetAdvancesForGlyphs",
    "CTFontCreatePathForGlyph","CTFontDrawGlyphs",
    "CFAttributedStringCreate","CFAttributedStringGetLength","CFAttributedStringGetString",
    "CFAttributedStringGetAttribute","CFAttributedStringGetAttributes",
    "CTTypesetterCreateWithAttributedString","CTTypesetterSuggestLineBreak",
    "CTTypesetterSuggestClusterBreak","CTTypesetterCreateLine",
    "CTLineCreateWithAttributedString","CTLineGetGlyphCount","CTLineGetGlyphRuns",
    "CTLineGetTypographicBounds","CTLineGetOffsetForStringIndex","CTLineGetStringIndexForPosition",
    "CTLineDraw","CTRunGetGlyphCount","CTRunGetGlyphs","CTRunGetPositions",
    "CTRunGetAdvances","CTRunGetStringIndices","CTRunGetAttributes","CTRunGetStatus",
    "CTRunGetTypographicBounds","CTRunDraw"
};
#define M28Calls (sizeof m28_names/sizeof m28_names[0])

static int
m28_framework(const char *name)
{
    return !strcmp(name,"/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText") ||
           !strcmp(name,"/System/Library/Frameworks/CoreText.framework/CoreText");
}

static uint64_t
m28_bind(Mac22 *p,unsigned provider,const char *name)
{
    unsigned i;
    if(provider==M28CT){
        for(i=0;i<M28Keys;i++)if(!strcmp(name,m28_keys[i]))return M28Global+8*i;
        if(strncmp(name,"_CT",3))return 0;
    }else if(provider==M27CG){
        if(strncmp(name,"_CG",3))return 0;
    }else if((provider!=M26CF && provider!=M26NS) || strncmp(name,"_CF",3))return 0;
    for(i=0;i<M28Calls && i<128;i++){
        if(strcmp(name+1,m28_names[i]))continue;
        p->text_imports[i/64]|=UINT64_C(1)<<(i%64);
        return M28Base+16*i;
    }
    return 0;
}

static int
m28_start(M20Graph *g)
{
    static const char *keys[]={"NSFont","NSKern","NSForegroundColorFromContext","NSLigature"};
    Mac22 *p=g->posix;
    Mac28 *t=malloc(sizeof *t);
    M26Value *o;
    unsigned i;
    if(!t)return 0;
    memset(t,0,sizeof *t);
    p->text=t;
    for(i=0;i<M28Keys;i++){
        o=m26_blob(p->foundation,FString,(const unsigned char *)keys[i],strlen(keys[i]));
        if(!o || !m22_store(g,p->base+M28KeyOffset+8*i,o->token,8))return 0;
        o->constant=1;
        t->keys[i]=o;
    }
    return 1;
}

static int
t28_charge(Mac28 *t,unsigned n)
{
    if(n>M28Work-t->work)return 0;
    t->work+=n;
    return 1;
}

/* Only ownership edges go into count/values. Text payload lengths
 * live in number and are retired on the last CF release. */
static M26Value *
t28_new(M20Graph *g,unsigned type,unsigned bytes)
{
    Mac26 *f=g->posix->foundation;
    Mac28 *t=g->posix->text;
    M26Value *o;
    if(bytes>M28Memory-f->textbytes)return NULL;
    o=m26_new(f,type);
    if(!o)return NULL;
    o->cls=FObject;
    if(bytes){
        o->bytes=malloc(bytes);
        if(!o->bytes){m26_drop(f,o);return NULL;}
        memset(o->bytes,0,bytes);
        o->number=bytes;
        f->textbytes+=bytes;
        if(t->high<f->textbytes)t->high=f->textbytes;
    }
    return o;
}

static void
t28_pin(M26Value *o,M26Value *child)
{
    o->values[o->count++]=child;
    m26_hold(child);
    if(!child->constant)child->pinned++;
}

#include "m28_truetype.h"
#include "m28_outlines.h"
#include "m28_fonts.h"
#include "m28_layout.h"

static int
m28_invoke(M20Graph *g,uint64_t pc,Mac21Word *a,Mac21Word *r)
{
    Mac22 *p=g->posix;
    unsigned i;
    const char *name;
    int ok;
    if(pc%16 || pc-M28Base>=M28Calls*16)return 0;
    i=(unsigned)((pc-M28Base)/16);
    if(i>=128 || !(p->text_imports[i/64]&(UINT64_C(1)<<(i%64))))return 0;
    if(p->calls>=M22CallLimit){g->error="posix-budget";return 0;}
    p->calls++;
    p->text->calls++;
    *r=0;
    name=m28_names[i];
    if(name[1]=='F')ok=t28_attributed(g,name+18,a,r);
    else if(name[1]=='G' || !strncmp(name,"CTFont",6))ok=t28_fonts(g,name,a,r);
    else ok=t28_lines(g,name+2,a,r);
    if(!ok && !g->error)g->error="text-service";
    return g->error?0:Mac21Return;
}

static void
m28_finish(Mac22 *p)
{
    Mac28 *t=p->text;
    if(!p->task){
#ifdef CW_PLAN9
        fprint(2,"M28_TEXT text_calls=%ud text_files=%ud text_fonts=%ud text_lines=%ud text_mapped=%ud text_missing=%ud text_drawn=%ud text_contours=%ud text_work=%ud text_bytes=%ud text_left=%ud\n",
#else
        fprintf(stderr,"M28_TEXT text_calls=%u text_files=%u text_fonts=%u text_lines=%u text_mapped=%u text_missing=%u text_drawn=%u text_contours=%u text_work=%u text_bytes=%u text_left=%u\n",
#endif
                t->calls,t->files,t->fonts,t->lines,t->mapped,t->missing,t->drawn,t->contours,
                t->work,t->high,p->foundation->textbytes);
    }
    free(t);
}
