/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef MAC_PLAN9
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#include <stdlib.h>
#endif
#include "m14_dyld.h"
#ifdef MAC_PLAN9
#include <ryzmem.h>
#else
#include "../../../sys/include/ryzmem.h"
#endif

typedef unsigned char Byte;
typedef unsigned int U32;
typedef unsigned long long U64;

enum {
    Segment64 = 0x19, Symtab = 2, Dysymtab = 0xb, Dylib = 0xc,
    Dyld = 0xe, Uuid = 0x1b, Signature = 0x1d, FunctionStarts = 0x26,
    DataInCode = 0x29, SourceVersion = 0x2a, BuildVersion = 0x32
};

#define Rpath 0x8000001cU
#define Main 0x80000028U
#define Exports 0x80000033U
#define Chained 0x80000034U

static U32
u16(const Byte *p)
{
    return p[0] | (U32)p[1]<<8;
}

static U32
u32(const Byte *p)
{
    return u16(p) | u16(p+2)<<16;
}

static U64
u64(const Byte *p)
{
    return u32(p) | (U64)u32(p+4)<<32;
}

static void
put64(Byte *p, U64 value)
{
    unsigned int i;
    for(i=0; i<8; i++)
        p[i] = value>>(i*8);
}

static int
span(U64 total, U64 offset, U64 bytes)
{
    return offset<=total && bytes<=total-offset;
}

static int
within(U64 base, U64 total, U64 offset, U64 bytes)
{
    return offset>=base && span(total, offset-base, bytes);
}

static int
fixed(const Byte *name, const char *expected)
{
    unsigned int n = strlen(expected), i;
    if(memcmp(name, expected, n))
        return 0;
    for(i=n; i<16; i++)
        if(name[i])
            return 0;
    return 1;
}

static int
load_path(const Byte *cmd, U32 size, U32 minimum, const char *expected)
{
    U32 off = u32(cmd+8), len = strlen(expected)+1;
    return off>=minimum && span(size, off, len) && !memcmp(cmd+off, expected, len);
}

int
mac8_access(const Mac8Image *plan, U64 at, U32 bytes, U32 rights)
{
    unsigned int i;
    if(!plan || at<MAC8_BASE || !bytes || !rights || (rights&~7U))
        return 0;
    for(i=1; i<Mac8Segments; i++){
        const Mac8Segment *s = &plan->segments[i];
        if((s->protection&rights)==rights && within(s->offset, s->bytes, at-MAC8_BASE, bytes))
            return 1;
    }
    return 0;
}

/* Validate and retain the five-segment layout used by the CLI profiles.
 * __PAGEZERO is a guard region and never consumes backing storage. */
static int
segment(const Byte *cmd, U32 size, U32 length, U32 i, U64 *preferred,
        Mac8Image *plan, U32 *text_start, U32 *text_bytes, int sparse, int gui, Mac15Info *objc)
{
    static const char *names[] = {"__PAGEZERO", "__TEXT", "__DATA_CONST", "__DATA", "__LINKEDIT"};
    static const U32 rights[] = {0, 5, 3, 3, 1};
    U32 sections, j, flags, align;
    U64 va, vm, off, file, rva, previous, start, bytes;
    Mac8Segment *s;
    const Byte *sec;

    if(i>=Mac8Segments || size<72 || !fixed(cmd+8, names[i]))
        return 0;
    sections = u32(cmd+64);
    if(sections>32 || size!=72+sections*80 || u32(cmd+56)!=rights[i] ||
       u32(cmd+60)!=rights[i] || u32(cmd+68)!=(i==2?16U:0))
        return 0;
    va=u64(cmd+24); vm=u64(cmd+32); off=u64(cmd+40); file=u64(cmd+48);
    if(i==0){
        if(va || off || file || sections || vm<65536 || vm%plan->page ||
           vm>0x800000000000ULL-Mac8Limit)
            return 0;
        *preferred=vm;
        return 1;
    }
    s=&plan->segments[i];
    rva=plan->mapped_bytes;
    if(sparse)rva=(rva+plan->page-1)&~((U64)plan->page-1);
    if(va!=*preferred+rva || off!=rva || !vm ||
       (!sparse && vm%plan->page && (i!=4 || vm!=file)) ||
       !span(Mac8Limit,rva,vm) || !file || file>vm || !span(length,off,file) ||
       (i<4 && file!=vm) || (i==4 && (off+file!=length || sections)))
        return 0;
    s->offset=rva; s->bytes=vm; s->file_bytes=file;
    s->protection=i==2?Mac8Read:rights[i];
    plan->mapped_bytes=rva+vm;
    previous=va;
    for(j=0; j<sections; j++){
        sec=cmd+72+j*80;
        start=u64(sec+32); bytes=u64(sec+40); flags=u32(sec+64)&255;
        align=u32(sec+52);
        if(!fixed(sec+16,names[i]) || start<previous || !within(va,vm,start,bytes) ||
           align>14 || start%((U64)1<<align) || u32(sec+56) || u32(sec+60))
            return 0;
        previous=start+bytes;
        if(flags==1){
            if(i!=3 || !bytes || u32(sec+48))
                return 0;
            if(fixed(sec,"__bss") && !plan->bss_bytes)
                plan->bss=start-*preferred;
            else if(!fixed(sec,"__common") || !plan->bss_bytes || j+1!=sections)
                return 0;
            plan->bss_bytes=start+bytes-*preferred-plan->bss;
        }else{
            if((i==3 && plan->bss_bytes) ||
               (flags!=0 && flags!=2 && flags!=6 && flags!=8 &&
                !(i==3 && flags==5 && (objc || (gui && sparse)) && fixed(sec,"__objc_selrefs")) &&
                !(sparse && i==3 && flags==7 && fixed(sec,"__la_symbol_ptr")) &&
                !(flags==11 && i==1 && fixed(sec,"__eh_frame"))) ||
               !within(va,file,start,bytes) || u32(sec+48)!=off+(start-va))
                return 0;
        }
        if(objc && (fixed(sec,"__objc_classlist") || fixed(sec,"__objc_selrefs"))){
            if((i!=2 && i!=3) || start%8 || !bytes || bytes%8 || flags==1)return 0;
            if(fixed(sec,"__objc_classlist")){
                if(objc->classes || bytes/8>Mac15Classes)return 0;
                objc->classes=start-*preferred;
                objc->count=bytes/8;
            }else{
                if(objc->selectors || bytes/8>Mac15Selectors)return 0;
                objc->selectors=start-*preferred;
                objc->refs=bytes/8;
            }
        }
        if(objc && (fixed(sec,"__objc_catlist") || fixed(sec,"__objc_nlclslist") ||
                     fixed(sec,"__objc_nlcatlist")))return 0;
        if(i==1 && fixed(sec,"__text")){
            if(*text_bytes || flags || !bytes || (u32(sec+64)&0x80000000U)==0)
                return 0;
            *text_start=start-*preferred;
            *text_bytes=bytes;
        }
    }
    return 1;
}

static int
linkedit(const Mac8Image *plan, U32 off, U64 size)
{
    const Mac8Segment *s=&plan->segments[4];
    return within(s->offset,s->file_bytes,off,size);
}

#include "m14_exports.h"

static int
walk_chains(const Byte *image, U32 offset, U32 length, Mac8Image *plan, Byte *arena, Mac8Bind bind, U32 system, U32 zlib, Mac14Object *o)
{
    const Byte *p=image+offset, *record;
    U32 starts, imports, symbols, i, name, at, record_end, rel, pages, page, start, slot;
    U32 previous, next, ordinal, bind_count=0, rebase_count=0, fixup_pages=0;
    U64 value, target, resolved;
    U32 segments=o?o->segments:Mac8Segments, header=4+4*segments, index;
    U32 token=o?o->tokens:0, base=o?o->base:0, objc=o?o->objc.ordinal:0;
    Byte referenced[Mac8Imports];
    const Mac8Segment *s;
    unsigned int j;

    memset(referenced,0,sizeof referenced);
    if(length<28 || u32(p) || u32(p+20)!=1 || u32(p+24))
        return 0;
    starts=u32(p+4); imports=u32(p+8); symbols=u32(p+12); i=u32(p+16);
    if((!i && !o) || i>Mac8Imports-token || starts<28 || !span(length,starts,header) ||
       imports<starts+header || !span(length,imports,i*4) ||
       symbols<imports+i*4 || symbols>length || u32(p+starts)!=segments)
        return 0;
    plan->imports=i;
    for(i=0; i<plan->imports; i++){
        name=u32(p+imports+4*i);
        if(!(name&511) || ((name&511)!=system && (name&511)!=objc && (!zlib || (name&511)!=zlib) &&
           (!o || (name&511)>o->dependencies || !o->provider[name&511])) ||
           !span(length-symbols,name>>9,2))
            return 0;
        plan->system_import[i]=(name&511)==objc?Mac15Import:(name&511)==system;
        at=symbols+(name>>9);
        if(p[at]!='_')
            return 0;
        for(j=0; j<128 && j<length-at && p[at+j]; j++)
            if(p[at+j]<33 || p[at+j]>126)
                return 0;
        if(j==128 || j==length-at)
            return 0;
        plan->names[i]=offset+at;
    }
    previous=starts+header;
    for(index=0; index<segments; index++){
        i=o?o->index[index]:index;
        rel=u32(p+starts+4+4*index);
        if(i!=2 && i!=3){
            if(rel)
                return 0;
            continue;
        }
        if(o && !rel)continue;
        if(rel<header || !span(imports-starts,rel,22) || starts+rel<previous)
            return 0;
        at=starts+rel;
        record=p+at;
        record_end=u32(record);
        pages=u16(record+20);
        s=&plan->segments[i];
        if(!pages || pages>s->bytes/plan->page || record_end!=22+pages*2 ||
           !span(imports,at,record_end) || u16(record+4)!=plan->page ||
           u16(record+6)!=6 || u64(record+8)!=s->offset || u32(record+16))
            return 0;
        previous=at+record_end;
        for(page=0; page<pages; page++){
            start=u16(record+22+page*2);
            if(start==65535)
                continue;
            if(start&0x8000)
                return 0; /* One chain start per page. */
            fixup_pages++;
            for(;;){
                if(start%4 || !span(plan->page,start,8))
                    return 0;
                slot=s->offset+page*plan->page+start;
                if(!within(s->offset,s->file_bytes,slot,8) ||
                   (plan->bss_bytes && slot<plan->bss+plan->bss_bytes && plan->bss<slot+8))
                    return 0;
                value=u64(image+slot);
                next=(value>>51)&4095;
                if(value>>63){
                    ordinal=value&0xffffff;
                    if(ordinal>=plan->imports || ((value>>24)&0x7ffffffULL))
                        return 0;
                    target=MAC8_UNRESOLVED+16*(token+ordinal);
                    if(o && !plan->system_import[ordinal]){
                        name=plan->names[ordinal];
                        target=private_bind(o,u32(p+imports+4*ordinal)&511,image+name);
                        if(!target)return 0;
                    }
                    if(arena && bind && plan->system_import[ordinal]==1){
                        resolved=bind((const char *)image+plan->names[ordinal]);
                        if(resolved)
                            target=resolved;
                    }
                    referenced[ordinal]=1;
                    bind_count++;
                }else{
                    target=value&0xfffffffffULL;
                    if(((value>>36)&0x7fff) || !mac8_access(plan,MAC8_BASE+target,1,Mac8Read))
                        return 0;
                    target+=MAC8_BASE+base;
                    rebase_count++;
                }
                if(arena)
                    put64(arena+slot,target);
                if(!next)
                    break;
                if(next<2)
                    return 0;
                start+=next*4;
            }
        }
    }
    for(i=0; i<plan->imports; i++)
        if(!referenced[i])
            return 0;
    plan->binds=bind_count;
    plan->rebases=rebase_count;
    plan->fixup_pages=fixup_pages;
    return 1;
}

typedef struct MacGuiLibs MacGuiLibs;
struct MacGuiLibs {
    Mac8Bind data;
    U32 cocoa, objc;
    Mac14Object *object;
};

/* Bounded classic dyld pointer streams. Lazy imports are bound eagerly.
 * Other opcode forms require separate validation before admission. */
static int
classic_stream(const Byte *image, U32 off, U32 bytes, int rebase,
               Mac8Image *plan, Byte *arena, Mac8Bind bind, U32 system, U64 preferred, MacGuiLibs *gui)
{
    U32 i=0, op, value, seg=0, ordinal=0, name=0, type=0, count, shift, b;
    Mac14Object *o=gui->object;
    U32 token=o?o->tokens:0;
    U64 at=0, target, slot, delta;
    int done=0;
    while(i<bytes){
        op=image[off+i++];
        value=op&15;
        if(!op){
            done=1;
            seg=ordinal=name=type=0;
            continue;
        }
        done=0;
        if((rebase && op==0x11) || (!rebase && op==0x51)){type=1;continue;}
        if(!rebase && (op&0xf0)==0x10){ordinal=value;continue;}
        if(!rebase && op==0x40){
            name=off+i;
            while(i<bytes && i+off-name<128 && image[off+i]>=33 && image[off+i]<=126)i++;
            if(i==bytes || off+i==name || image[off+i++])return 0;
            continue;
        }
        if((op&0xf0)==(rebase?0x20:0x70)){
            if(o && value>=o->segments)return 0;
            seg=o?o->index[value]:value;
            if(seg!=2 && seg!=3)return 0;
            at=0;
            for(shift=0;;shift+=7){
                if(i>=bytes || shift>28)return 0;
                b=image[off+i++];
                at|=(U64)(b&127)<<shift;
                if(!(b&128))break;
            }
            continue;
        }
        if(gui->data && seg && rebase && (op&0xf0)==0x40){
            at+=8*value;
            if(at>plan->segments[seg].file_bytes)return 0;
            continue;
        }
        if(gui->data && seg && !rebase && op==0x80){
            /* Zig emits negative bind deltas as two's-complement ULEB64. */
            delta=0;
            for(shift=0;;shift+=7){
                if(i>=bytes || shift>63)return 0;
                b=image[off+i++];
                if(shift==63 && b>1)return 0;
                delta|=(U64)(b&127)<<shift;
                if(!(b&128))break;
            }
            at+=delta;
            if(at>plan->segments[seg].file_bytes)return 0;
            continue;
        }
        if(rebase && (op&0xf0)==0x50)count=value;
        else if(!rebase && op==0x90)count=1;
        else return 0;
        while(count--){
            if(!seg || !span(plan->segments[seg].file_bytes,at,8) || at%8)return 0;
            slot=plan->segments[seg].offset+at;
            if(rebase){
                target=u64(image+slot);
                if(!type || target<preferred || target-preferred>=plan->mapped_bytes ||
                   !mac8_access(plan,MAC8_BASE+(target-preferred),1,Mac8Read))return 0;
                target=MAC8_BASE+(o?o->base:0)+(target-preferred);
                plan->rebases++;
            }else{
                U32 n=plan->imports;
                if(!name || !ordinal || n>=Mac8Imports-token)return 0;
                target=0;
                if(ordinal==system)plan->system_import[n]=1;
                else if(o && ordinal==o->objc.ordinal)plan->system_import[n]=Mac15Import;
                else if(o){
                    target=private_bind(o,ordinal,image+name);
                    if(!target)return 0;
                    plan->system_import[n]=0;
                }
                else if(gui->data && ordinal==gui->cocoa)plan->system_import[n]=2;
                else if(gui->data && ordinal==gui->objc)plan->system_import[n]=3;
                else return 0;
                plan->names[n]=name;
                plan->imports++;
                plan->binds++;
                if(plan->system_import[n]==2)target=gui->data((const char *)image+name);
                else if(plan->system_import[n]==1 && bind)target=bind((const char *)image+name);
                if(!target)target=MAC8_UNRESOLVED+16*(token+n);
            }
            if(arena)put64(arena+slot,target);
            at+=8;
        }
    }
    return done || !bytes;
}

static int
classic_fixups(const Byte *image, const Byte *cmd, Mac8Image *plan, Byte *arena,
               Mac8Bind bind, U32 system, U64 preferred, MacGuiLibs *gui)
{
    U32 i,off,size;
    plan->imports=plan->binds=plan->rebases=0;
    for(i=0;i<5;i++){
        off=u32(cmd+8+8*i);
        size=u32(cmd+12+8*i);
        if(!size)continue;
        if(!linkedit(plan,off,size) || i==2)return 0;
        if(i!=4 && !classic_stream(image,off,size,i==0,plan,arena,bind,system,preferred,gui))return 0;
    }
    return 1;
}

int
mac8_load_bound(const Byte *image, U32 length, Byte *arena, U32 capacity, Mac8Image *out, Mac8Bind bind)
{
    return mac8_load_profile(image,length,arena,capacity,out,bind,0);
}

static int
load_profile(const Byte *image, U32 length, Byte *arena, U32 capacity, Mac8Image *out, Mac8Bind bind, Mac8Bind graphics, Mac14Object *o, int library)
{
    MacGuiLibs gui;
    Mac8Image plan;
    RyzMemSpace space;
    const Byte *cmd, *classic=0;
    U32 offset, end, count, kind, size, i, nsegments=0, text_start=0, text_bytes=0;
    U32 flags, seen=0, bit, fixoff=0, fixbytes=0, libraries=0, system=0, zlib=0;
    U64 preferred=0, entry=0;
    U32 last=0;

    if(!image || !arena || !out || length<32 || length>Mac8Limit ||
       u32(image)!=0xfeedfacfU || u32(image+12)!=(library?6U:2U) || u32(image+28))
        return 0;
    memset(&gui,0,sizeof gui);
    gui.data=graphics;
    memset(&plan,0,sizeof plan);
    plan.cpu=u32(image+4);
    if(plan.cpu==0x01000007U && u32(image+8)==3)
        plan.page=4096;
    else if(plan.cpu==0x0100000cU && u32(image+8)==0)
        plan.page=16384;
    else return 0;
    flags=u32(image+24);
    count=u32(image+16);
    size=u32(image+20);
    if((library ? ((flags&~0x100085U) || (flags&0x84)!=0x84) :
        ((flags&~0x300085U) || (flags&0x200004U)!=0x200004U)) ||
       (o && !(flags&0x80)) ||
       !count || count>32 || size>plan.page-32 || !span(length,32,size))
        return 0;
    end=32+size;
    for(offset=32,i=0; i<count; i++,offset+=size){
        if(!span(end,offset,8))
            return 0;
        cmd=image+offset;
        kind=u32(cmd);
        size=u32(cmd+4);
        if(size<8 || size%8 || !span(end,offset,size))
            return 0;
        if(kind==Segment64){
            U32 index=nsegments;
            if(seen || nsegments>=Mac8Segments || size<72)return 0;
            if(library){
                index=fixed(cmd+8,"__TEXT")?1:fixed(cmd+8,"__DATA_CONST")?2:
                      fixed(cmd+8,"__DATA")?3:4;
                if(index<=last || (!last && index!=1))return 0;
            }
            if(!segment(cmd,size,length,index,&preferred,&plan,&text_start,&text_bytes,
                        (flags&0x100000U)!=0,graphics!=0,
                        o && o->objc.enabled?&o->objc:0))return 0;
            if(o)o->index[nsegments]=index;
            last=index;
            nsegments++;
            continue;
        }
        if(last!=4)
            return 0;
        switch(kind){
        case Main:
            bit=1;
            if(library || size!=24 || (u64(cmd+16) && (!classic || u64(cmd+16)>16*1024*1024U)))return 0;
            entry=u64(cmd+8);
            break;
        case 0xd: /* LC_ID_DYLIB */
            if(!library || size<24 || !install_key(cmd,size))return 0;
            o->id=offset+u32(cmd+8);
            o->version=u32(cmd+16);
            bit=1;
            break;
        case Dylib:
            if(size<24 || (o && libraries>=Mac14Libraries+1+o->objc.enabled))return 0;
            if(load_path(cmd,size,24,"/usr/lib/libSystem.B.dylib")){
                bit=2;
                system=++libraries;
            }else if(o && o->objc.enabled && load_path(cmd,size,24,"/usr/lib/libobjc.A.dylib")){
                bit=65536;
                o->objc.ordinal=++libraries;
            }else if(o){
                const char *key=install_key(cmd,size);
                if(!key)return 0;
                o->need[++libraries]=key;
                o->minimum[libraries]=u32(cmd+20);
                continue;
            }else if(load_path(cmd,size,24,"/usr/lib/libz.1.dylib")){
                bit=8192;
                zlib=++libraries;
            }else if(graphics && classic && (load_path(cmd,size,24,"/System/Library/Frameworks/Cocoa.framework/Versions/A/Cocoa") ||
                      load_path(cmd,size,24,"/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"))){
                bit=32768;gui.cocoa=++libraries;
            }else if(graphics && classic && load_path(cmd,size,24,"/usr/lib/libobjc.A.dylib")){
                bit=65536;gui.objc=++libraries;
            }else{
#ifdef MAC_PLAN9
                char display[128];
                U32 pos=u32(cmd+8), n=0;
                if(pos>=24 && pos<size && memchr(cmd+pos, 0, size-pos)){
                    while(n+1<sizeof display && cmd[pos+n]){
                        Byte c=cmd[pos+n];
                        display[n++]=c>=32 && c<127 ? c : '?';
                    }
                    display[n]=0;
                    fprint(2,"unsupported Mach-O library: %s\n",display);
                }
#endif
                return 0;
            }
            break;
        case Dyld:case Rpath:
            bit=kind==Dyld?4:16384;
            if(library && kind==Dyld)return 0;
            if(o && kind==Rpath && size>=16 &&
               (load_path(cmd,size,12,"@loader_path") ||
                load_path(cmd,size,12,"@executable_path/../Frameworks")))break;
            if(size<16 || !load_path(cmd,size,12,kind==Dyld?"/usr/lib/dyld":"/usr/local/lib"))
                return 0;
            break;
        case 0x80000022U:
            bit=8;
            if(size!=48 || plan.cpu!=0x01000007U)return 0;
            classic=cmd;
            break;
        case Chained:case Exports:case FunctionStarts:case DataInCode:case Signature:
            bit=kind==Chained?8:kind==Exports?16:kind==FunctionStarts?32:kind==DataInCode?64:128;
            if(size!=16 || !linkedit(&plan,u32(cmd+8),u32(cmd+12)))return 0;
            if(o && kind==Exports){o->exports=u32(cmd+8); o->export_bytes=u32(cmd+12);}
            if(kind==Chained){fixoff=u32(cmd+8); fixbytes=u32(cmd+12);}
            if(kind==Signature && (u32(cmd+12)<12 || memcmp(image+u32(cmd+8),"\xfa\xde\x0c\xc0",4)))
                return 0;
            break;
        case Uuid:case SourceVersion:
            bit=kind==Uuid?256:512;
            if(size!=(kind==Uuid?24:16))return 0;
            break;
        case BuildVersion:
            bit=1024;
            if(size<24 || u32(cmd+8)!=1 || (U64)u32(cmd+20)*8!=size-24)return 0;
            break;
        case Symtab:
            bit=2048;
            if(size!=24 || !linkedit(&plan,u32(cmd+8),(U64)u32(cmd+12)*16) ||
               !linkedit(&plan,u32(cmd+16),u32(cmd+20)))return 0;
            break;
        case Dysymtab:
            bit=4096;
            if(size!=80 || u32(cmd+32) || u32(cmd+36) || u32(cmd+40) ||
               u32(cmd+44) || u32(cmd+48) || u32(cmd+52) || u32(cmd+64) ||
               u32(cmd+68) || u32(cmd+72) || u32(cmd+76) ||
               !linkedit(&plan,u32(cmd+56),(U64)u32(cmd+60)*4))return 0;
            break;
        default:
            return 0;
        }
        if(seen&bit)return 0;
        seen|=bit;
    }
    if(offset!=end || last!=4 || !(seen&1) || !text_bytes || text_start<end ||
       (plan.cpu==0x0100000cU && (!(seen&128) || entry%4)) ||
       (!library && ((seen&15)!=15 || !within(text_start,text_bytes,entry,1))) ||
       (!classic && !plan.bss_bytes && !o) || capacity<plan.mapped_bytes)return 0;
    plan.entry=entry;
    if(o){
        if(classic && (seen&16))return 0;
        if(classic){
            o->exports=u32(classic+40);
            o->export_bytes=u32(classic+44);
            if(o->export_bytes && !linkedit(&plan,o->exports,o->export_bytes))return 0;
        }
        if((seen&8) && !classic && !fixbytes)return 0;
        o->plan=plan;
        o->text=text_start;
        o->text_size=text_bytes;
        o->preferred=preferred;
        o->segments=nsegments;
        o->dependencies=libraries;
        o->system=system;
        o->classic=classic;
        o->fixoff=fixoff;
        o->fixbytes=fixbytes;
        return 1;
    }
    if(!(classic ? classic_fixups(image,classic,&plan,0,0,system,preferred,&gui) :
         walk_chains(image,fixoff,fixbytes,&plan,0,0,system,zlib,0)))return 0;
    /* Check final guest addresses and post-fixup protections before writing.
     * __PAGEZERO and any sparse gaps stay outside the accessible map. */
    ryzmem_space(&space,capacity);
    for(i=1; i<Mac8Segments; i++){
        Mac8Segment *s=&plan.segments[i];
        if(!ryzmem_map(&space,MAC8_BASE+s->offset,s->bytes,s->protection))
            return 0;
    }
    if(!ryzmem_access(&space,MAC8_BASE+entry,1,RyzMemExec))
        return 0;
    memset(arena,0,plan.mapped_bytes);
    memmove(arena,image,length);
    memset(arena+plan.bss,0,plan.bss_bytes);
    /* The second pass reads identical, caller-owned immutable input. */
    if(!(classic ? classic_fixups(image,classic,&plan,arena,bind,system,preferred,&gui) : walk_chains(image,fixoff,fixbytes,&plan,arena,bind,system,zlib,0)))
        return 0;
    *out=plan;
    return 1;
}


#include "m14_link.h"

int
mac8_load_profile(const Byte *image, U32 length, Byte *arena, U32 capacity, Mac8Image *out,
                  Mac8Bind bind, Mac8Bind graphics)
{
    return load_profile(image,length,arena,capacity,out,bind,graphics,0,0);
}

int
mac8_load(const Byte *image, U32 length, Byte *arena, U32 capacity, Mac8Image *out)
{
    return mac8_load_bound(image, length, arena, capacity, out, 0);
}
