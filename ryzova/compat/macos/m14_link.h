/* SPDX-License-Identifier: GPL-3.0-only */
/* Private to m8_image.c. All images are parsed before any fixup walk.
 * Only an explicitly supplied snapshot can satisfy an install name. */
static const char *
match_dependencies(Mac14Link *link)
{
    U32 i, j, k, l;
    Mac14Object *o, *p;
    for(i=0;i<=link->count;i++){
        o=&link->object[i];
        for(j=1;j<=o->dependencies;j++){
            if(j==o->system || j==o->objc.ordinal)continue;
            for(k=1;k<=link->count;k++){
                p=&link->object[k];
                if(strcmp(o->need[j],(const char *)p->file.bytes+p->id))continue;
                if(o==p)return "dyld: self dependency";
                if(o->minimum[j]>p->version)return "dyld: incompatible library version";
                for(l=1;l<j;l++)
                    if(o->provider[l]==p)return "dyld: repeated dependency";
                o->provider[j]=p;
                break;
            }
            if(!o->provider[j])return "dyld: missing library";
        }
    }
    /* With two libraries the only other cycle is a pair of back edges. */
    for(i=1;i<=link->count;i++){
        o=&link->object[i];
        for(j=1;j<=o->dependencies;j++){
            p=o->provider[j];
            if(p)
                for(k=1;k<=p->dependencies;k++)
                    if(p->provider[k]==o)return "dyld: cyclic dependencies";
        }
    }
    return 0;
}

static int
object_fixups(Mac14Object *o, Byte *arena, Mac8Bind bind)
{
    MacGuiLibs gui;
    memset(&gui,0,sizeof gui);
    gui.object=o;
    if(o->classic)
        return classic_fixups(o->file.bytes,o->classic,&o->plan,arena,bind,o->system,o->preferred,&gui);
    return !o->fixbytes || walk_chains(o->file.bytes,o->fixoff,o->fixbytes,&o->plan,
                                       arena,bind,o->system,0,o);
}

const char *
mac14_link(Mac14Link *link, Byte *arena, U32 capacity, Mac8Image *out, Mac8Bind bind)
{
    Mac14Object *o, *other;
    Mac8Segment *s;
    RyzMemSpace space;
    U32 i, j, top=0, imports=0;
    const char *error;
    TrieNode *nodes;
    if(!link || (!link->count && !link->object[0].objc.enabled) || link->count>Mac14Libraries || !arena || !out)
        return "dyld: invalid input";
    if(capacity>Mac8Limit)capacity=Mac8Limit;
    ryzmem_space(&space,capacity);
    for(i=0;i<=link->count;i++){
        o=&link->object[i];
        if(!load_profile(o->file.bytes,o->file.size,arena,capacity,&o->plan,0,0,o,i!=0))
            return "dyld: invalid Mach-O layout";
        if(o->objc.enabled && !o->objc.ordinal)return "objc: libobjc.A.dylib required";
        if(o->plan.cpu!=link->object[0].plan.cpu)return "dyld: CPU mismatch";
        top=(top+o->plan.page-1)&~(o->plan.page-1);
        if(!span(capacity,top,o->plan.mapped_bytes))return "dyld: image limit exceeded";
        o->base=top;
        top+=o->plan.mapped_bytes;
        for(j=1;j<Mac8Segments;j++){
            s=&o->plan.segments[j];
            if(!s->bytes)continue;
            if(!ryzmem_map(&space,MAC8_BASE+o->base+s->offset,s->bytes,s->protection))
                return "dyld: invalid segment map";
            if(i)link->sections++;
        }
        if(!i)continue;
        for(j=1;j<i;j++){
            other=&link->object[j];
            if(!strcmp((const char *)other->file.bytes+other->id,(const char *)o->file.bytes+o->id))
                return "dyld: duplicate install name";
        }
        nodes=malloc(2*Mac14Exports*sizeof(*nodes));
        if(!nodes)return "dyld: no trie storage";
        j=read_exports(o,nodes);
        free(nodes);
        if(!j)return "dyld: invalid export trie";
    }
    error=match_dependencies(link);
    if(error)return error;
    for(i=0;i<=link->count;i++){
        o=&link->object[i];
        o->tokens=imports;
        if(!object_fixups(o,0,0))return "dyld: unresolved symbol or invalid fixup";
        imports+=o->plan.imports;
    }
    /* Replay the same immutable inputs. Keep each token's symbol string
     * in the corresponding guest read-only __LINKEDIT mapping. */
    memset(arena,0,top);
    for(i=0;i<=link->count;i++){
        o=&link->object[i];
        memmove(arena+o->base,o->file.bytes,o->file.size);
        memset(arena+o->base+o->plan.bss,0,o->plan.bss_bytes);
        if(!object_fixups(o,arena+o->base,bind))return "dyld: changed input";
        if(!i)*out=o->plan;
        for(j=0;j<o->plan.imports;j++){
            out->names[o->tokens+j]=o->base+o->plan.names[j];
            out->system_import[o->tokens+j]=o->plan.system_import[j];
        }
    }
    out->imports=imports;
    out->mapped_bytes=top;
    return 0;
}
