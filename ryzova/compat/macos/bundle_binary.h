/* SPDX-License-Identifier: GPL-3.0-only */
#include "bundle_graph.h"

static const char *
bp_executable(Metadata *m, BpGraph *g, BpObject *root)
{
    static const char target[] = "CFBundleExecutable";
    BpObject *key, *value;
    unsigned i, j;

    /* Dictionary references are two parallel lists, keys then values.
     * All IDs and key types were checked during the graph walk. */
    for(i=0; i<root->count; i++){
        key = &g->objects[bp_uint(root->payload+i*g->width, g->width)];
        if(key->count != sizeof(target)-1)
            continue;
        for(j=0; j<key->count; j++)
            if(bp_unit(key, j) != (unsigned)target[j])
                break;
        if(j != key->count)
            continue;
        if(m->found)
            return "duplicate CFBundleExecutable";
        value = &g->objects[bp_uint(root->payload+(root->count+i)*g->width, g->width)];
        if(!bp_string(value))
            return "CFBundleExecutable must be a string";
        if(value->count > NameLimit)
            return "binary plist executable too long";
        if(value->kind == BpWide){
            /* Already validated. Enforce the final UTF-8 byte limit too. */
            if(bundle_utf16(value->payload, 2*value->count, 0, m->name, NameLimit) < 0)
                return "binary plist executable too long";
        }else{
            memcpy(m->name, value->payload, value->count);
            m->name[value->count] = 0;
        }
        m->found = 1;
    }
    return 0;
}

static const char *
parse_binary(Metadata *m, const unsigned char *data, unsigned bytes)
{
    BpGraph g = {0};
    const char *error;
    unsigned size, top, table;

    error = bp_header(&g,data,bytes,&top,&table,&size);
    if(error)return error;
    g.objects = malloc(g.count*sizeof(BpObject));
    if(!g.objects)
        return "cannot allocate binary plist objects";
    memset(g.objects, 0, g.count*sizeof(BpObject));
    error = bp_index(&g, data, table, size);
    if(!error){
        if(g.objects[top].kind != BpDict)
            error = "expected binary plist root dictionary";
        else if(!bp_visit(&g, &g.objects[top], MaxDepth) || g.visited != g.count)
            error = "invalid binary plist references or nesting limit";
        else
            error = bp_executable(m, &g, &g.objects[top]);
    }
    free(g.objects);
    return error;
}
