/* SPDX-License-Identifier: GPL-3.0-only */
/* Internal to m8_image.c. Every install name is a key in the supplied set.
 * In particular, @rpath never initiates a directory search. */
static const char *
install_key(const Byte *cmd, U32 size)
{
    const char *key;
    U32 i, off=u32(cmd+8);
    if(off<24 || off>=size || size-off<15 || memcmp(cmd+off,"@rpath/",7))
        return 0;
    key=(const char *)cmd+off;
    for(i=7;i<size-off && i<Mac14Name && key[i];i++){
        int c=key[i];
        if(!((c>='a' && c<='z') || (c>='A' && c<='Z') ||
             (c>='0' && c<='9') || c=='_' || c=='-' || (i>7 && c=='.')))
            return 0;
    }
    if(i>=size-off || i>=Mac14Name || i<=13 || strcmp(key+i-6,".dylib"))
        return 0;
    return key;
}

#include "m14_trie.h"

U64
mac14_lookup(const Mac14Object *o, const char *name)
{
    U32 i;
    for(i=0;i<o->symbols;i++)
        if(!strcmp(o->symbol[i].name,name))
            return MAC8_BASE+o->base+o->symbol[i].offset;
    return 0;
}

static int
read_exports(Mac14Object *o, TrieNode *nodes)
{
    return mac14_exports(o->file.bytes+o->exports,o->export_bytes,o->text,o->text_size,
                         o->plan.page==4096?1:4,o->symbol,&o->symbols,nodes);
}

/* Two-level namespace. A private import can never fall back to a service
 * of the same name, or to another supplied library. */
static U64
private_bind(Mac14Object *o, U32 ordinal, const Byte *name)
{
    if(!o || !ordinal || ordinal>o->dependencies || !o->provider[ordinal])return 0;
    return mac14_lookup(o->provider[ordinal],(const char *)name);
}
