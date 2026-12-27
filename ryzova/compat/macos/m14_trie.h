/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared by the snapshot linker and M20's bounded metadata reader. */
#ifndef MAC14_TRIE_H
#define MAC14_TRIE_H
#include "m14_dyld.h"

static int
trie_uint(const unsigned char *p, unsigned end, unsigned *at, unsigned *out)
{
    unsigned shift, b, value=0;
    for(shift=0; shift<=28 && *at<end; shift+=7){
        b=p[(*at)++];
        if(shift==28 && b>15)return 0;
        value|=(b&127)<<shift;
        if(!(b&128)){
            *out=value;
            return !shift || b!=0;
        }
    }
    return 0;
}

/* A queue avoids guest-controlled recursion on the native stack. Check
 * disjoint node extents, unique edge initials and forward-only children.
 * Only regular function exports in the validated __text section qualify. */
typedef struct TrieNode TrieNode;
struct TrieNode {
    unsigned start, end;
    char key[Mac14Name];
};

static int
mac14_exports(const unsigned char *p, unsigned end, unsigned text, unsigned bytes, unsigned alignment,
              Mac14Symbol *symbol, unsigned *count, TrieNode *nodes)
{
    unsigned n=1, i, j, at, size, value, flags, children, k;
    unsigned char initial[128];
    TrieNode *node, *child;
    Mac14Symbol *s;
    if(!end || end>65536)return 0;
    nodes[0].start=0;
    nodes[0].key[0]=0;
    for(i=0;i<n;i++){
        node=&nodes[i];
        at=node->start;
        if(!trie_uint(p,end,&at,&size) || size>end-at)return 0;
        if(size){
            unsigned stop=at+size;
            if(node->key[0]!='_' || !node->key[1] || (*count)>=Mac14Exports ||
               !trie_uint(p,stop,&at,&flags) || flags ||
               !trie_uint(p,stop,&at,&value) || at!=stop ||
               value<text || bytes<alignment || value-text>bytes-alignment || value%alignment)return 0;
            s=&symbol[(*count)++];
            memmove(s->name,node->key,strlen(node->key)+1);
            s->offset=value;
        }
        if(at==end)return 0;
        children=p[at++];
        if((!children && !size) || children>2*Mac14Exports-n)return 0;
        memset(initial,0,sizeof initial);
        while(children--){
            if(at>=end || p[at]<33 || p[at]>126 || initial[p[at]])return 0;
            initial[p[at]]=1;
            child=&nodes[n++];
            k=strlen(node->key);
            memmove(child->key,node->key,k);
            while(at<end && p[at]){
                if(k+1>=Mac14Name || p[at]<33 || p[at]>126)return 0;
                child->key[k++]=p[at++];
            }
            child->key[k]=0;
            if(at==end)return 0;
            at++;
            if(!trie_uint(p,end,&at,&value) || value<at || value>=end)return 0;
            child->start=value;
        }
        node->end=at;
        for(j=0;j<i;j++)
            if(nodes[j].start<at && node->start<nodes[j].end)return 0;
    }
    return (*count)!=0;
}

#endif
