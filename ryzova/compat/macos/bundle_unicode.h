/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared scalar codecs for bundles and Foundation strings. */
#include "bundle_utf8.h"

/* Encode one validated scalar. */
static unsigned
bundle_encode(char *text, unsigned value)
{
    unsigned n, i;

    n = value<128 ? 1 : value<0x800 ? 2 : value<0x10000 ? 3 : 4;
    for(i=n-1; i>0; i--){
        text[i] = 0x80 | (value&63);
        value >>= 6;
    }
    text[0] = value | (n==1 ? 0 : n==2 ? 0xc0 : n==3 ? 0xe0 : 0xf0);
    return n;
}

static unsigned
bundle_unit(const unsigned char *p, int little)
{
    if(little)
        return p[0] | (p[1]<<8);
    return (p[0]<<8) | p[1];
}

/* Validate only when out is absent. Otherwise reserve limit+1 bytes.
 * Return -1 for invalid input, -2 for overflow, or the UTF-8 byte count. */
static int
bundle_utf16(const unsigned char *p, unsigned bytes, int little, char *out, unsigned limit)
{
    unsigned c, low, n, used = 0;
    char text[4];

    if(bytes & 1)
        return -1;
    while(bytes){
        c = bundle_unit(p, little);
        p += 2;
        bytes -= 2;
        if(!c)
            return -1;
        if(c >= 0xd800 && c <= 0xdfff){
            if(c >= 0xdc00 || !bytes)
                return -1;
            low = bundle_unit(p, little);
            if(low < 0xdc00 || low > 0xdfff)
                return -1;
            c = 0x10000 + ((c-0xd800)<<10) + low-0xdc00;
            p += 2;
            bytes -= 2;
        }
        n = bundle_encode(text, c);
        if(out){
            if(n > limit-used)
                return -2;
            memcpy(out+used, text, n);
        }
        used += n;
    }
    if(out)
        out[used] = 0;
    return used;
}
