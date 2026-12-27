/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MAC14_DYLD_H
#define MAC14_DYLD_H
#include "m8_image.h"

/* Immutable caller-supplied slices, disjoint from the guest arena. No
 * filesystem callbacks and no host code addresses in the guest. */
enum { Mac14Libraries = 2, Mac14Exports = 128, Mac14Name = 128 };
typedef struct Mac14Input Mac14Input;
struct Mac14Input {
    const unsigned char *bytes;
    unsigned int size;
};

typedef struct Mac14Symbol Mac14Symbol;
struct Mac14Symbol {
    char name[Mac14Name];
    unsigned int offset;
};

/* Extra validated section ranges for the explicit Objective-C entry. */
enum { Mac15Import = 4, Mac15Classes = 16, Mac15Selectors = 128 };
typedef struct Mac15Info Mac15Info;
struct Mac15Info {
    unsigned int enabled, ordinal, classes, count, selectors, refs;
};
typedef struct Mac14Object Mac14Object;
struct Mac14Object {
    Mac8Image plan;
    Mac15Info objc;
    Mac14Input file;
    unsigned long long preferred;
    unsigned int base, text, text_size, id, version, references;
    unsigned int fixoff, fixbytes, exports, export_bytes, symbols;
    const unsigned char *classic;
    /* Match Mach-O segment indices even when a dylib omits data segments. */
    unsigned int segments, index[Mac8Segments];
    unsigned int dependencies, system, tokens;
    const char *need[Mac14Libraries+3];
    unsigned int minimum[Mac14Libraries+3];
    Mac14Object *provider[Mac14Libraries+3];
    Mac14Symbol symbol[Mac14Exports];
};

typedef struct Mac14Link Mac14Link;
struct Mac14Link {
    unsigned int count, error, sections;
    Mac14Object object[Mac14Libraries+1];
};

/* Private state belongs to one launch. The existing Mac8Image ABI is fixed. */
const char *mac14_link(Mac14Link *, unsigned char *, unsigned int, Mac8Image *, Mac8Bind);
unsigned long long mac14_lookup(const Mac14Object *, const char *);

#endif
