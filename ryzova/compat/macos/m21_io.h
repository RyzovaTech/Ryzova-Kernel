/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MAC21_IO_H
#define MAC21_IO_H
#include "m8_start.h"

/* One launch, no host pointers exposed to guest instructions. Transfers
 * copy the complete operand. NULL buffers are permission probes only. */
typedef unsigned long long Mac21Word;
typedef struct Mac21IO Mac21IO;
struct Mac21IO {
    void *context, *objc;
    Mac21Word argc, argv, envp, sp, link, callback_sp;
    Mac21Word cfstrings, integers, fp0, vector_args[6];
    unsigned int intcount, framework, animation;
    unsigned int literals, fpresult, pairresult;
    Mac21Word second;
    Mac21Word entry, base, end, top, heap, classes, selectors;
    unsigned int count, refs, text, bytes, messages, calls, registered;
    int (*transfer)(void *, Mac21Word, unsigned char *, unsigned int, unsigned int);
    int (*exported)(void *, Mac21Word);
    int (*service)(void *, Mac21Word, Mac21Word *, Mac21Word *);
};

enum { Mac21Storage=128*1024, Mac21Return=1, Mac21Tail=2, Mac22Exit=3, Mac25Invoke=4 };
#define MAC21_SERVICE 0xffffffffff200000ULL
#define MAC25_RETURN (MAC21_SERVICE+6144)
#define M27Base (MAC21_SERVICE+24576)
const char *mac26_selector(Mac21IO *, Mac21Word);
int mac21_register(Mac21IO *);
int mac21_call(Mac21IO *, const char *, Mac21Word *, Mac21Word *);
int mac21_arm(Mac21IO *, unsigned int, unsigned int *, unsigned int *);
#endif
