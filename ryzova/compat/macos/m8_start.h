/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MAC_M8_START_H
#define MAC_M8_START_H
#include "m14_dyld.h"
#include "m8_heap.h"

enum { Mac8OutputLimit = 256, Mac8MaxBudget = 16777216 };

typedef struct Mac8Stop Mac8Stop;
struct Mac8Stop {
    unsigned long long pc, last_pc, arg0, arg1, arg2, arg3, link;
    unsigned int steps, name, locale_calls, alloc_calls;
    unsigned int exit_code, stdout_bytes, stderr_bytes, file_opens, file_reads;
    unsigned char stdout_data[Mac8OutputLimit], stderr_data[Mac8OutputLimit];
};

enum {
    Mac8InputLimit = 1024*1024, Mac8StdinLimit = 64*1024,
    Mac8StackBytes = 65536, Mac8ServiceBytes = 4096, Mac8WritableBytes = 4096,
    Mac8ArenaBytes = Mac8Limit+Mac8StackBytes+Mac8ServiceBytes+Mac8HeapBytes+Mac8WritableBytes
};

/* Start the pinned --version profile. A nonzero guest stack guard enables
 * C-locale service and its read-only guest data page. An unresolved import
 * returns 1, guest exit returns 2, and a guest fault or budget stop returns 0.
 * The caller supplies separate immutable image, arena and receipt storage. */
int mac8_start(const unsigned char *, unsigned int, unsigned char *,
               unsigned int, unsigned long long, Mac8Stop *);

/* Explicitly linked terminal launches. The caller holds all input slices
 * immutable until return. A load failure supplies a static diagnostic. */
int mac14_run(const unsigned char *, unsigned int, unsigned char *, unsigned int,
              unsigned long long, unsigned int, const char *const *, unsigned int,
              const Mac14Input *, unsigned int, const char **, Mac8Stop *);

/* Single-threaded terminal Objective-C. No filesystem or GUI grants. */
int mac15_run(const unsigned char *, unsigned int, unsigned char *, unsigned int,
              unsigned long long, unsigned int, const char *const *, unsigned int,
              const char **, Mac8Stop *);

/* M19 permits up to two explicit private guest libraries and one optional
 * immutable stdin snapshot. A non-null pointer with length zero means EOF. */
int mac19_run(const unsigned char *, unsigned int, unsigned char *, unsigned int,
              unsigned long long, unsigned int, const char *const *, unsigned int,
              const Mac14Input *, unsigned int, const unsigned char *, unsigned int,
              const char **, Mac8Stop *);

/* The optional immutable input is exposed only as guest input.json. */
int mac8_run(const unsigned char *, unsigned int, unsigned char *, unsigned int,
             unsigned long long, unsigned int, const char *const *, unsigned int, const unsigned char *, unsigned int, Mac8Stop *);
/* M9 accepts one immutable input under a caller-selected guest basename.
 * The name, bytes and argv remain valid for the duration of the run. */
int mac9_grant_name(const char *);
/* An optional rollback journal belongs to the same exclusive database grant.
 * The caller must refuse a grant with a pre-existing journal until recovery is supported.
 * Open and remove accept the already-pinned database descriptor as context. */
typedef struct Mac9Journal Mac9Journal;
struct Mac9Journal {
    int (*open)(int, int);
    int (*close)(int);
    int (*remove)(int);
    int (*sync)(int);
};
typedef struct Mac9Database Mac9Database;
struct Mac9Database {
    const char *name;
    int fd, exclusive;
    long (*size)(int);
    long (*read_at)(int, void *, unsigned int, unsigned long);
    long (*write_at)(int, const void *, unsigned int, unsigned long);
    const Mac9Journal *journal;
};
int mac9_run_database(const unsigned char *, unsigned int, unsigned char *, unsigned int,
             unsigned long long, unsigned int, const char *const *, unsigned int,
             const char *, const unsigned char *, unsigned int, Mac9Database *, Mac8Stop *);
int mac9_run(const unsigned char *, unsigned int, unsigned char *, unsigned int,
             unsigned long long, unsigned int, const char *const *, unsigned int,
             const char *, const unsigned char *, unsigned int, Mac8Stop *);
/* Opt-in, finite stdin. Supply a non-null immutable snapshot even for EOF.
 * There is no named input, database or inherited host descriptor. */
int mac9_run_stdin(const unsigned char *, unsigned int, unsigned char *, unsigned int,
             unsigned long long, unsigned int, const char *const *, unsigned int,
             const unsigned char *, unsigned int, Mac8Stop *);

/* Live stdin, stdout and stderr. The caller supplies synchronous, trusted
 * callbacks and keeps their context separate from guest memory. Return the
 * number transferred, 0 for input EOF, or a negative value on error. The
 * writer receives channel 1 or 2. Do not retain buffers or reenter a run.
 * Counts and error are reset at entry. Mac8Stop captures stay empty. */
enum { Mac9StreamChunk = 4096, Mac9StreamLimit = 1024*1024 };
typedef struct Mac9Stream Mac9Stream;
struct Mac9Stream {
    void *context;
    long (*pull)(void *, unsigned char *, unsigned int);
    long (*push)(void *, unsigned int, const unsigned char *, unsigned int);
    unsigned int received, delivered[2];
    const char *error;
};
/* Optional readiness sampler for the trusted launcher. Channel is 0..2.
 * Return a Darwin poll mask or a negative value if unavailable. */
typedef int (*Mac9Ready)(void *, unsigned int);
/* Optional bounded wait on a bit mask of launch channels (bits 0..2).
 * Wait at most the supplied milliseconds. Return zero on timeout, positive
 * on readiness (resampled by the interpreter), negative on interruption. */
typedef int (*Mac9Wait)(void *, unsigned int, unsigned int);
int mac9_run_loop(const unsigned char *, unsigned int, unsigned char *, unsigned int,
             unsigned long long, unsigned int, const char *const *, unsigned int,
             Mac9Stream *, Mac9Ready, Mac9Wait, Mac8Stop *);
int mac9_run_events(const unsigned char *, unsigned int, unsigned char *, unsigned int,
             unsigned long long, unsigned int, const char *const *, unsigned int,
             Mac9Stream *, Mac9Ready, Mac8Stop *);
int mac9_run_stream(const unsigned char *, unsigned int, unsigned char *, unsigned int,
             unsigned long long, unsigned int, const char *const *, unsigned int,
             Mac9Stream *, Mac8Stop *);
#endif
