/* SPDX-License-Identifier: GPL-3.0-only */
/* POSIX bridge. Only snapshots cross into the interpreted guest. One new
 * launch per raw slab, with a bounded lookahead and ordered stdout. */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../m15/ryz_macho_m15.h"
#include "../m16/ryz_media_m16.h"
#include "../m17/ryz_objc_gcd_m17.h"
#include "../m18/ryz_rt_m18.h"
#include "../../../ryzova/compat/macos/m8_start.h"

enum { Slots = 4, MaxJobs = 256 };
_Static_assert(Slots <= RYZ_M18_RING_CAP, "one completion per outstanding job");
_Static_assert(RYZ_M16_SLAB_SIZE == Mac8StdinLimit, "one slab per launch");

typedef struct {
    ryz_m16_cache_t *cache;
    ryz_m18_spsc_t *ready;
    uint64_t index;
    ryz_m16_status_t status;
    unsigned char data[RYZ_M16_SLAB_SIZE];
} Slab;

static void produce(void *context)
{
    Slab *s = context;
    s->status = ryz_m16_read_slab(s->cache, s->index * RYZ_M16_SLAB_SIZE, s->data);
    /* The consumer owns a slot until its guest returns. At most Slots
     * completions can be queued, including errors. */
    (void)ryz_m18_spsc_push(s->ready, s->index);
}

static int open_regular(const char *name, uint64_t *length)
{
    struct stat st;
    int fd = open(name, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return -1;
    }
    *length = (uint64_t)st.st_size;
    return fd;
}

/* Advisory streaming inspection precedes a separate, authoritative
 * loader pass on the exact immutable bytes that will execute. */
static int load(const char *name, unsigned char *dest, unsigned limit, Mac14Input *out,
                int executable)
{
    uint64_t bytes;
    int fd = open_regular(name, &bytes);
    ryz_m15_report_t report;
    if (fd < 0) return -1;
    int ok = bytes <= limit;
    if (ok && executable) {
        /* Core K10 inventories MH_EXECUTE only. M14 validates the dylibs
         * and also accepts a fifth, read-only __LINKEDIT ending exactly
         * at EOF. Defer that one alignment decision to its snapshot pass. */
        ryz_m15_status_t status = ryz_m15_inspect_fd(fd, bytes, &report);
        ok = status == RYZ_M15_OK ||
             (status == RYZ_M15_ERR_BAD_ALIGNMENT && report.segment_count == 4);
    }
    unsigned used = 0;
    while (ok && used < bytes) {
        ssize_t n = read(fd, dest + used, bytes - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) ok = 0;
        else used += (unsigned)n;
    }
    close(fd);
    if (!ok) return -1;
    out->bytes = dest;
    out->size = used;
    return 0;
}

static int decimal(const char *s, uint64_t *v)
{
    if (!s[0] || s[strspn(s, "0123456789")]) return 0;
    errno = 0;
    *v = strtoull(s, NULL, 10);
    return !errno;
}

static int process(const Mac14Input *images, unsigned libs, int fd, uint64_t length,
                   uint64_t first, uint64_t count)
{
    const char *args[] = {"media"};
    int result = 125;
    ryz_m18_spsc_t ready;
    ryz_m18_spsc_init(&ready);
    Slab *slots = calloc(Slots, sizeof(*slots));
    unsigned char *arena = malloc(Mac8ArenaBytes);
    ryz_m16_cache_t *cache = ryz_m16_create(length, 8, 2, fd, -1, 0);
    ryz_gcd_queue_t *queue = ryz_gcd_create_queue(1);
    if (!slots || !arena || !cache || !queue) goto finish;

    uint64_t next = first;
    for (uint64_t i = first; i < first + count; i++) {
        while (next < first + count && next - i < Slots) {
            Slab *s = &slots[next % Slots];
            s->index = next++;
            s->cache = cache;
            s->ready = &ready;
            if (ryz_gcd_async(queue, produce, s)) goto finish;
        }
        uint64_t index;
        if (ryz_m18_spsc_pop(&ready, &index)) {
            /* Never spin on storage or wait forever for a failed submission. */
            ryz_gcd_wait_idle(queue);
            if (ryz_m18_spsc_pop(&ready, &index)) goto finish;
        }
        Slab *s = &slots[i % Slots];
        if (index != i || s->status != RYZ_M16_OK) goto finish;
        Mac8Stop stop = {0};
        const char *error = NULL;
        int state = mac19_run(images[0].bytes, images[0].size, arena, Mac8ArenaBytes,
                              0x1234567800000000ULL, 1, args, Mac8MaxBudget,
                              images + 1, libs, s->data, sizeof(s->data), &error, &stop);
        if (error || state != 2 || stop.exit_code || stop.stderr_bytes) {
            fprintf(stderr, "M19 slab %llu: %s (state %d, exit %u)\n",
                    (unsigned long long)i, error ? error : "guest failed", state, stop.exit_code);
            goto finish;
        }
        if (fwrite(stop.stdout_data, 1, stop.stdout_bytes, stdout) != stop.stdout_bytes) goto finish;
    }
    if (!fflush(stdout)) result = 0;
finish:
    ryz_gcd_destroy_queue(queue);
    ryz_m16_destroy(cache);
    free(arena);
    free(slots);
    return result;
}

int main(int argc, char **argv)
{
    uint64_t first, count, bytes;
    if (argc < 5 || argc > 5 + Mac14Libraries || !decimal(argv[2], &first) ||
        !decimal(argv[3], &count) || !count || count > MaxJobs) {
        fputs("usage: m19-media RAW FIRST_SLAB COUNT OBJC_IMAGE [DYLIB [DYLIB]]\n", stderr);
        return 64;
    }
    int fd = open_regular(argv[1], &bytes);
    if (fd < 0) return 125;
    int status = 125;
    unsigned char *storage = malloc(Mac8Limit);
    Mac14Input images[Mac14Libraries + 1];
    uint64_t blocks = bytes / RYZ_M16_SLAB_SIZE;
    if (!storage || bytes % RYZ_M16_SLAB_SIZE || first >= blocks || count > blocks - first)
        goto done;
    unsigned used = 0;
    for (int i = 4; i < argc; i++) {
        if (load(argv[i], storage + used, Mac8Limit - used, &images[i - 4], i == 4)) goto done;
        used += images[i - 4].size;
    }
    status = process(images, argc - 5, fd, bytes, first, count);
done:
    if (status) fputs("M19 media job incomplete\n", stderr);
    free(storage);
    close(fd);
    return status;
}
