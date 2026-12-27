/* SPDX-License-Identifier: GPL-3.0-only */
#include <errno.h>

/* The native resource backend rejects durability barriers. Exercise
 * that path in the L18 host comparison even on a normal Linux disk. */
int __wrap_fsync(int fd)
{
    (void)fd;
    errno=EOPNOTSUPP;
    return -1;
}
