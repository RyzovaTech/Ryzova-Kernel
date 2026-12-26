/* SPDX-License-Identifier: GPL-3.0-only */
/* Keep eight MiB of file-backed data between the two live words. */
enum { Words = 2*1024*1024 };
volatile int payload[Words] = { [Words-1] = 41 };
extern int ryzova_step(int);

int
main(void)
{
    payload[0] = ryzova_step(payload[Words-1]);
    return payload[0] != 42;
}
