/* SPDX-License-Identifier: GPL-3.0-only */
/* Force a real, file-backed byte past 4 MiB. Return the sum through RET. */
static volatile unsigned char data[(5U<<20)+1] = { [0]=19, [5U<<20]=23 };
__attribute__((ms_abi)) int start(void)
{
    return data[0]+data[5U<<20];
}
