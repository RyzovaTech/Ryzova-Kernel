/* SPDX-License-Identifier: GPL-3.0-only */
/* Foreground, line-oriented input. Never consume a shell byte speculatively.
 * Block only when the scheduler has no ready job and a terminal read waits. */
static int console_next(void *context,int wait,unsigned int *a,unsigned int *b)
{
    unsigned char ch;
    long n;
#ifdef RYZ_PLAN9
    USED(context);
    USED(b);
#else
    (void)context;
    (void)b;
#endif
    if(!wait)return RYZ_TERM_NONE;
    n=read(0,&ch,1);
    if(n<0)return -1;
    if(!n)return RYZ_TERM_END;
    *a=ch;
    return RYZ_TERM_BYTE;
}

static RyzTerminalPort console_port={console_next,NULL,24,80};
