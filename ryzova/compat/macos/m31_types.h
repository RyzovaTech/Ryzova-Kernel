/* SPDX-License-Identifier: GPL-3.0-only */
/* Each top-level --desktop launch owns a separate logical screen. */
#ifdef CW_PLAN9
#include <ryzws.h>
#else
#include "../../../sys/include/ryzws.h"
#endif
#define M31Base (M30Base+4096)
enum {
    M31Spaces=4,
    M31Shift=0x20000, M31Control=0x40000, M31Option=0x80000, M31Command=0x100000
};
typedef struct Mac31 Mac31;
struct Mac31 {
    unsigned width,height,background,space,opened,closed,suspended,connected;
    unsigned cursor,hide,buttons,modifiers,caps;
    unsigned char keys[8],*pixels,*packet;
    double x,y;
    uint64_t tick,focus[M31Spaces];
    M26Value *screen,*services[7];
    unsigned *plane,px,py,pr,pb;
    unsigned calls,frames,changed,bytes,packets,skips,switches,events,hid,moves,merged;
    unsigned left,top,right,bottom;
};
static int
u31_here(Mac30 *ui,U30View *v)
{
    return !ui->desktop || !v->space || ui->desktop->space==v->space;
}
static int b32_objc(M20Graph *,const char *,Mac21Word *,Mac21Word *);
static int m31_objc(M20Graph *,const char *,Mac21Word *,Mac21Word *);
static int d31_screen_rect(M20Graph *,M26Value *,const char *,Mac21Word *,Mac21Word *);
static int d31_window(M20Graph *,int,Mac21Word *);
