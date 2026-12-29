/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_M30_APPKIT_H
#define RYZOVA_M30_APPKIT_H
/* Guest-only imports from the libSystem shim. Link AppKit as well.
 * The screen origin is bottom left. Integer arguments use the ordinary
 * Darwin ABI, independent of floating point argument registers. */
enum {
    RYZ_UI_DOWN=1, RYZ_UI_UP=2, RYZ_UI_MOVE=5, RYZ_UI_DRAG=6,
    RYZ_UI_KEY=10, RYZ_UI_KEY_UP=11, RYZ_UI_SHIFT=0x20000
};
#ifdef __cplusplus
extern "C" {
#endif
void ryz_ui_set_display(double width,double height);
void ryz_ui_set_font(void *view,const void *ctfont);
void ryz_ui_post(unsigned type,unsigned scalar,unsigned modifiers,double x,double y);
void ryz_ui_pump(void);
unsigned long ryz_ui_present(void *bitmap,double seconds);
#ifdef __cplusplus
}
#endif
#endif
