/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_M31_DESKTOP_H
#define RYZOVA_M31_DESKTOP_H
/* libSystem extension imports in the --desktop profile. All coordinates
 * are logical pixels. Input reports use the USB boot protocol. */
enum {
    RYZ_WS_KEYBOARD=1, RYZ_WS_MOUSE=2, RYZ_WS_SPACE_COUNT=4,
    RYZ_WS_RESTORE=0, RYZ_WS_LEFT=1, RYZ_WS_RIGHT=2, RYZ_WS_MAXIMIZE=3
};
#ifdef __cplusplus
extern "C" {
#endif
unsigned ryz_ws_open(unsigned width,unsigned height,unsigned rgb);
unsigned ryz_ws_step(double seconds);
unsigned long ryz_ws_read(void *rgba,unsigned long stride,unsigned long capacity);
unsigned ryz_ws_hid(unsigned device,const void *report,unsigned size,unsigned long long microseconds);
unsigned ryz_ws_input(unsigned packed_event);
unsigned ryz_ws_space(unsigned number);
unsigned ryz_ws_move(void *window,unsigned space);
unsigned ryz_ws_tile(void *window,unsigned mode);
unsigned ryz_ws_cursor(unsigned visible);
unsigned ryz_ws_suspend(unsigned suspended);
unsigned ryz_ws_damage(unsigned rect[4]);
unsigned ryz_ws_window_at(double x,double y);
#ifdef __cplusplus
}
#endif
#endif
