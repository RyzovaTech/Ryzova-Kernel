/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_M29_WINDOW_H
#define RYZOVA_M29_WINDOW_H

/* Guest declarations for the opt-in Ryzova libSystem extensions. Pass
 * a CALayer * and a bitmap CGContextRef as opaque pointers. Coordinates
 * are in compositor space, before the destination context's CTM. */
#ifdef __cplusplus
extern "C" {
#endif
typedef unsigned long long RyzCAWindow;
RyzCAWindow ryz_ca_window_open(void *root, int level);
void ryz_ca_window_close(RyzCAWindow window);
void ryz_ca_window_order(RyzCAWindow window, int level);
void ryz_ca_window_show(RyzCAWindow window, int visible);
void ryz_ca_window_ignores_mouse(RyzCAWindow window, int pass_through);
RyzCAWindow ryz_ca_window_at(double x, double y);
void ryz_ca_set_time(double seconds);
unsigned long long ryz_ca_present(void *context, double seconds);
#ifdef __cplusplus
}
#endif
#endif
