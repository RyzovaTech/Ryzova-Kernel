/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZ_M33_LAUNCH_H
#define RYZ_M33_LAUNCH_H
/* libSystem extensions. Names are catalog aliases, never user-supplied
 * host paths. A zero return means unavailable or rejected. */
#ifdef __cplusplus
extern "C" {
#endif
unsigned ryz_ls_resolve(const char *file_or_url);
unsigned ryz_ls_launch(const char *bundle_id_or_name);
unsigned ryz_ls_open(const char *file_or_url);
/* A short buffer returns the required size without changing ownership.
 * Next includes the terminating NUL, read returns raw document bytes. */
unsigned ryz_ls_next(char *target,unsigned capacity);
unsigned ryz_ls_read(void *data,unsigned capacity);
unsigned ryz_ls_pin(unsigned pinned);
/* Owned CGDataProviderRef for the last delivered file or picture. */
void *ryz_ls_copy_image_provider(void);
#ifdef __cplusplus
}
#endif
#endif
