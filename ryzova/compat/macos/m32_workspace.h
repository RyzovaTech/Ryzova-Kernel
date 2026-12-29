/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZ_M32_WORKSPACE_H
#define RYZ_M32_WORKSPACE_H
/* libSystem extension imports, available only to explicit workspace clients.
 * IDs are 1..4 for the lifetime of this launch. A service name has 1..63
 * printable ASCII letters, digits, periods, underscores or hyphens. */
#ifdef __cplusplus
extern "C" {
#endif
enum { RYZ_WS_CLIENTS=4, RYZ_WS_INBOX=8, RYZ_WS_PAYLOAD=4095 };
typedef struct RyzWSMessage RyzWSMessage;
struct RyzWSMessage {
    unsigned sender, topic, sequence;
};
unsigned ryz_ws_app_id(void);
unsigned ryz_ws_apps(void); /* live mask, bit 0 is app 1 */
unsigned ryz_ws_frontmost(void);
unsigned ryz_ws_activate(unsigned id);
unsigned ryz_ws_hide(unsigned id);
unsigned ryz_ws_publish(const char *service); /* one name per app */
unsigned ryz_ws_lookup(const char *service);
unsigned ryz_ws_send(unsigned id,unsigned topic,const void *data,unsigned length);
/* Returns zero when empty. A short buffer reports the required byte count
 * and leaves both the message and caller's buffers intact. */
unsigned ryz_ws_receive(RyzWSMessage *info,void *data,unsigned capacity);
#ifdef __cplusplus
}
#endif
#endif
