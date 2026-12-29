/* SPDX-License-Identifier: GPL-3.0-only */
/* WS31 display transport on the private ryzgui connection. Each packet
 * carries a little-endian header and a tightly packed RGB24 byte range.
 * Only the last packet of a frame consumes an event. */
#ifndef RYZ_WS_H
#define RYZ_WS_H
enum {
    WsMagic=0x31335357, WsHeader=36, WsAck=0x07000000, WsPacket=65536,
    WsWidth=1024, WsHeight=800, WsFrames=4096, WsTraffic=64*1024*1024
};
#endif
