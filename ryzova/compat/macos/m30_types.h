/* SPDX-License-Identifier: GPL-3.0-only */
/* AppKit selectors share the Foundation table. The physical view and its
 * layer have independent lifetimes, joined by a protected reference. */
#define M30Base (M29Base+4096)
#define M30Class (M30Base+2048)
#define M30Global (M30Base+3072)
#define M30ID(kind) (M30Class+16*((kind)-F30App+1))
enum {
    M30Kit=M29QC+1, M30Offset=1344, M30Queue=32, M30Title=28,
    M30Chars=512, M30Work=32*1024*1024, M30Events=4096,
    U30Down=1, U30Up=2, U30Move=5, U30Drag=6, U30Key=10, U30KeyUp=11
};
static const char *m30_classes[]={
    "NSApplication","NSWindow","NSView","NSButton","NSTextField","NSSlider",
    "NSColor","NSEvent","NSFont","NSTextView","NSImage","NSImageView"
};
static const char *m30_api[]={
    "_NSApplicationMain","_ryz_ui_present","_ryz_ui_post","_ryz_ui_pump",
    "_ryz_ui_set_display","_ryz_ui_set_font"
};
#define M30Classes (sizeof m30_classes/sizeof m30_classes[0])
#define M30Calls (sizeof m30_api/sizeof m30_api[0])
typedef struct U30View U30View;
typedef struct U30Event U30Event;
typedef struct Mac30 Mac30;
struct U30View {
    M26Value *parent,*layer,*bar,*text,*font;
    uint64_t window,focus,target,action,tag;
    double frame[4],bounds[4],minimum,maximum,value;
    unsigned space,zoomed;
    double restore[4];
    unsigned style,mask,resize,explicitSize,dirty,enabled,editable,selectable;
    unsigned alignment,button,state,pressed,cursor,ink,tint,background;
    unsigned wants,visible,mini,release,initialized,number,closed;
    int level;
};
typedef struct I36View I36View;
struct I36View {
    U30View view;
    M26Value *image;
    unsigned turns,scale,exportFormat;
    double zoom,panx,pany,dragx,dragy;
};
struct U30Event {
    unsigned type,scalar,flags,key,button;
    double dx,dy,wheel;

    double x,y,time;
};
struct Mac30 {
    struct Mac31 *desktop;
    Mac26 *f;
    Mac29 *ca;
    M26Value *app,*empty,*dict,*queue[M30Queue],*current;
    unsigned count,serial,launched,running,hidden,active;
    unsigned calls,windows,views,peak,layout,paints,posted,events,actions,callbacks,work;
    unsigned drag,clipBytes;
    unsigned char clip[M26Bytes];
    double screen[2],dx,dy;
    uint64_t key,capture,receiver,selector,sender;
};
static int m30_objc(M20Graph *,const char *,Mac21Word *,Mac21Word *);
static M26Value *u30_by_id(Mac30 *,uint64_t);
static int m30_stret(M20Graph *,M26Value *,const char *,Mac21Word *,Mac21Word *);
static void m30_dispose(Mac26 *,M26Value *);
