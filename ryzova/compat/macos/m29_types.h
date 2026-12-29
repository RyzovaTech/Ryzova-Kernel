/* SPDX-License-Identifier: GPL-3.0-only */
/* One bounded, headless compositor per task. Window and class tokens
 * occupy disjoint ranges from CF, CG and dispatch handles. */
#define M29Base (M28Base+4096)
#define M29Class (M29Base+2048)
#define M29Global (M29Base+3072)
#define M29Window UINT64_C(0x790000000000)
#define M29ID(k) (M29Class+16*((k)-F29Layer+1))
enum {
    M29QC=M28CT+1, M29Depth=12, M29Windows=16, M29Tracks=12,
    M29Stops=16, M29Nodes=96, M29Work=128*1024*1024, M29Offset=1152,
    A29X=0, A29Y, A29Z, A29Opacity, A29Width, A29Height, A29Radius,
    A29Border, A29Scale, A29Rotation, A29Shadow, A29Props,
    A29Before=1, A29After=2
};
static const char *m29_classes[]={
    "CALayer","CABasicAnimation","CAKeyframeAnimation","CAMediaTimingFunction","CATransaction"
};
static const char *m29_globals[]={
    "_kCAMediaTimingFunctionLinear","_kCAMediaTimingFunctionEaseIn",
    "_kCAMediaTimingFunctionEaseOut","_kCAMediaTimingFunctionEaseInEaseOut",
    "_kCAMediaTimingFunctionDefault","_kCAFillModeRemoved","_kCAFillModeForwards",
    "_kCAFillModeBackwards","_kCAFillModeBoth","_kCAAnimationLinear",
    "_kCAAnimationDiscrete","_kCAGravityResize","_kCAGravityResizeAspect",
    "_kCAGravityResizeAspectFill","_kCAGravityCenter"
};
static const char *m29_strings[]={
    "linear","easeIn","easeOut","easeInEaseOut","default","removed","forwards",
    "backwards","both","linear","discrete","resize","resizeAspect","resizeAspectFill","center"
};
static const char *m29_api[]={
    "_CACurrentMediaTime","_ryz_ca_window_open","_ryz_ca_window_close",
    "_ryz_ca_window_order","_ryz_ca_window_show","_ryz_ca_window_at",
    "_ryz_ca_present","_ryz_ca_set_time","_ryz_ca_window_ignores_mouse","_objc_msgSend_stret"
};
#define M29Calls (sizeof m29_api/sizeof m29_api[0])
#define M29Keys (sizeof m29_globals/sizeof m29_globals[0])
#define M29Classes (sizeof m29_classes/sizeof m29_classes[0])

typedef struct A29Curve A29Curve;
typedef struct A29Spec A29Spec;
typedef struct A29Style A29Style;
typedef struct A29Layer A29Layer;
typedef struct A29Window A29Window;
typedef struct A29Frame A29Frame;
typedef struct A29Node A29Node;
typedef struct Mac29 Mac29;
struct A29Curve { double x1,y1,x2,y2; };
struct A29Spec {
    char key[64];
    unsigned prop,values,times,has,reverse,fill,keep,discrete,custom;
    double begin,duration,speed,offset,repeat,from,to,by;
    double value[M29Stops],at[M29Stops];
    A29Curve curve;
};
struct A29Style {
    double v[A29Props],origin[2],anchor[2],shadow[2],blur,scale;
    Q27Matrix transform;
    unsigned color,border,shade,hidden,clip,gravity;
    Q27Value *image;
};
struct A29Layer {
    A29Style style,sampled;
    M26Value *parent;
    unsigned frozen,window,tracks,capacity,managed;
    double speed,offset,begin;
    A29Spec *track;
};
struct A29Window {
    M26Value *root;
    uint64_t token;
    unsigned order,hidden,pass;
    int level;
};
struct A29Frame { double duration; unsigned disabled; A29Curve curve; };
struct A29Node {
    A29Style style;
    Q27Matrix inv,world;
    unsigned next,depth,left,bottom,right,top;
    Q27Paint paint;
    M26Value *model;
};
struct Mac29 {
    Mac27 *q;
    unsigned calls,work,created,live,peak,orders,windows,serial,depth;
    unsigned tracks,samples,commits,presents,renders,touched,written,rows,skipped,hits;
    unsigned count;
    double clock;
    A29Frame stack[M29Depth+1];
    A29Window window[M29Windows];
    A29Node nodes[M29Nodes];
    /* A scanline per nesting level keeps group opacity independent of
     * the number of children. Never allocate a framebuffer per layer. */
    unsigned row[M29Depth+1][M27Side];
    unsigned char original[4*M27Side];
};
static int m29_objc(M20Graph *,const char *,Mac21Word *,Mac21Word *);
static void m29_dispose(Mac29 *,M26Value *);
