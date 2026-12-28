/* SPDX-License-Identifier: GPL-3.0-only */
/* RGBA8 is the internal pixel representation. Caller buffers retain
 * their declared stride, byte order, alpha position and row padding. */
enum {
    M27CG=M26NS+1, M27Slots=64, M27Vertices=512, M27States=16,
    M27Side=1024, M27Stops=16, M27Storage=4*1024*1024,
    M27Memory=16*1024*1024, M27Work=64*1024*1024,
    QSpace=1, QContext, QPath, QImage, QGradient, QColor,
    QMove=1, QClose=2, QFill=0, QEven=1, QStroke=2, QClip=3,
    QEOClip=4, QClear=5, QBlit=6, QLinear=7, QRadial=8
};
#define M27Handle UINT64_C(0x7b0000000000)
#define M27Range UINT64_C(0x100000000)
static const char *m27_names[]={
    "ColorSpaceCreateDeviceRGB","ColorSpaceCreateDeviceGray","ColorSpaceRelease",
    "ColorSpaceRetain","ColorSpaceGetNumberOfComponents","ColorSpaceGetModel",
    "ColorCreateGenericRGB","ColorCreateGenericGray","ColorRelease","ColorRetain",
    "BitmapContextCreate","BitmapContextGetWidth","BitmapContextGetHeight",
    "BitmapContextGetData","BitmapContextGetBytesPerRow","BitmapContextGetBitsPerPixel",
    "BitmapContextGetBitsPerComponent","BitmapContextGetBitmapInfo","BitmapContextGetAlphaInfo",
    "BitmapContextGetColorSpace","BitmapContextCreateImage",
    "ImageRetain","ImageRelease","ImageGetWidth","ImageGetHeight","ImageGetBytesPerRow",
    "ImageGetBitsPerComponent","ImageGetBitsPerPixel","ImageGetBitmapInfo","ImageGetAlphaInfo",
    "ImageGetColorSpace","PathCreateMutable","PathCreateCopy","PathCreateMutableCopy",
    "PathRetain","PathRelease","PathIsEmpty","PathMoveToPoint","PathAddLineToPoint",
    "PathAddQuadCurveToPoint","PathAddCurveToPoint","PathCloseSubpath","PathAddRect",
    "PathAddEllipseInRect","PathAddPath","GradientCreateWithColorComponents",
    "GradientRetain","GradientRelease",
    "ContextRetain","ContextRelease","ContextSaveGState","ContextRestoreGState",
    "ContextSetRGBFillColor","ContextSetRGBStrokeColor","ContextSetGrayFillColor",
    "ContextSetGrayStrokeColor","ContextSetFillColorWithColor","ContextSetStrokeColorWithColor",
    "ContextSetAlpha","ContextSetBlendMode","ContextSetShouldAntialias",
    "ContextSetLineWidth","ContextSetLineCap","ContextSetLineJoin","ContextSetMiterLimit",
    "ContextTranslateCTM","ContextScaleCTM","ContextRotateCTM","ContextConcatCTM",
    "ContextBeginPath","ContextMoveToPoint","ContextAddLineToPoint","ContextClosePath",
    "ContextAddCurveToPoint","ContextAddQuadCurveToPoint","ContextAddEllipseInRect",
    "ContextAddRect","ContextAddPath","ContextIsPathEmpty","ContextCopyPath",
    "ContextFillPath","ContextEOFillPath","ContextStrokePath","ContextDrawPath",
    "ContextClip","ContextEOClip","ContextClipToRect","ContextResetClip",
    "ContextFillRect","ContextClearRect","ContextStrokeRect","ContextStrokeRectWithWidth",
    "ContextFillEllipseInRect","ContextStrokeEllipseInRect","ContextDrawImage",
    "ContextDrawLinearGradient","ContextSetInterpolationQuality","ContextFlush","ContextSynchronize",
    "ContextAddArc","PathAddArc","PathAddRoundedRect","PathCreateWithRect",
    "PathCreateWithEllipseInRect","PathCreateWithRoundedRect","ContextSetLineDash",
    "ContextAddRects","ContextAddLines","PathAddRects","PathAddLines","ContextFillRects",
    "ContextClipToRects","ContextDrawRadialGradient","ContextReplacePathWithStrokedPath",
    "PathCreateCopyByTransformingPath","PathCreateMutableCopyByTransformingPath",
    "ContextStrokeLineSegments"
};
#define M27Calls (sizeof m27_names/sizeof m27_names[0])

typedef struct Mac27 Mac27;
typedef struct Q27Point Q27Point;
typedef struct Q27Path Q27Path;
typedef struct Q27Matrix Q27Matrix;
typedef struct Q27State Q27State;
typedef struct Q27Surface Q27Surface;
typedef struct Q27Context Q27Context;
typedef struct Q27Value Q27Value;
typedef struct Q27Gradient Q27Gradient;
typedef struct Q27Paint Q27Paint;
typedef struct Q27Cross Q27Cross;
struct Q27Point { double x,y; unsigned flags; };
struct Q27Matrix { double a,b,c,d,tx,ty; };
struct Q27Path {
    unsigned n,first;
    Q27Point v[M27Vertices];
};
struct Q27State {
    Q27Matrix ctm,textmatrix;
    double textx,texty,spacing;
    unsigned textmode;
    double width,miter,phase,dash[16];
    unsigned dashes;
    unsigned fill,stroke,alpha,blend,aa,cap,join,interpolation;
    uint16_t *clip;
};
struct Q27Surface {
    unsigned w,h,stride,bytes,info,bpp,managed;
    unsigned offset[4];
    uint64_t address;
    Q27Value *space;
    unsigned char *snapshot;
};
struct Q27Context {
    Q27Surface surface;
    Q27Path path;
    unsigned level;
    Q27State states[M27States];
};
struct Q27Gradient {
    unsigned count,color[M27Stops];
    double at[M27Stops];
};
struct Q27Value {
    unsigned kind,refs,pins,info,bytes;
    uint64_t id;
    void *ptr;
};
struct Q27Paint {
    Q27Surface *image;
    Q27Gradient *gradient;
    Q27Matrix inv;
    double rect[4];
    double radius,dr,quadratic;
    unsigned flags,radial;
};
struct Q27Cross { double x; int winding; };
struct Mac27 {
    uint64_t base;
    unsigned serial,live,peak,calls,draws,clips,saves,restores,images,curves,blits,gradients;
    unsigned memory,high,work,pixels;
    Q27Value values[M27Slots];
    Q27Path temp,outline,dashed;
    Q27Cross crossings[M27Vertices];
    uint16_t coverage[M27Side];
    unsigned char row[M27Side*4];
};
