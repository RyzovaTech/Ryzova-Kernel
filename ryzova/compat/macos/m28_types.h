/* SPDX-License-Identifier: GPL-3.0-only */
/* All text resources are private to a paged task. CF owns the graph.
 * The first page has space between the argument vectors and strings. */
#define M28Base (M27Base+4096)
#define M28Global (M28Base+2048)
enum {
    M28CT=M27CG+1, M28KeyOffset=1024, M28Chars=512, M28Points=1024,
    M28Ink=2048, M28Contours=128, M28Components=32, M28File=2*1024*1024,
    M28Memory=8*1024*1024, M28Work=16*1024*1024
};
static const char *m28_keys[]={"_kCTFontAttributeName","_kCTKernAttributeName",
    "_kCTForegroundColorFromContextAttributeName","_kCTLigatureAttributeName"};
#define M28Keys (sizeof m28_keys/sizeof m28_keys[0])

typedef struct T28Table T28Table;
typedef struct T28Face T28Face;
typedef struct T28Font T28Font;
typedef struct T28Item T28Item;
typedef struct T28Run T28Run;
typedef struct Mac28 Mac28;
struct T28Table { const unsigned char *p; unsigned n; };
struct T28Face {
    T28Table glyf,loca,cmap,hmtx,kern;
    unsigned em,glyphs,metrics,wide;
    int ascent,descent,gap,cap,xheight,underline,thick;
    char family[96],name[96];
};
struct T28Font {
    T28Face *face;
    Q27Matrix matrix;
    double size;
};
struct T28Item {
    unsigned gid,index,end;
    double x,y,advance;
};
struct T28Run {
    unsigned n,first,end;
    double width,ascent,descent,leading;
    T28Item item[M28Chars];
};
struct Mac28 {
    unsigned calls,files,fonts,lines,mapped,missing,drawn,contours,work;
    unsigned components,high;
    M26Value *keys[M28Keys];
    unsigned ends[M28Contours],flags[M28Points];
    unsigned gather,vertices;
    Q27Point point[M28Points],ink[M28Ink];
    T28Run scratch;
    unsigned char buffer[16*M28Chars];
};
