/* SPDX-License-Identifier: GPL-3.0-only */
enum {
    S33Files=32, S33Folders=5, S33Slots=8, S33Record=192,
    S33Catalog=32768, S33Documents=0, S33Recent=1, S33Stars=2, S33Apps=3,
    S33LaunchLimit=128
};
typedef struct S33File S33File;
typedef struct S33App S33App;
typedef struct S33Item S33Item;
typedef struct S33Shell S33Shell;
typedef struct S33Glyph S33Glyph;
struct S33File {
    char name[128];
    unsigned folder,bytes,revision,trashed;
    unsigned char data[B32Bytes],*picture;
    unsigned pictureBytes;
};
struct S33Item { unsigned file; char name[256]; };
struct S33App {
    char key[64],title[32],types[96],schemes[96],path[512];
    unsigned first,used,current;
    S33Item items[S33Slots];
};
struct S33Glyph { unsigned advance; unsigned char mask[28][28]; };
typedef struct D34Volume D34Volume;
struct S33Shell {
    D34Volume *volume;
    S33App app[B32Max+1];
    S33File file[S33Files+1];
    unsigned pictures,count,folders,signature,pending,raise,confirm;
    char folder[S33Folders+3][32],query[32];
    unsigned pinned,stars,recent[S33Slots],preferred[S33Files+1];
    unsigned finder,tab,selection,offset,theme,press,drag,dx,dy,fx,fy,fw,fh;
    unsigned w,h,rows,row[S33Files],shown;
    unsigned saved,version,restored,starts,quits,failures,opens,deliveries,reads;
    int fd;
    unsigned char last[S33Record];
    unsigned *canvas,*paper;
    S33Glyph *font;
    char *notice;
};
