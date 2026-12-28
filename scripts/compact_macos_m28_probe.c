/* SPDX-License-Identifier: GPL-3.0-only */
/* Use the same original outline font and unmodified program on both hosts. */
#include <CoreText/CoreText.h>
#include <CoreGraphics/CoreGraphics.h>
#include <CoreFoundation/CoreFoundation.h>
#include <unistd.h>
#include <string.h>
#include "m28_face.h"

static const UniChar chars[]={72,73,79};
static const CGPoint pts[]={{4,8},{28,8},{40,8}};
static CGGlyph glyphs[3];
static CGSize advances[3];
static unsigned char pixels[40*68*4];

static int
line(CGContextRef c,CTFontRef font)
{
    CFStringRef str=CFStringCreateWithCString(NULL,"HIO",kCFStringEncodingUTF8);
    CFMutableDictionaryRef attrs=CFDictionaryCreateMutable(NULL,0,
        &kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(attrs,kCTFontAttributeName,font);
    CFAttributedStringRef text=CFAttributedStringCreate(NULL,str,attrs);
    CTLineRef l=CTLineCreateWithAttributedString(text);
    CFRelease(text);
    CFRelease(attrs);
    CFRelease(str);
    if(!l || CTLineGetGlyphCount(l)!=3)return 8;
    CFArrayRef runs=CTLineGetGlyphRuns(l);
    if(CFArrayGetCount(runs)!=1)return 9;
    CTRunRef run=CFArrayGetValueAtIndex(runs,0);
    if(CTRunGetGlyphCount(run)!=3)return 10;
    CTRunGetGlyphs(run,CFRangeMake(0,0),glyphs);
    if(glyphs[0]!=2 || glyphs[1]!=3 || glyphs[2]!=4)return 11;
    CGContextSetTextPosition(c,4,8);
    CTLineDraw(l,c);
    CFRelease(l);
    return 0;
}

#define SAMPLE(x,y) if(write(1,pixels+4*((39-(y))*68+(x)),4)!=4)return 21
int
main(int argc,char **argv)
{
    if(argc!=2)return 1;
    CGDataProviderRef data=CGDataProviderCreateWithData(NULL,face,sizeof face,NULL);
    CGFontRef cg=CGFontCreateWithDataProvider(data);
    if(!cg)return 2;
    CGDataProviderRelease(data);
    CTFontRef font=CTFontCreateWithGraphicsFont(cg,32,NULL,NULL);
    CGFontRelease(cg);
    if(!font || CTFontGetUnitsPerEm(font)!=1024 || CTFontGetGlyphCount(font)!=6)return 3;
    CGColorSpaceRef rgb=CGColorSpaceCreateDeviceRGB();
    CGContextRef c=CGBitmapContextCreate(pixels,68,40,8,68*4,rgb,
        kCGImageAlphaPremultipliedLast|kCGBitmapByteOrder32Big);
    CGColorSpaceRelease(rgb);
    if(!c)return 4;
    CGContextSetRGBFillColor(c,0,0,0,1);
    if(!strcmp(argv[1],"glyphs")){
        if(!CTFontGetGlyphsForCharacters(font,chars,glyphs,3))return 5;
        CTFontGetAdvancesForGlyphs(font,kCTFontOrientationHorizontal,glyphs,advances,3);
        if(write(1,glyphs,sizeof glyphs)!=sizeof glyphs ||
           write(1,advances,sizeof advances)!=sizeof advances)return 6;
        CTFontDrawGlyphs(font,glyphs,pts,3,c);
    }else if(!strcmp(argv[1],"line")){
        int err=line(c,font);
        if(err)return err;
    }else return 7;
    CFRelease(font);
    CGContextFlush(c);
    CGContextRelease(c);
    SAMPLE(0,0); SAMPLE(7,10); SAMPLE(15,11); SAMPLE(16,20);
    SAMPLE(24,30); SAMPLE(33,16); SAMPLE(38,23); SAMPLE(42,20);
    SAMPLE(52,20); SAMPLE(52,30); SAMPLE(52,10); SAMPLE(65,10);
    return 0;
}
