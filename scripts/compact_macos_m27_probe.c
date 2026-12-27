/* SPDX-License-Identifier: GPL-3.0-only */
/* Build once per architecture. The Mac and guest emit the same raw bytes. */
#include <CoreGraphics/CoreGraphics.h>
#include <CoreFoundation/CoreFoundation.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>

enum { W=32, H=24, Stride=4*W };
static unsigned char pixels[H*Stride];

static void
bitmap(CGContextRef c)
{
    CGContextSetRGBFillColor(c,0,0,1,1);
    CGContextFillRect(c,CGRectMake(0,0,W,H));
    CGContextSaveGState(c);
    CGContextClipToRect(c,CGRectMake(4,4,16,12));
    CGContextTranslateCTM(c,8,2);
    CGContextScaleCTM(c,2,2);
    CGContextSetAlpha(c,0.5);
    CGContextSetRGBFillColor(c,1,0,0,1);
    CGContextFillRect(c,CGRectMake(0,0,8,8));
    CGContextRestoreGState(c);
    CGContextClearRect(c,CGRectMake(1,20,4,3));
    CGContextSetRGBFillColor(c,0,1,0,1);
    CGContextFillRect(c,CGRectMake(25,0,7,4));
}

static void
paths(CGContextRef c)
{
    CGContextSetGrayFillColor(c,0,1);
    CGContextFillRect(c,CGRectMake(0,0,W,H));
    CGMutablePathRef p=CGPathCreateMutable();
    CGPathAddRect(p,NULL,CGRectMake(1,1,14,14));
    CGPathAddRect(p,NULL,CGRectMake(4,4,8,8));
    CGPathRef copy=CGPathCreateCopy(p);
    CGPathRelease(p);
    CGContextAddPath(c,copy);
    CGPathRelease(copy);
    CGContextSetGrayFillColor(c,1,1);
    CGContextEOFillPath(c);
    CGContextSetRGBFillColor(c,1,0,0,1);
    CGContextFillEllipseInRect(c,CGRectMake(18,2,12,12));
    CGContextSetRGBFillColor(c,0,1,0,1);
    CGContextBeginPath(c);
    CGContextMoveToPoint(c,1,17);
    CGContextAddCurveToPoint(c,1,24,15,24,15,17);
    CGContextAddQuadCurveToPoint(c,8,19,1,17);
    CGContextClosePath(c);
    CGContextFillPath(c);
    CGContextSetLineWidth(c,4);
    CGContextSetLineCap(c,kCGLineCapRound);
    CGContextSetRGBStrokeColor(c,1,1,0,1);
    CGContextMoveToPoint(c,20,20);
    CGContextAddLineToPoint(c,28,20);
    CGContextStrokePath(c);
}

static int
image(CGContextRef c,CGColorSpaceRef space)
{
    CGContextRef src=CGBitmapContextCreate(NULL,16,12,8,64,space,
        kCGImageAlphaPremultipliedFirst|kCGBitmapByteOrder32Little);
    if(!src || !CGBitmapContextGetData(src) || CGBitmapContextGetWidth(src)!=16 ||
       CGBitmapContextGetHeight(src)!=12 || CGBitmapContextGetBytesPerRow(src)!=64)return 21;
    CGContextSetRGBFillColor(src,0,1,1,1);
    CGContextFillRect(src,CGRectMake(0,0,16,12));
    CGContextSetRGBFillColor(src,1,0,1,1);
    CGContextFillRect(src,CGRectMake(3,1,4,7));
    CGImageRef snap=CGBitmapContextCreateImage(src);
    CGContextClearRect(src,CGRectMake(0,0,16,12));
    CGContextRelease(src);
    if(!snap || CGImageGetWidth(snap)!=16 || CGImageGetHeight(snap)!=12)return 22;
    CGContextSetInterpolationQuality(c,kCGInterpolationNone);
    CGContextDrawImage(c,CGRectMake(0,0,W,H),snap);
    CGImageRelease(snap);
    return 0;
}

/* Deliberately sample away from curve boundaries, where rasterizers can
 * differ by a subpixel. Sample coordinates use the Quartz lower-left origin. */
#define SAMPLE(x,y) if(write(1,pixels+(H-1-(y))*Stride+(x)*4,4)!=4)return 31
static int
samples(void)
{
    SAMPLE(0,0); SAMPLE(2,2); SAMPLE(8,8); SAMPLE(13,8);
    SAMPLE(24,8); SAMPLE(18,2); SAMPLE(24,12); SAMPLE(31,8);
    SAMPLE(8,20); SAMPLE(8,16); SAMPLE(1,23); SAMPLE(24,20);
    SAMPLE(19,20); SAMPLE(17,20); SAMPLE(30,23); SAMPLE(24,16);
    return 0;
}

int
main(int argc,char **argv)
{
    if(argc!=2)return 1;
    CGColorSpaceRef space=CGColorSpaceCreateDeviceRGB();
    CGContextRef c=CGBitmapContextCreate(pixels,W,H,8,Stride,space,
        kCGImageAlphaPremultipliedLast|kCGBitmapByteOrder32Big);
    if(!c || CGBitmapContextGetData(c)!=pixels)return 2;
    CGContextSetShouldAntialias(c,false);
    int curve=!strcmp(argv[1],"paths");
    if(curve)paths(c);
    else if(!strcmp(argv[1],"bitmap"))bitmap(c);
    else if(!strcmp(argv[1],"image")){
        int err=image(c,space);
        if(err)return err;
    }else return 3;
    CGContextFlush(c);
    CGContextRelease(c);
    CGColorSpaceRelease(space);
    if(curve)return samples();
    CFDataRef blob=CFDataCreate(NULL,pixels,sizeof pixels);
    if(!blob)return 4;
    ssize_t n=write(1,CFDataGetBytePtr(blob),CFDataGetLength(blob));
    CFRelease(blob);
    return n==sizeof pixels?0:5;
}
