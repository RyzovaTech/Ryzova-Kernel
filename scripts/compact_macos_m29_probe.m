/* SPDX-License-Identifier: GPL-3.0-only */
/* Only model rendering is compared. The host's display clock and server
 * never participate in the expected bytes. */
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#include <unistd.h>

static unsigned char pixels[4*8*4];

int
main(void)
{
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    CGColorSpaceRef rgb=CGColorSpaceCreateDeviceRGB();
    CGContextRef c=CGBitmapContextCreate(pixels,8,4,8,32,rgb,
        kCGImageAlphaPremultipliedLast|kCGBitmapByteOrder32Big);
    CGColorRef ink=CGColorCreateGenericRGB(0,0,0,1);
    if(!c || !ink)return 11;
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    CALayer *root=[CALayer layer];
    CALayer *child=[CALayer layer];
    [root setFrame:CGRectMake(0,0,8,4)];
    [child setFrame:CGRectMake(2,0,4,4)];
    [child setBackgroundColor:ink];
    [root addSublayer:child];
    CABasicAnimation *anim=[CABasicAnimation animationWithKeyPath:@"position.x"];
    [anim setFromValue:[NSNumber numberWithInt:2]];
    [anim setToValue:[NSNumber numberWithInt:4]];
    [anim setDuration:1.0];
    [child addAnimation:anim forKey:@"slide"];
    [CATransaction commit];
    if([child superlayer]!=root)return 12;
    [root renderInContext:c];
    [child removeAllAnimations];
    [child removeFromSuperlayer];
    CGColorRelease(ink);
    CGContextRelease(c);
    CGColorSpaceRelease(rgb);
    [pool drain];
    return write(1,pixels,sizeof pixels)==sizeof pixels?0:13;
}
