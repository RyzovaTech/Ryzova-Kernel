/* SPDX-License-Identifier: GPL-3.0-only */
/* Detached views exercise layout and hit testing without an onscreen window. */
#import <AppKit/AppKit.h>
#include <unistd.h>

int
main(void)
{
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    NSView *root=[[NSView alloc] initWithFrame:NSMakeRect(0,0,80,40)];
    NSView *child=[[NSView alloc] initWithFrame:NSMakeRect(8,6,20,12)];
    [root addSubview:child];
    [child setAutoresizingMask:NSViewWidthSizable];
    [root setFrameSize:NSMakeSize(96,40)];
    if([child superview]!=root || [root hitTest:NSMakePoint(10,8)]!=child)return 11;
    NSRect frame=[child frame];
    NSPoint p=[child convertPoint:NSMakePoint(10,8) fromView:root];
    [child removeFromSuperview];
    [child release];
    [root release];
    [pool drain];
    if(write(1,&frame,sizeof frame)!=sizeof frame)return 12;
    return write(1,&p,sizeof p)==sizeof p?0:13;
}
