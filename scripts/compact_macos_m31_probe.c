/* SPDX-License-Identifier: GPL-3.0-only */
/* Local event objects only. Never post to a host event tap. */
#include <CoreGraphics/CoreGraphics.h>
#include <stdbool.h>
#include <unistd.h>

int
main(void)
{
    CGEventRef key=CGEventCreateKeyboardEvent(NULL,12,true);
    CGEventRef copy,mouse;
    uint64_t result[4];
    CGPoint location;
    if(!key)return 11;
    CGEventSetFlags(key,kCGEventFlagMaskShift);
    copy=CGEventCreateCopy(key);
    if(!copy)return 12;
    CGEventSetFlags(key,0);
    mouse=CGEventCreateMouseEvent(NULL,kCGEventLeftMouseDown,CGPointMake(17,29),kCGMouseButtonLeft);
    if(!mouse)return 13;
    result[0]=CGEventGetType(copy);
    result[1]=CGEventGetIntegerValueField(copy,kCGKeyboardEventKeycode);
    result[2]=CGEventGetFlags(copy);
    result[3]=CGEventGetType(mouse);
    location=CGEventGetLocation(mouse);
    CFRelease(mouse);
    CFRelease(copy);
    CFRelease(key);
    if(write(1,result,sizeof result)!=sizeof result)return 14;
    return write(1,&location,sizeof location)==sizeof location?0:15;
}
