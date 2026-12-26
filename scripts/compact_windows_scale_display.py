# SPDX-License-Identifier: GPL-3.0-only
"""An original pixel landscape painted by an AMD64 GUI PE through GDI32."""
import struct

from compact_windows_w15_link import Program, image, patch

WIDTH, HEIGHT = 160, 96


def landscape():
    """160 by 96 sRGB pixels in scan order. No font files or external assets."""
    sky=[0x10204b,0x1b3067,0x303d86,0x584e9a,0x925f9e,0xd97792,0xff967b,0xffbd81]
    colours=[]
    for y in range(HEIGHT):
        for x in range(WIDTH):
            noise=(x*67+y*311+x*y*31)%199
            c=sky[min(7,(y+(x%2 if y%6==5 else 0))//6)]
            if y<25 and noise==5:
                c=0xffeac8
            if (x-109)**2+(y-36)**2<=14**2:
                c=0xffedb1 if y<35 else 0xffcf86
            if 35<=y<48 and y%4==0 and 80+(y%5)*4<x<139:
                c=0xffa481
            if y>=min(27+abs(x-37)*2//3,36+abs(x-77)//2,31+abs(x-151)//2):
                c=0x785081 if (x<37 or 56<x<77 or 119<x<151) else 0xa85d87
            if y>=min(34+abs(x-19)*2//3,43+abs(x-59)//2,38+abs(x-146)//2):
                c=0x493e75 if y<51 else 0x403c70
            if y>=min(42+abs(x-8)//2,43+abs(x-153)//2):
                c=0x242d57
            if y>=57:
                c=[0xe08085,0xb4648e,0x795688,0x46497b,0x2c3769][min(4,(y-57)//5)]
                if abs(x-109+(y*7)%9-4)<(y-45)%12+3 and noise>44:
                    c=0xffb579 if y%2 else 0xffdf96
                if (x//6+11*y)%23==1:
                    c=0xec8a91
            if y>min(51+x//3,49+(159-x)//2,77+(x-90)//9):
                c=0x0b1734
            colours.append(c)
    def rect(x,y,w,h,c):
        for j in range(y,y+h):
            colours[j*WIDTH+x:j*WIDTH+x+w]=[c]*w
    for x,y,h in [(7,56,31),(16,60,19),(22,61,14),(35,68,11),(151,59,29),(143,62,17),(136,64,14)]:
        for j in range(h):
            w=j//5-(j%5==0 and j>4)
            rect(x-w,y-h+j,2*w+1,1,0x0b1734)
    letters=((30,17,17,30,20,18,17),(17,17,10,4,4,4,4),(31,1,2,4,8,16,31),
             (14,17,17,17,17,17,14),(17,17,17,17,17,10,4),(14,17,17,31,17,17,17))
    for i,letter in enumerate(letters):
        for y,row in enumerate(letter):
            for x in range(5):
                if row & (16>>x):
                    rect(12+7*i+x,81+y,1,1,0xfff0d4)
    rect(55,87,5,1,0xff967b)
    return colours


def reference():
    pixels=landscape()
    rows=[]
    for i in range(0,len(pixels),WIDTH):
        row=b''.join(c.to_bytes(3,'big')*3 for c in pixels[i:i+WIDTH])
        rows.append(row*3)
    return b'P6\n480 288\n255\n'+b''.join(rows)


def display_client():
    # ReleaseDC submits one frame. RCX is the guest DC, EDX and R8D are x,y.
    api=(('USER32.dll',('GetDC','ReleaseDC')),('GDI32.dll',('SetPixel',)))
    code=Program().emit('4883ec28 31c9').invoke(0).emit('4889c3')
    code.rip('488d3d',0x2600).emit('4531ed')
    row=len(code.bytes)
    code.emit('4531e4')
    pixel=len(code.bytes)
    code.emit('4889d9 4489e2 4589e8 448b0f').invoke(3)
    code.emit('4883c704 41ffc4 4181fca0000000 72')
    code.emit(struct.pack('b',pixel-len(code.bytes)-1))
    code.emit('41ffc5 4183fd60 72').emit(struct.pack('b',row-len(code.bytes)-1))
    code.emit('31c9 4889da').invoke(1).emit('31c0 4883c428 c3')
    payload=b''.join(c.to_bytes(3,'big')+b'\0' for c in landscape())
    blob=image(code.bytes,api,payload)
    blob=patch(blob,0x98+68,'H',2)
    return patch(blob,0x98+56,'I',0x2000+((0x600+len(payload)+4095)&~4095))
