# SPDX-License-Identifier: GPL-3.0-only
"""Original tiny TrueType control. No platform font files or build dependencies."""
import struct


def pack(fmt, *values):
    return struct.pack('>'+fmt, *values)


def padded(data):
    return data + bytes(-len(data) % 4)


def checksum(data):
    data = padded(data)
    return sum(struct.unpack('>%dI' % (len(data)//4), data)) & 0xffffffff


def simple(*contours):
    pts = [p for line in contours for p in line]
    x, y, flags = zip(*pts)
    result = pack('5h', len(contours), min(x), min(y), max(x), max(y))
    n = 0
    for line in contours:
        n += len(line)
        result += pack('H', n-1)
    result += bytes(2)+bytes(flags)
    for coords in (x,y):
        last = 0
        for value in coords:
            result += pack('h', value-last)
            last = value
    return padded(result)


def face():
    def polygon(points):
        return [(x*32, y*32, 1) for x,y in points]

    def loop(lo, hi):
        return [(x*32,y*32,i%2) for i,(x,y) in enumerate(
            [(lo,lo),(12,lo),(hi,lo),(hi,12),(hi,hi),(12,hi),(lo,hi),(lo,12)])]

    h = polygon([(2,0),(2,24),(6,24),(6,14),(18,14),(18,24),
                 (22,24),(22,0),(18,0),(18,10),(6,10),(6,0)])
    bar = polygon([(4,0),(4,24),(8,24),(8,0)])
    missing = simple(polygon([(3,0),(3,18),(13,18),(13,0)]))
    shapes = [missing, b'', simple(h), simple(bar), simple(loop(0,24)[::-1], loop(5,19)),
              padded(pack('5hHHhhHHhh',-1,64,0,704,992,35,2,0,0,3,3,192,224))]
    t = {}
    t['glyf'] = b''.join(shapes)
    t['loca'] = b''.join(pack('I',len(b''.join(shapes[:i]))) for i in range(7))
    t['maxp'] = pack('I14H',65536,6,16,2,16,2,1,0,0,0,0,0,0,2,1)
    t['head'] = pack('IIIIHHQQhhhhHHhhh',65536,65536,0,0x5F0F3CF5,3,1024,
                     3800000000,3800000000,0,0,768,992,0,8,2,1,0)
    t['hhea'] = pack('IhhhH11hH',65536,832,-192,0,768,0,0,768,1,0,0,0,0,0,0,0,6)
    t['hmtx'] = b''.join(pack('Hh',w*32,l*32) for w,l in [(16,3),(8,0),(24,2),(12,4),(24,0),(24,2)])
    pairs = [(32,32,1),(72,73,2),(79,79,4),(292,292,5),(65535,65535,0)]
    mapping = pack('7H',4,16+8*len(pairs),0,10,8,2,2)
    mapping += b''.join(pack('H',end) for start,end,gid in pairs)+bytes(2)
    mapping += b''.join(pack('H',start) for start,end,gid in pairs)
    mapping += b''.join(pack('H',(gid-start)&65535) for start,end,gid in pairs)+bytes(10)
    t['cmap'] = pack('HHHHI',0,1,3,1,12)+mapping
    t['post'] = pack('IIhh',0x30000,0,-80,40)+bytes(20)
    os2 = bytearray(96)
    os2[:10] = pack('HhHHH',4,512,400,5,0)
    os2[42:46] = pack('I',1)
    os2[58:62] = b'RYZO'
    os2[62:78] = pack('HHHhhhHH',64,32,292,832,-192,0,992,192)
    os2[86:] = pack('hhHHH',512,768,0,32,1)
    t['OS/2'] = bytes(os2)
    labels = ['Ryzova Test','Regular','Ryzova-Test-1','Ryzova Test Regular','Version 1.0','RyzovaTest']
    records = strings = b''
    for i,s in enumerate(labels,1):
        data = s.encode('utf-16be')
        records += pack('6H',3,1,0x409,i,len(data),len(strings))
        strings += data
    t['name'] = pack('3H',0,len(labels),6+len(records))+records+strings
    assert len(t)==10
    header = pack('I4H',65536,len(t),128,3,32)
    body = b''
    for tag,data in sorted(t.items()):
        offset = 12+16*len(t)+len(body)
        if tag=='head':
            adjust = offset+8
        header += tag.encode()+pack('III',checksum(data),offset,len(data))
        body += padded(bytes(data))
    font = bytearray(header+body)
    font[adjust:adjust+4] = pack('I',(0xb1b0afba-checksum(font))&0xffffffff)
    return bytes(font)
