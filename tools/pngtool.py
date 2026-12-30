# -*- coding: utf-8 -*-
"""Minimal PNG read/crop/write (PIL is broken on this interpreter).

Supports 8-bit RGB/RGBA non-interlaced PNGs, which is what headless Chrome emits.
"""
import zlib, struct, sys

def read_png(path):
    data = open(path, "rb").read()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    pos, idat, pal = 8, b"", None
    w = h = bd = ct = None
    while pos < len(data):
        ln = struct.unpack(">I", data[pos:pos+4])[0]
        typ = data[pos+4:pos+8]
        chunk = data[pos+8:pos+8+ln]
        if typ == b"IHDR":
            w, h, bd, ct, comp, filt, inter = struct.unpack(">IIBBBBB", chunk)
            assert bd == 8 and inter == 0, "only 8-bit non-interlaced supported"
        elif typ == b"PLTE":
            pal = chunk
        elif typ == b"IDAT":
            idat += chunk
        elif typ == b"IEND":
            break
        pos += 12 + ln
    nch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[ct]
    raw = zlib.decompress(idat)
    stride = w * nch
    out = bytearray(w * h * nch)
    prev = bytearray(stride)
    p = 0
    for y in range(h):
        f = raw[p]; p += 1
        line = bytearray(raw[p:p+stride]); p += stride
        if f == 1:
            for i in range(nch, stride): line[i] = (line[i] + line[i-nch]) & 255
        elif f == 2:
            for i in range(stride): line[i] = (line[i] + prev[i]) & 255
        elif f == 3:
            for i in range(stride):
                a = line[i-nch] if i >= nch else 0
                line[i] = (line[i] + ((a + prev[i]) >> 1)) & 255
        elif f == 4:
            for i in range(stride):
                a = line[i-nch] if i >= nch else 0
                b = prev[i]
                c = prev[i-nch] if i >= nch else 0
                pa, pb, pc = abs(b-c), abs(a-c), abs(a+b-2*c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pr) & 255
        out[y*stride:(y+1)*stride] = line
        prev = line
    return w, h, nch, bytes(out), ct, pal

def write_png(path, w, h, nch, pix):
    ct = {1: 0, 3: 2, 4: 6}[nch]
    raw = b"".join(b"\x00" + pix[y*w*nch:(y+1)*w*nch] for y in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t+d) & 0xffffffff)
    hdr = struct.pack(">IIBBBBB", w, h, 8, ct, 0, 0, 0)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", hdr)
                           + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))

def crop(src, dst, y0, y1, scale=1):
    w, h, nch, pix, ct, pal = read_png(src)
    y0 = max(0, min(y0, h)); y1 = max(y0, min(y1, h))
    ch = y1 - y0
    if scale != 1:
        nw, nh = w * scale, ch * scale
        buf = bytearray(nw * nh * nch)
        for y in range(nh):
            sy = y0 + y // scale
            for x in range(nw):
                sx = x // scale
                s = (sy * w + sx) * nch; dst_i = (y * nw + x) * nch
                buf[dst_i:dst_i+nch] = pix[s:s+nch]
        write_png(dst, nw, nh, nch, bytes(buf))
        return nw, nh
    buf = pix[y0*w*nch:y1*w*nch]
    write_png(dst, w, ch, nch, bytes(buf))
    return w, ch

def row_profile(src, y0, y1):
    """Brightness profile per row — finds where content actually ends."""
    w, h, nch, pix, ct, pal = read_png(src)
    out = []
    for y in range(y0, min(y1, h)):
        mx = 0
        for x in range(0, w, 3):
            i = (y * w + x) * nch
            v = max(pix[i], pix[i+1], pix[i+2])
            if v > mx: mx = v
        out.append((y, mx))
    return out

if __name__ == "__main__":
    src = "tools/render/linkedin-9x16-oct2026.png"
    w, h, nch, pix, ct, pal = read_png(src)
    print("decoded: %dx%d  channels=%d  colortype=%d" % (w, h, nch, ct))
    print("\nbrightness profile of bottom band (max channel per sampled row):")
    prof = row_profile(src, h - 260, h)
    for y, mx in prof:
        if y % 10 == 0 or mx > 90:
            print("   y=%4d  max=%3d %s" % (y, mx, "#" * (mx // 8)))
