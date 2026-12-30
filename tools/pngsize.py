import struct, pathlib, sys
sys.stdout.reconfigure(encoding="utf-8")
p = pathlib.Path("tools/render/linkedin-9x16-oct2026.png")
b = p.read_bytes()
assert b[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
w, h = struct.unpack(">II", b[16:24])
print("file  :", p)
print("size  : %dx%d" % (w, h))
print("ratio : %.4f   (9/16 = %.4f)" % (w / h, 9 / 16))
print("verdict:", "EXACT 9:16" if (w, h) == (1080, 1920) else "off-spec")
print("bytes :", len(b))
