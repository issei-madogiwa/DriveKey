import cairo, math, sys
S = 1024
def squircle(ctx, x, y, w, h, r):
    # continuous-corner approximation (superellipse-ish)
    k = 0.62
    ctx.new_path()
    ctx.move_to(x + r, y)
    ctx.line_to(x + w - r, y)
    ctx.curve_to(x + w - r*(1-k), y, x + w, y + r*(1-k), x + w, y + r)
    ctx.line_to(x + w, y + h - r)
    ctx.curve_to(x + w, y + h - r*(1-k), x + w - r*(1-k), y + h, x + w - r, y + h)
    ctx.line_to(x + r, y + h)
    ctx.curve_to(x + r*(1-k), y + h, x, y + h - r*(1-k), x, y + h - r)
    ctx.line_to(x, y + r)
    ctx.curve_to(x, y + r*(1-k), x + r*(1-k), y, x + r, y)
    ctx.close_path()
def rrect(ctx, x, y, w, h, r):
    ctx.new_sub_path()
    ctx.arc(x+w-r, y+r, r, -math.pi/2, 0); ctx.arc(x+w-r, y+h-r, r, 0, math.pi/2)
    ctx.arc(x+r, y+h-r, r, math.pi/2, math.pi); ctx.arc(x+r, y+r, r, math.pi, 1.5*math.pi)
    ctx.close_path()

surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, S, S)
c = cairo.Context(surf)
# --- drop shadow of tile
for i in range(24):
    a = 0.012
    squircle(c, 100 - i*0.5, 112 - i*0.2 + 6, 824 + i, 824 + i, 190 + i*0.5)
    c.set_source_rgba(0, 0, 0, a); c.fill()
# --- tile
X, Y, W = 100, 100, 824
squircle(c, X, Y, W, W, 186)
g = cairo.LinearGradient(0, Y, 0, Y + W)
g.add_color_stop_rgb(0, 0.13, 0.20, 0.42)
g.add_color_stop_rgb(1, 0.05, 0.07, 0.17)
c.set_source(g); c.fill_preserve()
c.save(); c.clip()
rg = cairo.RadialGradient(360, 260, 20, 360, 260, 700)
rg.add_color_stop_rgba(0, 0.35, 0.55, 1.0, 0.35); rg.add_color_stop_rgba(1, 0.35, 0.55, 1.0, 0)
c.set_source(rg); c.paint()
c.restore()
# inner hairline
squircle(c, X+2, Y+2, W-4, W-4, 184); c.set_source_rgba(1,1,1,0.10); c.set_line_width(3); c.stroke()

# --- portable drive (landscape slab)
dx, dy, dw, dh = 196, 250, 560, 400
for i in range(30):
    rrect(c, dx + 10 - i*0.4, dy + 26 - i*0.3, dw + i*0.8, dh + i*0.8, 70 + i*0.4)
    c.set_source_rgba(0, 0, 0, 0.018); c.fill()
rrect(c, dx, dy, dw, dh, 70)
g = cairo.LinearGradient(dx, dy, dx + dw, dy + dh)
g.add_color_stop_rgb(0, 0.93, 0.95, 0.99); g.add_color_stop_rgb(1, 0.70, 0.74, 0.82)
c.set_source(g); c.fill()
# textured upper band (diagonal ribs like a portable HDD shell)
c.save(); rrect(c, dx, dy, dw, dh, 70); c.clip()
c.rectangle(dx, dy, dw, dh*0.46); c.clip()
for k in range(-20, 40):
    x0 = dx + k*26
    c.move_to(x0, dy); c.line_to(x0 + dh*0.46, dy + dh*0.46)
    c.set_source_rgba(0.35, 0.40, 0.52, 0.13); c.set_line_width(9); c.stroke()
c.restore()
c.move_to(dx + 8, dy + dh*0.46); c.line_to(dx + dw - 8, dy + dh*0.46)
c.set_source_rgba(0.35, 0.40, 0.52, 0.25); c.set_line_width(3); c.stroke()
rrect(c, dx+3, dy+3, dw-6, dh-6, 67); c.set_source_rgba(1,1,1,0.75); c.set_line_width(4); c.stroke()
# LED (green = unlocked), lower-left
lx0, ly0 = dx + 70, dy + dh - 62
rg = cairo.RadialGradient(lx0, ly0, 4, lx0, ly0, 46)
rg.add_color_stop_rgba(0, 0.3, 1, 0.6, 0.55); rg.add_color_stop_rgba(1, 0.3, 1, 0.6, 0)
c.set_source(rg); c.arc(lx0, ly0, 46, 0, 2*math.pi); c.fill()
c.arc(lx0, ly0, 13, 0, 2*math.pi); c.set_source_rgb(0.25, 0.92, 0.55); c.fill()

# --- open padlock, lower right, overlapping drive
lx, ly, lw, lh = 540, 560, 290, 236
cx = lx + lw/2; rx = 86; sw = 46
c.set_line_width(sw); c.set_line_cap(cairo.LINE_CAP_ROUND)
top = ly - 150          # arc centre y (raised = open)
c.move_to(cx + rx, ly + 10)     # right leg inside body
c.line_to(cx + rx, top)
c.arc_negative(cx, top, rx, 0, math.pi)
c.line_to(cx - rx, top + 62)    # left leg stops short: open
# shadow pass
c.save(); c.translate(6, 10); c.set_source_rgba(0,0,0,0.25); c.stroke_preserve(); c.restore()
g = cairo.LinearGradient(cx - rx - sw, 0, cx + rx + sw, 0)
g.add_color_stop_rgb(0, 0.70, 0.74, 0.82); g.add_color_stop_rgb(0.45, 0.99, 0.99, 1.0); g.add_color_stop_rgb(1, 0.62, 0.66, 0.75)
c.set_source(g); c.stroke()
# body shadow
for i in range(26):
    rrect(c, lx + 8 - i*0.5, ly + 22 - i*0.2, lw + i, lh + i, 56 + i*0.5)
    c.set_source_rgba(0, 0, 0, 0.022); c.fill()
rrect(c, lx, ly, lw, lh, 56)
g = cairo.LinearGradient(0, ly, 0, ly + lh)
g.add_color_stop_rgb(0, 1.00, 0.78, 0.30); g.add_color_stop_rgb(1, 0.95, 0.52, 0.10)
c.set_source(g); c.fill()
rrect(c, lx+3, ly+3, lw-6, lh-6, 53); c.set_source_rgba(1,1,1,0.45); c.set_line_width(4); c.stroke()
# keyhole
kx, ky = lx + lw/2, ly + lh/2 - 14
c.set_source_rgba(0.38, 0.17, 0.02, 0.85); c.arc(kx, ky, 30, 0, 2*math.pi); c.fill()
c.move_to(kx - 15, ky + 10); c.line_to(kx - 22, ky + 72); c.line_to(kx + 22, ky + 72); c.line_to(kx + 15, ky + 10); c.close_path()
c.set_source_rgba(0.38, 0.17, 0.02, 0.85); c.fill()

surf.write_to_png(sys.argv[1])
