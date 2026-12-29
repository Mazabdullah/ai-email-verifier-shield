from PIL import Image, ImageDraw
import os

os.makedirs("icons", exist_ok=True)

def create_shield_icon(size):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    pad = int(size * 0.08)
    w = size - 2 * pad
    h = size - 2 * pad
    
    # Shield coordinates
    cx = size / 2
    top = pad
    bottom = size - pad
    left = pad
    right = size - pad
    mid_y = pad + h * 0.55
    
    shield_polygon = [
        (cx, top),
        (right, top + h * 0.15),
        (right, mid_y),
        (cx, bottom),
        (left, mid_y),
        (left, top + h * 0.15)
    ]
    
    # Background shield (Blue gradient)
    draw.polygon(shield_polygon, fill=(37, 99, 235, 255))
    
    # Inner border
    inner_poly = [
        (cx, top + int(size * 0.06)),
        (right - int(size * 0.06), top + h * 0.18),
        (right - int(size * 0.06), mid_y - int(size * 0.03)),
        (cx, bottom - int(size * 0.08)),
        (left + int(size * 0.06), mid_y - int(size * 0.03)),
        (left + int(size * 0.06), top + h * 0.18)
    ]
    draw.polygon(inner_poly, fill=(59, 130, 246, 255))
    
    # Checkmark in center
    if size >= 32:
        check_w = max(2, int(size * 0.08))
        c1 = (cx - size * 0.18, mid_y - size * 0.05)
        c2 = (cx - size * 0.04, mid_y + size * 0.12)
        c3 = (cx + size * 0.22, mid_y - size * 0.18)
        draw.line([c1, c2, c3], fill=(255, 255, 255, 255), width=check_w)
    
    img.save(f"icons/icon{size}.png")
    print(f"Generated icons/icon{size}.png")

for s in [16, 48, 128]:
    create_shield_icon(s)
