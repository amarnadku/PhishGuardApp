"""Generate extension icons."""
import os

try:
    from PIL import Image, ImageDraw
except ImportError:
    # Fallback: create minimal valid PNG files
    import struct
    import zlib

    def create_minimal_png(size, filepath):
        """Create a minimal solid-color PNG icon."""
        # Create raw pixel data (RGBA - blue shield color)
        raw = b""
        for y in range(size):
            raw += b"\x00"  # filter byte
            for x in range(size):
                # Simple circle/shield shape
                cx, cy = size / 2, size / 2
                dx, dy = x - cx, y - cy
                dist = (dx * dx + dy * dy) ** 0.5
                if dist < size * 0.4:
                    raw += bytes([79, 195, 247, 255])  # blue
                else:
                    raw += bytes([0, 0, 0, 0])  # transparent

        def make_chunk(chunk_type, data):
            chunk = chunk_type + data
            return struct.pack(">I", len(data)) + chunk + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF)

        # PNG header
        header = b"\x89PNG\r\n\x1a\n"
        # IHDR
        ihdr_data = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
        ihdr = make_chunk(b"IHDR", ihdr_data)
        # IDAT
        compressed = zlib.compress(raw)
        idat = make_chunk(b"IDAT", compressed)
        # IEND
        iend = make_chunk(b"IEND", b"")

        with open(filepath, "wb") as f:
            f.write(header + ihdr + idat + iend)
        print(f"Created {filepath} ({size}x{size})")

    icon_dir = os.path.join(os.path.dirname(__file__), "icons")
    os.makedirs(icon_dir, exist_ok=True)

    create_minimal_png(16, os.path.join(icon_dir, "icon16.png"))
    create_minimal_png(48, os.path.join(icon_dir, "icon48.png"))
    create_minimal_png(128, os.path.join(icon_dir, "icon128.png"))
    print("Done! Icons created using fallback method.")
    exit()

# If PIL is available, create nicer icons
icon_dir = os.path.join(os.path.dirname(__file__), "icons")
os.makedirs(icon_dir, exist_ok=True)


def create_icon(size, filename):
    """Create a shield icon for the extension."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    margin = size * 0.1
    center_x = size / 2
    top = margin
    bottom = size - margin
    left = margin + size * 0.05
    right = size - margin - size * 0.05
    mid_y = size * 0.55

    shield_points = [
        (center_x, top),
        (right, top + size * 0.12),
        (right, mid_y),
        (center_x, bottom),
        (left, mid_y),
        (left, top + size * 0.12),
    ]

    draw.polygon(shield_points, fill=(26, 26, 46, 255), outline=(79, 195, 247, 255))

    check_size = size * 0.25
    cx, cy = center_x, size * 0.45
    check_points = [
        (cx - check_size * 0.6, cy),
        (cx - check_size * 0.1, cy + check_size * 0.5),
        (cx + check_size * 0.7, cy - check_size * 0.4),
    ]
    line_width = max(2, size // 16)
    draw.line(check_points[:2], fill=(79, 195, 247, 255), width=line_width)
    draw.line(check_points[1:], fill=(79, 195, 247, 255), width=line_width)

    img.save(os.path.join(icon_dir, filename))
    print(f"Created {filename} ({size}x{size})")


create_icon(16, "icon16.png")
create_icon(48, "icon48.png")
create_icon(128, "icon128.png")
print("Done! Icons created with PIL.")
