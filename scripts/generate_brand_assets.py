#!/usr/bin/env python3
"""
Generate AetherGlass v1.0.0 flagship brand assets:
  - assets/logo-1024.png  (1024x1024 macOS-style squircle refractive prism emblem)
  - assets/logo.png       (256x256 web/UI emblem)
  - assets/icon.ico       (multi-size Windows icon: 16..256)
  - assets/icon_64.rgba   (64x64 raw RGBA bytes embedded in Rust binary)
"""

import math
from pathlib import Path
import skia
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
ASSETS.mkdir(parents=True, exist_ok=True)


def make_squircle_path(size: float, margin: float, n: float = 4.6) -> skia.Path:
    """Superellipse squircle path (Apple-style continuous curvature)."""
    cx = size / 2.0
    cy = size / 2.0
    r = size / 2.0 - margin
    path = skia.Path()
    steps = 240
    for i in range(steps + 1):
        theta = 2.0 * math.pi * i / steps
        ct = math.cos(theta)
        st = math.sin(theta)
        x = cx + r * math.copysign(abs(ct) ** (2.0 / n), ct)
        y = cy + r * math.copysign(abs(st) ** (2.0 / n), st)
        if i == 0:
            path.moveTo(x, y)
        else:
            path.lineTo(x, y)
    path.close()
    return path


def render_logo(size: int = 1024) -> skia.Image:
    surface = skia.Surface(size, size)
    canvas = surface.getCanvas()
    canvas.clear(skia.ColorTRANSPARENT)

    s = float(size)
    margin = s * 0.055
    squircle = make_squircle_path(s, margin, n=4.6)

    # Outer soft ambient drop shadow
    shadow_paint = skia.Paint(
        AntiAlias=True,
        Color=skia.ColorSetARGB(120, 4, 8, 22),
        MaskFilter=skia.MaskFilter.MakeBlur(skia.kNormal_BlurStyle, s * 0.022),
    )
    canvas.save()
    canvas.translate(0, s * 0.018)
    canvas.drawPath(squircle, shadow_paint)
    canvas.restore()

    # Clip to squircle for rich layered obsidian-indigo-cyan interior
    canvas.save()
    canvas.clipPath(squircle, skia.ClipOp.kIntersect, True)

    # Deep obsidian-indigo radial/linear base gradient
    bg_shader = skia.GradientShader.MakeLinear(
        points=[(s * 0.12, s * 0.06), (s * 0.88, s * 0.94)],
        colors=[
            skia.ColorSetARGB(255, 11, 18, 44),
            skia.ColorSetARGB(255, 15, 32, 68),
            skia.ColorSetARGB(255, 8, 16, 36),
        ],
        positions=[0.0, 0.52, 1.0],
    )
    canvas.drawPaint(skia.Paint(AntiAlias=True, Shader=bg_shader))

    # Luminous teal/cyan & amber nebula blooms inside squircle
    cyan_bloom = skia.GradientShader.MakeRadial(
        center=(s * 0.28, s * 0.24),
        radius=s * 0.58,
        colors=[
            skia.ColorSetARGB(145, 34, 211, 238),
            skia.ColorSetARGB(40, 56, 189, 248),
            skia.ColorSetARGB(0, 14, 165, 233),
        ],
        positions=[0.0, 0.45, 1.0],
    )
    canvas.drawPaint(skia.Paint(AntiAlias=True, Shader=cyan_bloom))

    violet_bloom = skia.GradientShader.MakeRadial(
        center=(s * 0.78, s * 0.76),
        radius=s * 0.55,
        colors=[
            skia.ColorSetARGB(130, 99, 102, 241),
            skia.ColorSetARGB(30, 79, 70, 229),
            skia.ColorSetARGB(0, 49, 46, 129),
        ],
        positions=[0.0, 0.5, 1.0],
    )
    canvas.drawPaint(skia.Paint(AntiAlias=True, Shader=violet_bloom))

    # Subtle orbital precision rings (radar / tunnel motif)
    for idx, (rad_frac, alpha) in enumerate([(0.36, 42), (0.28, 65)]):
        ring_paint = skia.Paint(
            AntiAlias=True,
            Style=skia.Paint.kStroke_Style,
            StrokeWidth=s * (0.004 if idx == 0 else 0.005),
            Color=skia.ColorSetARGB(alpha, 125, 211, 252),
        )
        canvas.drawCircle(s * 0.5, s * 0.5, s * rad_frac, ring_paint)

    # Outer frosted glass shield / masque silhouette
    cx, cy = s * 0.5, s * 0.5
    shield = skia.Path()
    shield.moveTo(cx, s * 0.165)
    shield.cubicTo(s * 0.68, s * 0.165, s * 0.77, s * 0.22, s * 0.785, s * 0.34)
    shield.cubicTo(s * 0.80, s * 0.54, s * 0.71, s * 0.725, cx, s * 0.845)
    shield.cubicTo(s * 0.29, s * 0.725, s * 0.20, s * 0.54, s * 0.215, s * 0.34)
    shield.cubicTo(s * 0.23, s * 0.22, s * 0.32, s * 0.165, cx, s * 0.165)
    shield.close()

    # Shield ambient glow
    shield_glow = skia.Paint(
        AntiAlias=True,
        Color=skia.ColorSetARGB(95, 56, 189, 248),
        MaskFilter=skia.MaskFilter.MakeBlur(skia.kNormal_BlurStyle, s * 0.032),
    )
    canvas.drawPath(shield, shield_glow)

    # Translucent glass body of shield
    shield_fill = skia.GradientShader.MakeLinear(
        points=[(s * 0.25, s * 0.18), (s * 0.75, s * 0.82)],
        colors=[
            skia.ColorSetARGB(195, 224, 242, 254),
            skia.ColorSetARGB(115, 56, 189, 248),
            skia.ColorSetARGB(145, 30, 58, 138),
        ],
        positions=[0.0, 0.48, 1.0],
    )
    canvas.drawPath(shield, skia.Paint(AntiAlias=True, Shader=shield_fill))

    # Crisp specular rim on shield
    shield_rim = skia.GradientShader.MakeLinear(
        points=[(s * 0.25, s * 0.16), (s * 0.75, s * 0.85)],
        colors=[
            skia.ColorSetARGB(245, 255, 255, 255),
            skia.ColorSetARGB(130, 125, 211, 252),
            skia.ColorSetARGB(200, 165, 180, 252),
        ],
        positions=[0.0, 0.5, 1.0],
    )
    canvas.drawPath(
        shield,
        skia.Paint(
            AntiAlias=True,
            Style=skia.Paint.kStroke_Style,
            StrokeWidth=s * 0.012,
            Shader=shield_rim,
        ),
    )

    # Inner dark visor / masque cavity
    visor = skia.Path()
    visor.moveTo(cx, s * 0.235)
    visor.cubicTo(s * 0.635, s * 0.235, s * 0.705, s * 0.278, s * 0.715, s * 0.37)
    visor.cubicTo(s * 0.725, s * 0.525, s * 0.655, s * 0.665, cx, s * 0.765)
    visor.cubicTo(s * 0.345, s * 0.665, s * 0.275, s * 0.525, s * 0.285, s * 0.37)
    visor.cubicTo(s * 0.295, s * 0.278, s * 0.365, s * 0.235, cx, s * 0.235)
    visor.close()

    visor_fill = skia.GradientShader.MakeLinear(
        points=[(cx, s * 0.23), (cx, s * 0.77)],
        colors=[
            skia.ColorSetARGB(235, 12, 22, 48),
            skia.ColorSetARGB(245, 7, 13, 30),
        ],
    )
    canvas.drawPath(visor, skia.Paint(AntiAlias=True, Shader=visor_fill))

    # Radiant Lantern Core (warm amber-gold diamond/beacon inside the obsidian masque)
    beacon_glow = skia.GradientShader.MakeRadial(
        center=(cx, s * 0.49),
        radius=s * 0.21,
        colors=[
            skia.ColorSetARGB(215, 251, 191, 36),
            skia.ColorSetARGB(105, 245, 158, 11),
            skia.ColorSetARGB(0, 245, 158, 11),
        ],
        positions=[0.0, 0.45, 1.0],
    )
    canvas.drawCircle(cx, s * 0.49, s * 0.21, skia.Paint(AntiAlias=True, Shader=beacon_glow))

    # Faceted Lantern Crystal (left & right facets for 3D depth)
    top_pt = (cx, s * 0.315)
    right_pt = (s * 0.615, s * 0.49)
    bot_pt = (cx, s * 0.675)
    left_pt = (s * 0.385, s * 0.49)

    left_facet = skia.Path()
    left_facet.moveTo(*top_pt)
    left_facet.lineTo(cx, s * 0.49)
    left_facet.lineTo(*bot_pt)
    left_facet.lineTo(*left_pt)
    left_facet.close()
    canvas.drawPath(
        left_facet,
        skia.Paint(
            AntiAlias=True,
            Shader=skia.GradientShader.MakeLinear(
                points=[top_pt, bot_pt],
                colors=[
                    skia.ColorSetARGB(255, 254, 243, 199),
                    skia.ColorSetARGB(255, 251, 191, 36),
                ],
            ),
        ),
    )

    right_facet = skia.Path()
    right_facet.moveTo(*top_pt)
    right_facet.lineTo(*right_pt)
    right_facet.lineTo(*bot_pt)
    right_facet.lineTo(cx, s * 0.49)
    right_facet.close()
    canvas.drawPath(
        right_facet,
        skia.Paint(
            AntiAlias=True,
            Shader=skia.GradientShader.MakeLinear(
                points=[top_pt, bot_pt],
                colors=[
                    skia.ColorSetARGB(255, 245, 158, 11),
                    skia.ColorSetARGB(255, 217, 119, 6),
                ],
            ),
        ),
    )

    # Micro-specular crystal bevels & luminous prism facet edge
    bevel_edge = skia.Path()
    bevel_edge.moveTo(*top_pt)
    bevel_edge.lineTo(*bot_pt)
    canvas.drawPath(
        bevel_edge,
        skia.Paint(
            AntiAlias=True,
            Style=skia.Paint.kStroke_Style,
            StrokeWidth=s * 0.006,
            Color=skia.ColorSetARGB(210, 255, 255, 255),
        ),
    )

    # Central energy beam & inner specular core
    core = skia.Path()
    core.moveTo(cx, s * 0.395)
    core.lineTo(s * 0.555, s * 0.49)
    core.lineTo(cx, s * 0.59)
    core.lineTo(s * 0.445, s * 0.49)
    core.close()
    canvas.drawPath(
        core,
        skia.Paint(AntiAlias=True, Color=skia.ColorSetARGB(245, 255, 251, 235)),
    )

    # Diagonal refractive prism light ray across shield
    ray = skia.Path()
    ray.moveTo(s * 0.14, s * 0.18)
    ray.lineTo(s * 0.44, s * 0.14)
    ray.lineTo(s * 0.78, s * 0.86)
    ray.lineTo(s * 0.48, s * 0.88)
    ray.close()
    ray_shader = skia.GradientShader.MakeLinear(
        points=[(s * 0.2, s * 0.15), (s * 0.72, s * 0.85)],
        colors=[
            skia.ColorSetARGB(52, 255, 255, 255),
            skia.ColorSetARGB(12, 125, 211, 252),
            skia.ColorSetARGB(0, 255, 255, 255),
        ],
        positions=[0.0, 0.5, 1.0],
    )
    canvas.drawPath(ray, skia.Paint(AntiAlias=True, Shader=ray_shader))

    # Top glass specular arc across squircle
    top_arc = skia.Path()
    top_arc.addOval(skia.Rect.MakeXYWH(s * 0.08, -s * 0.24, s * 0.84, s * 0.56))
    arc_shader = skia.GradientShader.MakeLinear(
        points=[(cx, 0.0), (cx, s * 0.32)],
        colors=[
            skia.ColorSetARGB(105, 255, 255, 255),
            skia.ColorSetARGB(0, 255, 255, 255),
        ],
    )
    canvas.drawPath(top_arc, skia.Paint(AntiAlias=True, Shader=arc_shader))

    canvas.restore()

    # Outer squircle Fresnel border highlight
    border_shader = skia.GradientShader.MakeLinear(
        points=[(s * 0.15, s * 0.08), (s * 0.85, s * 0.92)],
        colors=[
            skia.ColorSetARGB(220, 255, 255, 255),
            skia.ColorSetARGB(90, 125, 211, 252),
            skia.ColorSetARGB(150, 165, 180, 252),
        ],
        positions=[0.0, 0.5, 1.0],
    )
    canvas.drawPath(
        squircle,
        skia.Paint(
            AntiAlias=True,
            Style=skia.Paint.kStroke_Style,
            StrokeWidth=s * 0.014,
            Shader=border_shader,
        ),
    )

    return surface.makeImageSnapshot()


def main():
    img_1024 = render_logo(1024)
    out_1024 = ASSETS / "logo-1024.png"
    img_1024.save(str(out_1024), skia.kPNG)

    pil_1024 = Image.open(out_1024).convert("RGBA")

    # 256x256 web/UI logo
    pil_256 = pil_1024.resize((256, 256), Image.Resampling.LANCZOS)
    pil_256.save(ASSETS / "logo.png", format="PNG", optimize=True)

    # Multi-size Windows ICO
    pil_1024.save(
        ASSETS / "icon.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    # 64x64 raw RGBA bytes for Rust window & tray icon
    pil_64 = pil_1024.resize((64, 64), Image.Resampling.LANCZOS)
    (ASSETS / "icon_64.rgba").write_bytes(pil_64.tobytes())

    print("Generated:")
    for p in [out_1024, ASSETS / "logo.png", ASSETS / "icon.ico", ASSETS / "icon_64.rgba"]:
        print(f"  {p.name}: {p.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
