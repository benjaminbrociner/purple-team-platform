#!/usr/bin/env python3
"""Builds docs/hud.css: the utility classes the HUD pages use, as a static stylesheet.

    .venv/bin/python scripts/build_hud_css.py           # rewrite docs/hud.css
    .venv/bin/python scripts/build_hud_css.py --check   # exit 1 if docs/hud.css is stale

The pages are written with Tailwind CSS v3 class names. Instead of loading Tailwind's
runtime from a CDN (third-party JavaScript on the page that controls the attack engine),
this script scans docs/*.html the way Tailwind does (every token is a candidate class),
and emits CSS for the subset of Tailwind utilities the HUD uses, with Tailwind's default
theme values and rule order. Unknown tokens are ignored. Run it after adding classes to a page;
tests/test_hud_assets.py fails if the stylesheet is out of date.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
OUT = DOCS / "hud.css"

# ---------------------------------------------------------------------------------- theme
PALETTE = {
    "slate": "f8fafc f1f5f9 e2e8f0 cbd5e1 94a3b8 64748b 475569 334155 1e293b 0f172a 020617",
    "gray": "f9fafb f3f4f6 e5e7eb d1d5db 9ca3af 6b7280 4b5563 374151 1f2937 111827 030712",
    "red": "fef2f2 fee2e2 fecaca fca5a5 f87171 ef4444 dc2626 b91c1c 991b1b 7f1d1d 450a0a",
    "orange": "fff7ed ffedd5 fed7aa fdba74 fb923c f97316 ea580c c2410c 9a3412 7c2d12 431407",
    "amber": "fffbeb fef3c7 fde68a fcd34d fbbf24 f59e0b d97706 b45309 92400e 78350f 451a03",
    "yellow": "fefce8 fef9c3 fef08a fde047 facc15 eab308 ca8a04 a16207 854d0e 713f12 422006",
    "green": "f0fdf4 dcfce7 bbf7d0 86efac 4ade80 22c55e 16a34a 15803d 166534 14532d 052e16",
    "emerald": "ecfdf5 d1fae5 a7f3d0 6ee7b7 34d399 10b981 059669 047857 065f46 064e3b 022c22",
    "teal": "f0fdfa ccfbf1 99f6e4 5eead4 2dd4bf 14b8a6 0d9488 0f766e 115e59 134e4a 042f2e",
    "cyan": "ecfeff cffafe a5f3fc 67e8f9 22d3ee 06b6d4 0891b2 0e7490 155e75 164e63 083344",
    "sky": "f0f9ff e0f2fe bae6fd 7dd3fc 38bdf8 0ea5e9 0284c7 0369a1 075985 0c4a6e 082f49",
    "blue": "eff6ff dbeafe bfdbfe 93c5fd 60a5fa 3b82f6 2563eb 1d4ed8 1e40af 1e3a8a 172554",
    "indigo": "eef2ff e0e7ff c7d2fe a5b4fc 818cf8 6366f1 4f46e5 4338ca 3730a3 312e81 1e1b4b",
    "violet": "f5f3ff ede9fe ddd6fe c4b5fd a78bfa 8b5cf6 7c3aed 6d28d9 5b21b6 4c1d95 2e1065",
    "purple": "faf5ff f3e8ff e9d5ff d8b4fe c084fc a855f7 9333ea 7e22ce 6b21a8 581c87 3b0764",
    "fuchsia": "fdf4ff fae8ff f5d0fe f0abfc e879f9 d946ef c026d3 a21caf 86198f 701a75 4a044e",
    "pink": "fdf2f8 fce7f3 fbcfe8 f9a8d4 f472b6 ec4899 db2777 be185d 9d174d 831843 500724",
    "rose": "fff1f2 ffe4e6 fecdd3 fda4af fb7185 f43f5e e11d48 be123c 9f1239 881337 4c0519",
}
SHADES = ["50", "100", "200", "300", "400", "500", "600", "700", "800", "900", "950"]
COLORS = {"white": "ffffff", "black": "000000"}
for _name, _hexes in PALETTE.items():
    for _shade, _hex in zip(SHADES, _hexes.split()):
        COLORS[f"{_name}-{_shade}"] = _hex

SPACING = {"0": "0px", "px": "1px", "0.5": "0.125rem", "1": "0.25rem", "1.5": "0.375rem", "2": "0.5rem",
           "2.5": "0.625rem", "3": "0.75rem", "3.5": "0.875rem", "4": "1rem", "5": "1.25rem", "6": "1.5rem",
           "7": "1.75rem", "8": "2rem", "9": "2.25rem", "10": "2.5rem", "11": "2.75rem", "12": "3rem",
           "14": "3.5rem", "16": "4rem", "20": "5rem", "24": "6rem", "28": "7rem", "32": "8rem", "36": "9rem",
           "40": "10rem", "44": "11rem", "48": "12rem", "52": "13rem", "56": "14rem", "60": "15rem",
           "64": "16rem", "72": "18rem", "80": "20rem", "96": "24rem"}
FRACTIONS = {"1/2": "50%", "1/3": "33.333333%", "2/3": "66.666667%", "1/4": "25%", "3/4": "75%", "full": "100%"}
FONT_SIZES = {"xs": ("0.75rem", "1rem"), "sm": ("0.875rem", "1.25rem"), "base": ("1rem", "1.5rem"),
              "lg": ("1.125rem", "1.75rem"), "xl": ("1.25rem", "1.75rem"), "2xl": ("1.5rem", "2rem"),
              "3xl": ("1.875rem", "2.25rem"), "4xl": ("2.25rem", "2.5rem")}
FONT_WEIGHTS = {"thin": "100", "light": "300", "normal": "400", "medium": "500", "semibold": "600",
                "bold": "700", "extrabold": "800", "black": "900"}
SANS = ('ui-sans-serif, system-ui, sans-serif, "Apple Color Emoji", "Segoe UI Emoji", "Segoe UI Symbol", '
        '"Noto Color Emoji"')
MONO = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace'
LEADING = {"none": "1", "tight": "1.25", "snug": "1.375", "normal": "1.5", "relaxed": "1.625", "loose": "2"}
TRACKING = {"tighter": "-0.05em", "tight": "-0.025em", "normal": "0em", "wide": "0.025em",
            "wider": "0.05em", "widest": "0.1em"}
RADIUS = {"none": "0px", "sm": "0.125rem", "": "0.25rem", "md": "0.375rem", "lg": "0.5rem", "xl": "0.75rem",
          "2xl": "1rem", "3xl": "1.5rem", "full": "9999px"}
SHADOWS = {"sm": "0 1px 2px 0 rgb(0 0 0 / 0.05)",
           "": "0 1px 3px 0 rgb(0 0 0 / 0.1), 0 1px 2px -1px rgb(0 0 0 / 0.1)",
           "md": "0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1)",
           "lg": "0 10px 15px -3px rgb(0 0 0 / 0.1), 0 4px 6px -4px rgb(0 0 0 / 0.1)",
           "xl": "0 20px 25px -5px rgb(0 0 0 / 0.1), 0 8px 10px -6px rgb(0 0 0 / 0.1)",
           "2xl": "0 25px 50px -12px rgb(0 0 0 / 0.25)",
           "inner": "inset 0 2px 4px 0 rgb(0 0 0 / 0.05)", "none": "0 0 #0000"}
MAX_W = {"xs": "20rem", "sm": "24rem", "md": "28rem", "lg": "32rem", "xl": "36rem", "2xl": "42rem",
         "3xl": "48rem", "4xl": "56rem", "5xl": "64rem", "6xl": "72rem", "7xl": "80rem", "full": "100%",
         "none": "none", "prose": "65ch"}
SCREENS = {"sm": "640px", "md": "768px", "lg": "1024px", "xl": "1280px"}

# Utility groups in Tailwind's order: later groups win over earlier ones on the same element.
GROUPS = """sr pointer-events visibility position inset z order col float margin line-clamp display
size flex shrink grow transform animation cursor select list grid-cols flex-direction flex-wrap
items justify gap space divide self overflow truncate whitespace break rounded border-width
border-style border-color divide-color bg padding text-align vertical-align font-family font-size
font-weight text-transform font-style leading tracking text-color decoration accent opacity shadow
outline ring ring-color transition""".split()
G = {name: i for i, name in enumerate(GROUPS)}
SIDE_ORDER = {"": 0, "x": 1, "y": 2, "t": 3, "r": 4, "b": 5, "l": 6}

# ---------------------------------------------------------------------------------- values


def arbitrary(v):
    if v.startswith("[") and v.endswith("]"):
        return v[1:-1].replace("_", " ")
    return None


def color(v):
    """'slate-500', 'white/70', 'transparent' -> CSS color, or None."""
    if v == "transparent":
        return "transparent"
    if v == "current":
        return "currentColor"
    name, _, alpha = v.partition("/")
    hexv = COLORS.get(name)
    if not hexv:
        return None
    r, g, b = (int(hexv[i:i + 2], 16) for i in (0, 2, 4))
    if alpha:
        if not alpha.isdigit():
            return None
        return f"rgb({r} {g} {b} / {int(alpha) / 100:g})"
    return f"rgb({r} {g} {b})"


def spacing(v, fractions=False, negative=False):
    val = arbitrary(v) or SPACING.get(v) or (FRACTIONS.get(v) if fractions else None)
    if val is None:
        if v == "auto":
            return "auto"
        return None
    if negative:
        return f"calc({val} * -1)" if val not in ("0px", "auto") else val
    return val


# ---------------------------------------------------------------------------------- utilities

def utility(name):
    """Tailwind class name (no variant) -> (group, suborder, declarations) or None."""
    neg = name.startswith("-")
    base = name[1:] if neg else name

    static = {
        "sr-only": ("sr", "position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;"
                          "clip:rect(0,0,0,0);white-space:nowrap;border-width:0"),
        "pointer-events-none": ("pointer-events", "pointer-events:none"),
        "visible": ("visibility", "visibility:visible"), "invisible": ("visibility", "visibility:hidden"),
        "static": ("position", "position:static"), "fixed": ("position", "position:fixed"),
        "absolute": ("position", "position:absolute"), "relative": ("position", "position:relative"),
        "sticky": ("position", "position:sticky"),
        "block": ("display", "display:block"), "inline-block": ("display", "display:inline-block"),
        "inline": ("display", "display:inline"), "flex": ("display", "display:flex"),
        "inline-flex": ("display", "display:inline-flex"), "grid": ("display", "display:grid"),
        "table": ("display", "display:table"), "hidden": ("display", "display:none"),
        "contents": ("display", "display:contents"),
        "flex-1": ("flex", "flex:1 1 0%"), "flex-auto": ("flex", "flex:1 1 auto"), "flex-none": ("flex", "flex:none"),
        "shrink": ("shrink", "flex-shrink:1"), "shrink-0": ("shrink", "flex-shrink:0"),
        "grow": ("grow", "flex-grow:1"), "grow-0": ("grow", "flex-grow:0"),
        "transform": ("transform", "transform:translate(var(--tw-translate-x),var(--tw-translate-y)) "
                                   "rotate(var(--tw-rotate)) scale(var(--tw-scale-x),var(--tw-scale-y))"),
        "animate-spin": ("animation", "animation:spin 1s linear infinite"),
        "animate-pulse": ("animation", "animation:pulse 2s cubic-bezier(0.4,0,0.6,1) infinite"),
        "animate-none": ("animation", "animation:none"),
        "cursor-pointer": ("cursor", "cursor:pointer"), "cursor-not-allowed": ("cursor", "cursor:not-allowed"),
        "cursor-default": ("cursor", "cursor:default"),
        "select-none": ("select", "user-select:none"), "select-all": ("select", "user-select:all"),
        "list-inside": ("list", "list-style-position:inside"), "list-decimal": ("list", "list-style-type:decimal"),
        "list-disc": ("list", "list-style-type:disc"), "list-none": ("list", "list-style-type:none"),
        "flex-row": ("flex-direction", "flex-direction:row"), "flex-col": ("flex-direction", "flex-direction:column"),
        "flex-wrap": ("flex-wrap", "flex-wrap:wrap"), "flex-nowrap": ("flex-wrap", "flex-wrap:nowrap"),
        "items-start": ("items", "align-items:flex-start"), "items-end": ("items", "align-items:flex-end"),
        "items-center": ("items", "align-items:center"), "items-baseline": ("items", "align-items:baseline"),
        "items-stretch": ("items", "align-items:stretch"),
        "justify-start": ("justify", "justify-content:flex-start"), "justify-end": ("justify", "justify-content:flex-end"),
        "justify-center": ("justify", "justify-content:center"),
        "justify-between": ("justify", "justify-content:space-between"),
        "self-auto": ("self", "align-self:auto"), "self-start": ("self", "align-self:flex-start"),
        "self-end": ("self", "align-self:flex-end"), "self-center": ("self", "align-self:center"),
        "overflow-auto": ("overflow", "overflow:auto"), "overflow-hidden": ("overflow", "overflow:hidden"),
        "overflow-x-auto": ("overflow", "overflow-x:auto"), "overflow-y-auto": ("overflow", "overflow-y:auto"),
        "overflow-visible": ("overflow", "overflow:visible"),
        "truncate": ("truncate", "overflow:hidden;text-overflow:ellipsis;white-space:nowrap"),
        "whitespace-nowrap": ("whitespace", "white-space:nowrap"), "whitespace-normal": ("whitespace", "white-space:normal"),
        "whitespace-pre": ("whitespace", "white-space:pre"), "whitespace-pre-wrap": ("whitespace", "white-space:pre-wrap"),
        "whitespace-pre-line": ("whitespace", "white-space:pre-line"),
        "break-all": ("break", "word-break:break-all"), "break-words": ("break", "overflow-wrap:break-word"),
        "border-solid": ("border-style", "border-style:solid"), "border-dashed": ("border-style", "border-style:dashed"),
        "border-dotted": ("border-style", "border-style:dotted"), "border-none": ("border-style", "border-style:none"),
        "text-left": ("text-align", "text-align:left"), "text-center": ("text-align", "text-align:center"),
        "text-right": ("text-align", "text-align:right"),
        "align-top": ("vertical-align", "vertical-align:top"), "align-middle": ("vertical-align", "vertical-align:middle"),
        "align-bottom": ("vertical-align", "vertical-align:bottom"),
        "font-sans": ("font-family", f"font-family:{SANS}"), "font-mono": ("font-family", f"font-family:{MONO}"),
        "uppercase": ("text-transform", "text-transform:uppercase"),
        "lowercase": ("text-transform", "text-transform:lowercase"),
        "capitalize": ("text-transform", "text-transform:capitalize"),
        "italic": ("font-style", "font-style:italic"), "not-italic": ("font-style", "font-style:normal"),
        "underline": ("decoration", "text-decoration-line:underline"),
        "no-underline": ("decoration", "text-decoration-line:none"),
        "outline-none": ("outline", "outline:2px solid transparent;outline-offset:2px"),
        "transition": ("transition", "transition-property:color,background-color,border-color,text-decoration-color,"
                                     "fill,stroke,opacity,box-shadow,transform,filter,backdrop-filter;"
                                     "transition-timing-function:cubic-bezier(0.4,0,0.2,1);transition-duration:150ms"),
        "divide-y": ("divide", None), "divide-x": ("divide", None),
    }
    if not neg and base in static:
        group, decl = static[base]
        if base == "divide-y":
            return group, 0, "border-top-width:1px;border-bottom-width:0px", " > :not([hidden]) ~ :not([hidden])"
        if base == "divide-x":
            return group, 0, "border-left-width:1px;border-right-width:0px", " > :not([hidden]) ~ :not([hidden])"
        return group, 0, decl, ""

    m = re.fullmatch(r"(m|mx|my|mt|mr|mb|ml)-(.+)", base)
    if m:
        v = spacing(m.group(2), negative=neg)
        side = m.group(1)[1:]
        props = {"": ["margin"], "x": ["margin-left", "margin-right"], "y": ["margin-top", "margin-bottom"],
                 "t": ["margin-top"], "r": ["margin-right"], "b": ["margin-bottom"], "l": ["margin-left"]}[side]
        return v and ("margin", SIDE_ORDER[side], ";".join(f"{p}:{v}" for p in props), "")
    if neg:
        m = re.fullmatch(r"(top|right|bottom|left|inset|translate-x|translate-y)-(.+)", base)
        if not m:
            return None
    m = re.fullmatch(r"(p|px|py|pt|pr|pb|pl)-(.+)", base)
    if m:
        v = spacing(m.group(2))
        side = m.group(1)[1:]
        props = {"": ["padding"], "x": ["padding-left", "padding-right"], "y": ["padding-top", "padding-bottom"],
                 "t": ["padding-top"], "r": ["padding-right"], "b": ["padding-bottom"], "l": ["padding-left"]}[side]
        return v and v != "auto" and ("padding", SIDE_ORDER[side], ";".join(f"{p}:{v}" for p in props), "")
    m = re.fullmatch(r"(inset|top|right|bottom|left)-(.+)", base)
    if m:
        v = spacing(m.group(2), fractions=True, negative=neg)
        props = {"inset": ["inset"], "top": ["top"], "right": ["right"], "bottom": ["bottom"], "left": ["left"]}
        sub = ["inset", "top", "right", "bottom", "left"].index(m.group(1))
        return v and ("inset", sub, ";".join(f"{p}:{v}" for p in props[m.group(1)]), "")
    m = re.fullmatch(r"translate-(x|y)-(.+)", base)
    if m:
        v = spacing(m.group(2), fractions=True, negative=neg)
        tf = static["transform"][1]
        return v and ("transform", 0, f"--tw-translate-{m.group(1)}:{v};{tf}", "")
    m = re.fullmatch(r"z-(\d+|auto)", base)
    if m:
        return "z", 0, f"z-index:{m.group(1)}", ""
    m = re.fullmatch(r"order-(\d+)", base)
    if m:
        return "order", 0, f"order:{m.group(1)}", ""
    m = re.fullmatch(r"col-span-(\d+|full)", base)
    if m:
        n = m.group(1)
        return "col", 0, "grid-column:1 / -1" if n == "full" else f"grid-column:span {n} / span {n}", ""
    m = re.fullmatch(r"line-clamp-(\d+)", base)
    if m:
        return ("line-clamp", 0, "overflow:hidden;display:-webkit-box;-webkit-box-orient:vertical;"
                                 f"-webkit-line-clamp:{m.group(1)}", "")
    m = re.fullmatch(r"(h|min-h|max-h|w|min-w|max-w)-(.+)", base)
    if m:
        kind, v = m.groups()
        prop = {"h": "height", "min-h": "min-height", "max-h": "max-height",
                "w": "width", "min-w": "min-width", "max-w": "max-width"}[kind]
        extra = {"screen": "100vh" if "h" in kind else "100vw", "fit": "fit-content", "min": "min-content",
                 "max": "max-content", "auto": "auto"}
        if kind == "max-w":
            val = arbitrary(v) or MAX_W.get(v)
        elif kind in ("min-h", "min-w"):
            val = arbitrary(v) or {"0": "0px", "full": "100%"}.get(v) or extra.get(v)
        else:
            val = spacing(v, fractions=kind in ("h", "w")) or extra.get(v)
        sub = ["h", "max-h", "min-h", "w", "min-w", "max-w"].index(kind)
        return val and ("size", sub, f"{prop}:{val}", "")
    m = re.fullmatch(r"grid-cols-(.+)", base)
    if m:
        v = m.group(1)
        val = arbitrary(v) or (f"repeat({v}, minmax(0, 1fr))" if v.isdigit() else None)
        return val and ("grid-cols", 0, f"grid-template-columns:{val}", "")
    m = re.fullmatch(r"gap-(x-|y-)?(.+)", base)
    if m:
        v = spacing(m.group(2))
        prop = {None: "gap", "x-": "column-gap", "y-": "row-gap"}[m.group(1)]
        return v and v != "auto" and ("gap", 0 if prop == "gap" else 1, f"{prop}:{v}", "")
    m = re.fullmatch(r"space-(x|y)-(.+)", base)
    if m:
        v = spacing(m.group(2))
        prop = "margin-top" if m.group(1) == "y" else "margin-left"
        return v and ("space", 0, f"{prop}:{v}", " > :not([hidden]) ~ :not([hidden])")
    m = re.fullmatch(r"divide-(.+)", base)
    if m and color(m.group(1)):
        return "divide-color", 0, f"border-color:{color(m.group(1))}", " > :not([hidden]) ~ :not([hidden])"
    m = re.fullmatch(r"rounded(?:-([trbl]))?(?:-(.+))?", base)
    if m:
        side, size = m.group(1), m.group(2) or ""
        if size in "trbl" and size and not side:
            side, size = size, ""
        if size not in RADIUS:
            return None
        r = RADIUS[size]
        corners = {None: ["border-radius"],
                   "t": ["border-top-left-radius", "border-top-right-radius"],
                   "r": ["border-top-right-radius", "border-bottom-right-radius"],
                   "b": ["border-bottom-right-radius", "border-bottom-left-radius"],
                   "l": ["border-top-left-radius", "border-bottom-left-radius"]}[side]
        return "rounded", 0 if side is None else 1, ";".join(f"{c}:{r}" for c in corners), ""
    m = re.fullmatch(r"border(?:-([xytrbl]))?(?:-(\d+))?", base)
    if m:
        side, width = m.group(1) or "", m.group(2) or "1"
        props = {"": ["border-width"], "x": ["border-left-width", "border-right-width"],
                 "y": ["border-top-width", "border-bottom-width"], "t": ["border-top-width"],
                 "r": ["border-right-width"], "b": ["border-bottom-width"], "l": ["border-left-width"]}[side]
        return "border-width", SIDE_ORDER[side], ";".join(f"{p}:{width}px" for p in props), ""
    m = re.fullmatch(r"border-(?:([xytrbl])-)?(.+)", base)
    if m and color(m.group(2)):
        side = m.group(1) or ""
        props = {"": ["border-color"], "x": ["border-left-color", "border-right-color"],
                 "y": ["border-top-color", "border-bottom-color"], "t": ["border-top-color"],
                 "r": ["border-right-color"], "b": ["border-bottom-color"], "l": ["border-left-color"]}[side]
        return "border-color", SIDE_ORDER[side], ";".join(f"{p}:{color(m.group(2))}" for p in props), ""
    m = re.fullmatch(r"bg-(.+)", base)
    if m and color(m.group(1)):
        return "bg", 0, f"background-color:{color(m.group(1))}", ""
    m = re.fullmatch(r"text-(.+)", base)
    if m:
        v = m.group(1)
        if v in FONT_SIZES:
            size, lh = FONT_SIZES[v]
            return "font-size", 0, f"font-size:{size};line-height:{lh}", ""
        if arbitrary(v) and re.fullmatch(r"[\d.]+(px|rem|em)", arbitrary(v)):
            return "font-size", 0, f"font-size:{arbitrary(v)}", ""
        if color(v):
            return "text-color", 0, f"color:{color(v)}", ""
        return None
    m = re.fullmatch(r"font-(.+)", base)
    if m and m.group(1) in FONT_WEIGHTS:
        return "font-weight", 0, f"font-weight:{FONT_WEIGHTS[m.group(1)]}", ""
    m = re.fullmatch(r"leading-(.+)", base)
    if m and m.group(1) in LEADING:
        return "leading", 0, f"line-height:{LEADING[m.group(1)]}", ""
    m = re.fullmatch(r"tracking-(.+)", base)
    if m and m.group(1) in TRACKING:
        return "tracking", 0, f"letter-spacing:{TRACKING[m.group(1)]}", ""
    m = re.fullmatch(r"accent-(.+)", base)
    if m and color(m.group(1)):
        return "accent", 0, f"accent-color:{color(m.group(1))}", ""
    m = re.fullmatch(r"opacity-(\d+)", base)
    if m:
        return "opacity", 0, f"opacity:{int(m.group(1)) / 100:g}", ""
    m = re.fullmatch(r"shadow(?:-(.+))?", base)
    if m and (m.group(1) or "") in SHADOWS:
        s = SHADOWS[m.group(1) or ""]
        return ("shadow", 0, f"--tw-shadow:{s};box-shadow:var(--tw-ring-offset-shadow,0 0 #0000),"
                             "var(--tw-ring-shadow,0 0 #0000),var(--tw-shadow)", "")
    m = re.fullmatch(r"ring(?:-(\d+))?", base)
    if m:
        w = m.group(1) or "3"
        return ("ring", 0, "--tw-ring-offset-shadow:0 0 0 var(--tw-ring-offset-width) var(--tw-ring-offset-color);"
                           f"--tw-ring-shadow:0 0 0 calc({w}px + var(--tw-ring-offset-width)) var(--tw-ring-color);"
                           "box-shadow:var(--tw-ring-offset-shadow),var(--tw-ring-shadow),var(--tw-shadow,0 0 #0000)", "")
    m = re.fullmatch(r"ring-(.+)", base)
    if m and color(m.group(1)):
        return "ring-color", 0, f"--tw-ring-color:{color(m.group(1))}", ""
    return None


# ---------------------------------------------------------------------------------- variants

PSEUDO = {"hover": ":hover", "focus": ":focus", "active": ":active", "disabled": ":disabled",
          "checked": ":checked", "first": ":first-child", "last": ":last-child"}


def css_escape(cls):
    return re.sub(r"([^A-Za-z0-9_-])", r"\\\1", cls)


def compile_class(cls):
    """-> (sort_key, css_rule) or None."""
    *variants, name = cls.split(":")
    if any(v not in PSEUDO and v not in SCREENS and v not in ("peer-checked", "group-hover") for v in variants):
        return None
    if len([v for v in variants if v in SCREENS]) > 1:
        return None
    u = utility(name)
    if not u:
        return None
    group, sub, decl, child = u
    sel = "." + css_escape(cls)
    for v in variants:
        if v in PSEUDO:
            sel += PSEUDO[v]
    if "peer-checked" in variants:
        sel = ".peer:checked ~ " + sel
    if "group-hover" in variants:
        sel = ".group:hover " + sel
    rule = f"{sel}{child}{{{decl}}}"
    screen = next((v for v in variants if v in SCREENS), None)
    variant_rank = 0 if not [v for v in variants if v not in SCREENS] else 1
    screen_rank = list(SCREENS).index(screen) + 1 if screen else 0
    if screen:
        rule = f"@media (min-width:{SCREENS[screen]}){{{rule}}}"
    return (screen_rank, variant_rank, G[group], sub, cls), rule


PREFLIGHT = f"""/* Generated by scripts/build_hud_css.py from the classes used in docs/*.html. Do not edit. */
/* Base styles: Tailwind CSS v3 preflight (MIT License, Copyright (c) Tailwind Labs, Inc.) */
*,::before,::after{{box-sizing:border-box;border-width:0;border-style:solid;border-color:#e5e7eb;
--tw-translate-x:0;--tw-translate-y:0;--tw-rotate:0;--tw-scale-x:1;--tw-scale-y:1;
--tw-ring-offset-width:0px;--tw-ring-offset-color:#fff;--tw-ring-color:rgb(59 130 246 / 0.5);
--tw-ring-offset-shadow:0 0 #0000;--tw-ring-shadow:0 0 #0000;--tw-shadow:0 0 #0000}}
::before,::after{{--tw-content:''}}
html,:host{{line-height:1.5;-webkit-text-size-adjust:100%;tab-size:4;font-family:{SANS};-webkit-tap-highlight-color:transparent}}
body{{margin:0;line-height:inherit}}
hr{{height:0;color:inherit;border-top-width:1px}}
abbr:where([title]){{text-decoration:underline dotted}}
h1,h2,h3,h4,h5,h6{{font-size:inherit;font-weight:inherit}}
a{{color:inherit;text-decoration:inherit}}
b,strong{{font-weight:bolder}}
code,kbd,samp,pre{{font-family:{MONO};font-size:1em}}
small{{font-size:80%}}
sub,sup{{font-size:75%;line-height:0;position:relative;vertical-align:baseline}}
sub{{bottom:-0.25em}}
sup{{top:-0.5em}}
table{{text-indent:0;border-color:inherit;border-collapse:collapse}}
button,input,optgroup,select,textarea{{font-family:inherit;font-size:100%;font-weight:inherit;line-height:inherit;letter-spacing:inherit;color:inherit;margin:0;padding:0}}
button,select{{text-transform:none}}
button,input:where([type='button']),input:where([type='reset']),input:where([type='submit']){{-webkit-appearance:button;background-color:transparent;background-image:none}}
:-moz-focusring{{outline:auto}}
progress{{vertical-align:baseline}}
summary{{display:list-item}}
blockquote,dl,dd,h1,h2,h3,h4,h5,h6,hr,figure,p,pre{{margin:0}}
fieldset{{margin:0;padding:0}}
legend{{padding:0}}
ol,ul,menu{{list-style:none;margin:0;padding:0}}
dialog{{padding:0}}
textarea{{resize:vertical}}
input::placeholder,textarea::placeholder{{opacity:1;color:#9ca3af}}
button,[role="button"]{{cursor:pointer}}
:disabled{{cursor:default}}
img,svg,video,canvas,audio,iframe,embed,object{{display:block;vertical-align:middle}}
img,video{{max-width:100%;height:auto}}
[hidden]:where(:not([hidden="until-found"])){{display:none}}
@keyframes spin{{to{{transform:rotate(360deg)}}}}
@keyframes pulse{{50%{{opacity:.5}}}}
/* Utilities */
"""


def candidates(html: str):
    return set(re.findall(r"[^\s\"'`<>=;{}\\]+", html))


def build() -> str:
    tokens = set()
    for page in sorted(DOCS.glob("*.html")):
        tokens |= candidates(page.read_text())
    rules = sorted(r for r in (compile_class(t) for t in tokens) if r)
    return PREFLIGHT + "\n".join(rule for _, rule in rules) + "\n"


if __name__ == "__main__":
    css = build()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != css:
            sys.exit("docs/hud.css is out of date: run .venv/bin/python scripts/build_hud_css.py")
        print("docs/hud.css is up to date")
    else:
        OUT.write_text(css)
        print(f"wrote {OUT.relative_to(ROOT)} ({css.count(chr(10))} lines)")
