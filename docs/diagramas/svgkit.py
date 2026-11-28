"""Mini-librería para dibujar diagramas SVG con posiciones fijas e íconos de AWS.

Se usa en lugar de Mermaid porque el reto pide diagramas que se lean de izquierda a
derecha y de arriba hacia abajo: con posiciones fijas el orden de lectura no depende
de un algoritmo de acomodo automático.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from html import escape
from pathlib import Path

ICONS = Path(__file__).resolve().parent / "icons"
FONT = "Segoe UI, Helvetica, Arial, sans-serif"

# Convención de colores (igual en los cuatro diagramas).
KINDS = {
    "auto": ("#E8F5E9", "#2E7D32"),  # automático
    "ai": ("#FFF8E1", "#B8860B"),  # IA: sugiere, nunca decide
    "human": ("#FDECEA", "#B71C1C"),  # decisión humana
    "evidence": ("#ECEFF1", "#546E7A"),  # evidencia / registro
    "neutral": ("#FFFFFF", "#90A4AE"),
}


def _icon_data(name: str) -> str:
    raw = (ICONS / f"{name}.png").read_bytes()
    return "data:image/png;base64," + base64.b64encode(raw).decode("ascii")


@dataclass
class Box:
    x: float
    y: float
    w: float
    h: float
    bottom: float | None = None  # para servicios: el ancla inferior va debajo de la etiqueta

    def anchor(self, side: str) -> tuple[float, float]:
        """Lado 'l', 'r', 't' o 'b'; con '@f' se ubica en la fracción f del lado (p. ej. 'b@0.3')."""
        name, _, frac = side.partition("@")
        f = float(frac) if frac else 0.5
        bottom = self.bottom if self.bottom is not None else self.y + self.h
        return {
            "l": (self.x, self.y + self.h * f),
            "r": (self.x + self.w, self.y + self.h * f),
            "t": (self.x + self.w * f, self.y),
            "b": (self.x + self.w * f, bottom),
        }[name]


@dataclass
class Diagram:
    width: int
    height: int
    title: str
    subtitle: str = ""
    parts: list[str] = field(default_factory=list)
    nodes: dict[str, Box] = field(default_factory=dict)
    overlay: list[str] = field(default_factory=list)  # flechas y etiquetas encima de todo

    # --- primitivas ---------------------------------------------------------

    def _text(self, x, y, lines, size=13, weight="normal", anchor="middle", color="#1B1B1B"):
        if isinstance(lines, str):
            lines = lines.split("\n")
        total = (len(lines) - 1) * size * 1.25
        out = [
            f'<text x="{x}" y="{y - total / 2}" font-family="{FONT}" font-size="{size}" '
            f'font-weight="{weight}" text-anchor="{anchor}" fill="{color}" dominant-baseline="middle">'
        ]
        for i, line in enumerate(lines):
            dy = 0 if i == 0 else size * 1.25
            out.append(f'<tspan x="{x}" dy="{dy}">{escape(line)}</tspan>')
        out.append("</text>")
        return "".join(out)

    def text(self, x, y, lines, **kw):
        self.parts.append(self._text(x, y, lines, **kw))

    # --- contenedores -------------------------------------------------------

    def band(self, y, h, number, title, note=""):
        """Franja horizontal de una etapa: se lee de izquierda a derecha."""
        self.parts.append(
            f'<rect x="20" y="{y}" width="{self.width - 40}" height="{h}" rx="12" '
            f'fill="#FAFBFC" stroke="#D0D7DE"/>'
        )
        self.parts.append(
            f'<rect x="20" y="{y}" width="150" height="{h}" rx="12" fill="#232F3E"/>'
            f'<rect x="150" y="{y}" width="20" height="{h}" fill="#232F3E"/>'
        )
        self.text(
            95, y + h / 2 - (10 if note else 0), f"{number}\n{title}", size=15, weight="bold", color="#FFFFFF"
        )
        if note:
            self.text(95, y + h / 2 + 30, note, size=11, color="#C9D1D9")

    def group(self, x, y, w, h, label, color="#147EBA", dashed=True, icon=None):
        dash = ' stroke-dasharray="6 4"' if dashed else ""
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="none" stroke="{color}" '
            f'stroke-width="1.6"{dash}/>'
        )
        lx = x + 10
        if icon:
            self.parts.append(
                f'<image href="{_icon_data(icon)}" x="{x + 8}" y="{y + 6}" width="22" height="22"/>'
            )
            lx = x + 36
        self.text(lx, y + 17, label, size=12, weight="bold", anchor="start", color=color)

    # --- nodos --------------------------------------------------------------

    def service(self, key, cx, y, icon, label, size=52):
        """Servicio estilo AWS: ícono y nombre debajo, sin caja."""
        self.parts.append(
            f'<image href="{_icon_data(icon)}" x="{cx - size / 2}" y="{y}" width="{size}" height="{size}"/>'
        )
        lines = label.split("\n")
        self.text(cx, y + size + 10 + (len(lines) - 1) * 8, lines, size=12)
        label_bottom = y + size + 10 + len(lines) * 15 + 2
        self.nodes[key] = Box(cx - size / 2 - 4, y - 2, size + 8, size + 4, bottom=label_bottom)

    def step(self, key, x, y, label, kind="auto", w=180, h=64, icon=None, bold_first=False):
        fill, stroke = KINDS[kind]
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
        )
        tx, anchor = x + w / 2, "middle"
        if icon:
            isz = min(36, h - 16)
            self.parts.append(
                f'<image href="{_icon_data(icon)}" x="{x + 10}" y="{y + (h - isz) / 2}" width="{isz}" height="{isz}"/>'
            )
            tx = x + 10 + isz + (w - 10 - isz) / 2
        lines = label.split("\n")
        if bold_first and len(lines) > 1:
            first = self._text(
                tx, y + h / 2 - (len(lines) - 1) * 8, [lines[0]], size=13, weight="bold", anchor=anchor
            )
            rest = self._text(tx, y + h / 2 + 9, lines[1:], size=12, anchor=anchor)
            self.parts.append(first + rest)
        else:
            self.text(tx, y + h / 2, lines, size=12.5, anchor=anchor)
        self.nodes[key] = Box(x, y, w, h)

    def decision(self, key, cx, cy, label, w=170, h=84):
        fill, stroke = "#FFFFFF", "#455A64"
        pts = f"{cx},{cy - h / 2} {cx + w / 2},{cy} {cx},{cy + h / 2} {cx - w / 2},{cy}"
        self.parts.append(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        self.text(cx, cy, label, size=11.5)
        self.nodes[key] = Box(cx - w / 2, cy - h / 2, w, h)

    def note(self, x, y, w, lines, color="#546E7A"):
        self.text(x + w / 2, y, lines, size=11, color=color)

    # --- conectores ---------------------------------------------------------

    def arrow(self, a, b, sa="r", sb="l", label=None, dashed=False, color="#37474F", route=None, lpos=0.5):
        """Flecha ortogonal. route: 'h' (horizontal primero), 'v' (vertical primero) o lista de puntos."""
        x1, y1 = self.nodes[a].anchor(sa)
        x2, y2 = self.nodes[b].anchor(sb)
        sa0, sb0 = sa[0], sb[0]
        if isinstance(route, list):
            raw = [(x1, y1), *route, (x2, y2)]
            pts = [raw[0]]
            for i, (qx, qy) in enumerate(raw[1:], start=1):
                px, py = pts[-1]
                if px != qx and py != qy:  # nunca diagonales: se inserta un codo
                    last = i == len(raw) - 1
                    if last:
                        pts.append((qx, py) if sb0 in "tb" else (px, qy))
                    elif len(pts) == 1:
                        pts.append((px, qy) if sa0 in "tb" else (qx, py))
                    else:
                        pts.append((qx, py))
                pts.append((qx, qy))
        elif x1 == x2 or y1 == y2:
            pts = [(x1, y1), (x2, y2)]
        elif route == "v" or (route is None and sa0 in "tb"):
            my = (y1 + y2) / 2
            pts = [(x1, y1), (x1, my), (x2, my), (x2, y2)] if sb0 in "tb" else [(x1, y1), (x1, y2), (x2, y2)]
        else:
            mx = (x1 + x2) / 2
            pts = [(x1, y1), (mx, y1), (mx, y2), (x2, y2)] if sb0 in "lr" else [(x1, y1), (x2, y1), (x2, y2)]
        d = "M " + " L ".join(f"{px:.1f} {py:.1f}" for px, py in pts)
        dash = ' stroke-dasharray="6 4"' if dashed else ""
        self.overlay.append(
            f'<path d="{d}" fill="none" stroke="{color}" stroke-width="1.6"{dash} marker-end="url(#arrow)"/>'
        )
        if label:
            # Etiqueta sobre el tramo más largo, con fondo blanco.
            segs = list(zip(pts, pts[1:], strict=False))
            (sx, sy), (ex, ey) = max(segs, key=lambda s: abs(s[1][0] - s[0][0]) + abs(s[1][1] - s[0][1]))
            lx, ly = sx + (ex - sx) * lpos, sy + (ey - sy) * lpos
            wpx = 7 * max(len(s) for s in label.split("\n")) + 10
            hpx = 16 * len(label.split("\n")) + 2
            self.overlay.append(
                f'<rect x="{lx - wpx / 2}" y="{ly - hpx / 2}" width="{wpx}" height="{hpx}" rx="4" '
                f'fill="#FFFFFF" stroke="#CFD8DC"/>'
            )
            self.overlay.append(self._text(lx, ly, label, size=11, color="#263238"))

    # --- salida -------------------------------------------------------------

    def legend(self, x, y):
        items = [
            ("auto", "Automático"),
            ("ai", "IA: sugiere, nunca decide"),
            ("human", "Decisión humana"),
            ("evidence", "Evidencia"),
        ]
        for i, (kind, label) in enumerate(items):
            fill, stroke = KINDS[kind]
            ix = x + i * 210
            self.parts.append(
                f'<rect x="{ix}" y="{y}" width="22" height="16" rx="4" fill="{fill}" stroke="{stroke}"/>'
            )
            self.text(ix + 30, y + 8, label, size=12, anchor="start")

    def render(self) -> str:
        head = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" '
            f'viewBox="0 0 {self.width} {self.height}">'
            '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
            'orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#37474F"/></marker></defs>'
            f'<rect width="{self.width}" height="{self.height}" fill="#FFFFFF"/>'
        )
        title = self._text(30, 34, self.title, size=22, weight="bold", anchor="start", color="#232F3E")
        sub = (
            self._text(30, 62, self.subtitle, size=13, anchor="start", color="#57606A")
            if self.subtitle
            else ""
        )
        return head + title + sub + "".join(self.parts) + "".join(self.overlay) + "</svg>"

    def save(self, path: Path) -> None:
        path.write_text(self.render(), encoding="utf-8")
