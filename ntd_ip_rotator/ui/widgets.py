"""Custom-drawn GTK widgets for NTD IP Rotator."""

from __future__ import annotations

import math

import cairo
import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk, Pango, PangoCairo  # noqa: E402

from .style import animations_enabled  # noqa: E402

TAU = math.pi * 2.0


class CountdownRing(Gtk.DrawingArea):
    """Circular countdown / bootstrap progress / activity ring drawn with Cairo.

    Modes:
      idle      dim track with a dash in the middle
      countdown remaining fraction with a violet→emerald arc
      progress  bootstrap progress fraction (violet→emerald)
      spin      rotating arc while a new circuit is being verified
      error     muted rose indicator for a lost connection
    """

    def __init__(self, size: int = 152) -> None:
        super().__init__()
        self._size = size
        self.set_content_width(size)
        self.set_content_height(size)
        self.set_halign(Gtk.Align.CENTER)
        self.set_valign(Gtk.Align.CENTER)
        self.set_hexpand(False)
        self.set_vexpand(False)
        self.set_draw_func(self._draw)

        self._mode = "idle"
        self._fraction = 0.0
        self._title = "--"
        self._subtitle = ""
        self._tone = "idle"
        self._angle = 0.0
        self._timer_id: int | None = None
        self._last_key: tuple | None = None

        self.connect("map", self._on_map_state)
        self.connect("unmap", self._on_map_state)
        self.connect("realize", self._on_map_state)

    # ------------------------------------------------------------------ state
    def set_ring(
        self,
        mode: str,
        fraction: float = 0.0,
        title: str = "--",
        subtitle: str = "",
        tone: str = "idle",
    ) -> None:
        try:
            frac = max(0.0, min(1.0, float(fraction)))
        except (TypeError, ValueError):
            frac = 0.0
        key = (mode, round(frac, 4), str(title), str(subtitle), tone)
        if key == self._last_key:
            return
        mode_changed = mode != self._mode
        self._last_key = key
        self._mode = mode
        self._fraction = frac
        self._title = str(title)
        self._subtitle = str(subtitle)
        self._tone = tone
        if mode_changed:
            self._angle = 0.0
            self._sync_timer()
        self.queue_draw()

    def set_size(self, size: int) -> None:
        """Resize the drawing area (used when the window switches to narrow)."""
        if size == self._size:
            return
        self._size = size
        self.set_content_width(size)
        self.set_content_height(size)
        self.queue_draw()

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def title(self) -> str:
        return self._title

    # ------------------------------------------------------------------ timer
    def _on_map_state(self, *_args) -> None:
        self._sync_timer()
        self.queue_draw()

    def _sync_timer(self) -> None:
        should_run = (
            self._mode == "spin" and self.get_mapped() and animations_enabled()
        )
        if should_run and self._timer_id is None:
            self._timer_id = GLib.timeout_add(50, self._tick)
        elif not should_run and self._timer_id is not None:
            GLib.source_remove(self._timer_id)
            self._timer_id = None

    def _tick(self) -> bool:
        if self._mode != "spin" or not self.get_mapped():
            self._timer_id = None
            return False
        self._angle = (self._angle + 0.13) % TAU
        self.queue_draw()
        return True

    def _stop_timer(self) -> None:
        if self._timer_id is not None:
            GLib.source_remove(self._timer_id)
            self._timer_id = None

    # ------------------------------------------------------------------ drawing
    def _colors(self) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
        if self._mode == "error":
            return (0.984, 0.443, 0.522), (0.957, 0.247, 0.369)
        if self._mode == "idle":
            return (0.545, 0.518, 0.690), (0.545, 0.518, 0.690)
        if self._tone == "warn":
            return (0.984, 0.749, 0.141), (0.961, 0.620, 0.043)
        if self._tone == "starting":
            return (0.655, 0.545, 0.980), (0.204, 0.827, 0.600)
        if self._mode == "spin":
            return (0.655, 0.545, 0.980), (0.357, 0.788, 0.988)
        return (0.545, 0.361, 0.965), (0.204, 0.827, 0.600)

    def _draw(self, _area, cr: cairo.Context, width: int, height: int) -> None:
        cx = width / 2.0
        cy = height / 2.0
        radius = min(width, height) / 2.0 - 13.0
        if radius <= 4:
            return

        col_a, col_b = self._colors()
        dim = self._mode == "idle"

        # Soft tinted centre disc.
        disc = cairo.RadialGradient(cx, cy - radius * 0.15, radius * 0.12, cx, cy, radius * 0.95)
        alpha = 0.05 if dim else 0.14
        disc.add_color_stop_rgba(0.0, col_a[0], col_a[1], col_a[2], alpha)
        disc.add_color_stop_rgba(0.75, col_b[0], col_b[1], col_b[2], alpha * 0.35)
        disc.add_color_stop_rgba(1.0, col_b[0], col_b[1], col_b[2], 0.0)
        cr.set_source(disc)
        cr.arc(cx, cy, radius * 0.98, 0, TAU)
        cr.fill()

        # Track.
        cr.set_line_width(8.5)
        cr.set_line_cap(cairo.LINE_CAP_ROUND)
        cr.set_source_rgba(1, 1, 1, 0.075)
        cr.arc(cx, cy, radius, 0, TAU)
        cr.stroke()

        # Small tick marks for a subtle instrument look.
        cr.set_line_width(1.2)
        cr.set_source_rgba(1, 1, 1, 0.14)
        for i in range(24):
            a = (i / 24.0) * TAU
            r0 = radius - 12.0
            r1 = r0 - (3.0 if i % 6 else 5.0)
            cr.move_to(cx + math.cos(a) * r0, cy + math.sin(a) * r0)
            cr.line_to(cx + math.cos(a) * r1, cy + math.sin(a) * r1)
        cr.stroke()

        start = -math.pi / 2.0
        sweep = 0.0
        arc_alpha = 1.0
        if self._mode in ("countdown", "progress"):
            sweep = TAU * max(0.0, min(1.0, self._fraction))
        elif self._mode == "spin":
            sweep = TAU * 0.68
            arc_alpha = 1.0
        elif self._mode == "error":
            sweep = TAU * 0.82
            arc_alpha = 0.9

        if sweep > 0.0005:
            # Gradient built across the ring diagonal.
            grad = cairo.LinearGradient(
                cx - radius, cy - radius, cx + radius, cy + radius
            )
            grad.add_color_stop_rgba(0.0, col_a[0], col_a[1], col_a[2], arc_alpha)
            grad.add_color_stop_rgba(1.0, col_b[0], col_b[1], col_b[2], arc_alpha)

            offset = start + (self._angle if self._mode == "spin" else 0.0)

            # Glow pass.
            cr.set_line_width(15.0)
            cr.set_source_rgba(col_a[0], col_a[1], col_a[2], 0.16 * arc_alpha)
            cr.arc(cx, cy, radius, offset, offset + sweep)
            cr.stroke()

            # Main arc.
            cr.set_line_width(8.5)
            cr.set_source(grad)
            cr.arc(cx, cy, radius, offset, offset + sweep)
            cr.stroke()

            if self._mode == "spin":
                # Secondary faint arc on the opposite side.
                off2 = offset + math.pi
                cr.set_line_width(5.0)
                cr.set_source_rgba(col_b[0], col_b[1], col_b[2], 0.35)
                cr.arc(cx, cy, radius, off2, off2 + TAU * 0.24)
                cr.stroke()

            # Leading dot for countdown/progress.
            if self._mode in ("countdown", "progress") and sweep > 0.06:
                end_angle = offset + sweep
                ex = cx + math.cos(end_angle) * radius
                ey = cy + math.sin(end_angle) * radius
                cr.set_source_rgba(1, 1, 1, 0.92)
                cr.arc(ex, ey, 3.3, 0, TAU)
                cr.fill()

        # Centre labels.
        title = self._title or "--"
        title_pt = 23.0
        if len(title) >= 7:
            title_pt = 13.0
        elif len(title) >= 5:
            title_pt = 17.0
        elif len(title) >= 4:
            title_pt = 21.0

        layout = PangoCairo.create_layout(cr)
        desc = Pango.FontDescription.from_string(f"Fira Code {title_pt:.0f}")
        desc.set_weight(Pango.Weight.SEMIBOLD)
        layout.set_font_description(desc)
        layout.set_text(title, -1)
        tw, th = layout.get_pixel_size()

        subtitle = self._subtitle or ""
        sub_layout = None
        sub_w = sub_h = 0
        if subtitle:
            sub_layout = PangoCairo.create_layout(cr)
            sub_desc = Pango.FontDescription.from_string("Adwaita Sans 8.5")
            sub_desc.set_weight(Pango.Weight.MEDIUM)
            sub_layout.set_font_description(sub_desc)
            sub_layout.set_text(subtitle, -1)
            sub_w, sub_h = sub_layout.get_pixel_size()

        spacing = 3 if subtitle else 0
        total_h = th + spacing + sub_h
        top = cy - total_h / 2.0

        if dim:
            tr, tg, tb, ta = 0.72, 0.69, 0.85, 0.95
        elif self._mode == "error":
            tr, tg, tb, ta = 0.996, 0.804, 0.827, 1.0
        else:
            tr, tg, tb, ta = 1.0, 1.0, 1.0, 1.0
        cr.set_source_rgba(tr, tg, tb, ta)
        cr.move_to(cx - tw / 2.0, top)
        PangoCairo.show_layout(cr, layout)

        if sub_layout is not None:
            if self._tone == "warn":
                sr, sg, sb = 0.992, 0.902, 0.541
            elif self._tone == "active" or self._tone == "starting":
                sr, sg, sb = 0.655, 0.953, 0.816
            elif self._tone == "error":
                sr, sg, sb = 0.996, 0.804, 0.827
            else:
                sr, sg, sb = 0.659, 0.631, 0.776
            cr.set_source_rgba(sr, sg, sb, 0.92)
            cr.move_to(cx - sub_w / 2.0, top + th + spacing)
            PangoCairo.show_layout(cr, sub_layout)


def set_classes(widget: Gtk.Widget, classes: set[str], all_known: set[str]) -> None:
    """Replace ``all_known`` CSS classes with ``classes`` in one pass."""
    current = set(widget.get_css_classes())
    for name in all_known - classes:
        if name in current:
            widget.remove_css_class(name)
    for name in classes:
        if name not in current:
            widget.add_css_class(name)
