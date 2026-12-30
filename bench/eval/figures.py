#!/usr/bin/env python3
# @file figures.py
# @brief Draws the figures of the evaluation as SVG, without a library for plots.
# @details report.py gives it the numbers. Every figure is a grid of panels with the
#          same fuzzers in the same colors, and each line also has its own dashes and its
#          name at its end, so that nobody needs the colors.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Draws the figures of the evaluation as SVG."""

import math
from xml.sax.saxutils import escape

# The color goes with the fuzzer, in every figure.
STYLES = {
    "splicefuzz": ("#257de0", ""),
    "aflpp": ("#f47230", "7 3"),
    "aflpp-cmplog": ("#00b894", "2 3"),
    "libfuzzer": ("#f2a600", "9 3 2 3"),
    "splicefuzz-cmp": ("#ee7fac", "4 2"),
}
TEXTS = {
    "coverage": "Branches of the library over time: the median of each fuzzer and its band, "
                "one panel for each target",
    "bugs": "Share of the repetitions that had not found the bug yet, over time, one panel for "
            "each bug",
}
COLUMNS = 2
PANEL_WIDTH, PANEL_HEIGHT = 440, 270
LEFT, RIGHT, TOP, BOTTOM = 56, 104, 34, 44
HEAD = 58
INK, FAINT, GRID, AXIS = "#0b0b0b", "#52514e", "#e4e3df", "#8a8984"


def ticks(low, high, wanted=4):
    """Returns round numbers between two values, both included if they are round."""
    span = max(high - low, 1)
    step = 10 ** math.floor(math.log10(span / wanted))
    step *= next(one for one in (1, 2, 5, 10) if span / (one * step) <= wanted + 1)
    step = max(1, step)
    first = math.ceil(low / step)
    return [round(place * step) for place in range(first, math.floor(high / step) + 1)]


def spread_labels(places, distance):
    """Moves labels apart, so that none is nearer to the next one than a distance. Their
    order stays."""
    order = sorted(range(len(places)), key=lambda index: places[index])
    moved = [places[index] for index in order]
    for index in range(1, len(moved)):
        moved[index] = max(moved[index], moved[index - 1] + distance)
    # What was pushed out at the bottom pushes the others back up.
    excess = moved[-1] - max(places) if moved else 0
    moved = [place - excess / 2 for place in moved]
    result = [0.0] * len(places)
    for index, place in zip(order, moved):
        result[index] = place
    return result


class Panel:
    """One panel: a place in the figure, and its scales."""

    def __init__(self, index, across, down):
        self.x = (index % COLUMNS) * PANEL_WIDTH + LEFT
        self.y = HEAD + (index // COLUMNS) * PANEL_HEIGHT + TOP
        self.width = PANEL_WIDTH - LEFT - RIGHT
        self.height = PANEL_HEIGHT - TOP - BOTTOM
        # Each one takes a value to a share of the width, or of the height from below.
        self.across = across
        self.down = down

    def point(self, x, y):
        """Returns where a pair of values is."""
        return (self.x + self.across(x) * self.width,
                self.y + (1 - self.down(y)) * self.height)

    def frame(self, title, vertical, horizontal, unit):
        """Draws the title, the grid and the axes. The marks are pairs of a value and its
        text."""
        parts = [f'<text x="{self.x}" y="{self.y - 14}" font-size="13" fill="{INK}">'
                 f'{escape(title)}</text>']
        for value, text in vertical:
            y = self.y + (1 - self.down(value)) * self.height
            parts.append(f'<path d="M{self.x} {y:.1f}h{self.width}" stroke="{GRID}"/>'
                         f'<text x="{self.x - 7}" y="{y:.1f}" dy="4" text-anchor="end">{text}'
                         "</text>")
        bottom = self.y + self.height
        parts.append(f'<path d="M{self.x} {bottom}h{self.width}" stroke="{AXIS}"/>')
        for value, text in horizontal:
            x = self.x + self.across(value) * self.width
            parts.append(f'<text x="{x:.1f}" y="{bottom + 17}" text-anchor="middle">{text}</text>')
        parts.append(f'<text x="{self.x + self.width}" y="{bottom + 34}" text-anchor="end">'
                     f"{unit}</text>")
        return parts


def path(points):
    """Writes a line through some points."""
    return "M" + "L".join(f"{x:.1f} {y:.1f}" for x, y in points)


def line(name, points):
    """Draws the line of a fuzzer."""
    color, dashes = STYLES[name]
    dashed = f' stroke-dasharray="{dashes}"' if dashes else ""
    return (f'<path d="{path(points)}" fill="none" stroke="{color}" stroke-width="2" '
            f'stroke-linejoin="round"{dashed}/>')


def names(panel, ends):
    """Writes the name of each fuzzer next to the end of its line."""
    x = panel.x + panel.width + 6
    places = spread_labels(list(ends.values()), 13)
    return [f'<text x="{x}" y="{y:.1f}" dy="4" fill="{INK}">{escape(name)}</text>'
            for name, y in zip(ends, places)]


def figure(title, note, used, panels):
    """Puts the panels together, below a title and a legend."""
    rows = -(-len(panels) // COLUMNS)
    width, height = COLUMNS * PANEL_WIDTH, HEAD + rows * PANEL_HEIGHT
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
             f'width="{width}" height="{height}" role="img" font-family="sans-serif" '
             f'font-size="11" fill="{FAINT}">',
             f"<title>{escape(title)}</title>",
             f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
             f'<text x="16" y="24" font-size="15" fill="{INK}">{escape(title)}</text>',
             f'<text x="{width - 16}" y="24" text-anchor="end">{escape(note)}</text>']
    x = 16
    for name in STYLES:
        if name in used:
            parts.append(line(name, [(x, 42), (x + 28, 42)]))
            parts.append(f'<text x="{x + 34}" y="46" fill="{INK}">{escape(name)}</text>')
            x += 56 + 7 * len(name)
    for panel in panels:
        parts += panel
    return "\n".join([*parts, "</svg>"]) + "\n"


def coverage(panels, limit):
    """Draws the coverage over time. Each panel has a title, and for each fuzzer its points:
    the time, the median, and the two ends of the band."""
    drawn, used = [], []
    # Whole hours or minutes.
    unit, size = ("hours", 3600) if limit >= 7200 else ("minutes", 60)
    for index, (title, lines) in enumerate(panels):
        values = [value for points in lines.values() for point in points for value in point[1:]]
        low, high = min(values), max(values)
        margin = max(1, (high - low) * 0.05)
        low, high = max(0, low - margin), high + margin
        panel = Panel(index, lambda x: x / limit,
                      lambda y, low=low, high=high: (y - low) / (high - low))
        parts = panel.frame(
            title, [(value, f"{value:,}".replace(",", " ")) for value in ticks(low, high)],
            [(value * size, value) for value in ticks(0, limit / size, 6)], unit)
        for name, points in lines.items():
            edge = [panel.point(at, top) for at, _, _, top in points]
            edge += [panel.point(at, bottom) for at, _, bottom, _ in reversed(points)]
            parts.append(f'<path d="{path(edge)}Z" fill="{STYLES[name][0]}" opacity="0.14"/>')
        ends = {}
        for name, points in lines.items():
            middle = [panel.point(at, median) for at, median, _, _ in points]
            parts.append(line(name, middle))
            ends[name] = middle[-1][1]
            used.append(name)
        drawn.append(parts + names(panel, ends))
    return figure("Branches of the library over time",
                  "Median and its band. The scales do not start at 0", used, drawn)


def bugs(panels, limit):
    """Draws the share that has not found each bug. Each panel has a title, and for each
    fuzzer the steps: a time, and the share after it."""
    drawn, used = [], []
    first = 0.1
    decades = math.log10(limit / first)

    def across(x):
        """The place of a time, on a logarithmic scale that begins at a tenth of a second."""
        return math.log10(max(x, first) / first) / decades

    marks = [(value, f"{value:g}") for value in (0.1, 1, 10, 100, 1000) if value <= limit]
    for index, (title, lines) in enumerate(panels):
        panel = Panel(index, across, lambda y: y)
        parts = panel.frame(title, [(0, "0"), (0.5, "0.5"), (1, "1")], marks, "seconds")
        ends = {}
        for name, steps in lines.items():
            points, left = [panel.point(first, 1)], 1
            for time, after in steps:
                points += [panel.point(time, left), panel.point(time, after)]
                left = after
            points.append(panel.point(limit, left))
            parts.append(line(name, points))
            ends[name] = points[-1][1]
            used.append(name)
        drawn.append(parts + names(panel, ends))
    return figure("Share of the repetitions that had not found the bug yet",
                  "Kaplan-Meier. The time is on a logarithmic scale", used, drawn)
