"""Render the two acceptance tables from the local stage 16 report without plotting dependencies."""
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs/experiments/final.md"
CHART = ROOT / "docs/diagrams/acceptance-0167.svg"


def rows(report, heading):
    table = report.split("| " + heading + " |", 1)[1].split("\n\n", 1)[0].splitlines()
    return [[field.strip() for field in row.strip("|").split("|")] for row in table[2:]]


def render(report):
    quality = rows(report, "Режим")
    timings = rows(report, "Темп")
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="920" height="530" viewBox="0 0 920 530" role="img">',
           '<title>Обнаружение атак и первые показы самостоятельных карточек ML</title>',
           '<rect width="920" height="530" fill="#f7fafc"/>',
           '<g font-family="DejaVu Sans, sans-serif" fill="#152e46" font-size="16">']

    def label(x, y, value, style=""):
        out.append(f'<text x="{x}" y="{y}"{style}>{escape(value)}</text>')

    def bar(y, name, hits, total, color, value):
        if not 0 <= hits <= total or total <= 0:
            raise ValueError("invalid fraction")
        label(28, y + 6, name)
        out.append(f'<rect x="272" y="{y-10}" width="460" height="20" rx="4" fill="#e1e9ef"/>')
        out.append(f'<rect x="272" y="{y-10}" width="{460*hits/total:.2f}" height="20" rx="4" fill="{color}"/>')
        label(752, y + 6, value, ' font-weight="bold"')

    title = ' font-size="21" font-weight="bold"'
    note = ' font-size="14" fill="#445f74"'
    label(28, 40, "Обнаруженные эпизоды атак", title)
    label(888, 40, "ML-NIDS 0.16.7", ' text-anchor="end" fill="#445f74"')
    selected = ["Правила", "Обе модели", "Правила и обе модели"]
    for i, name in enumerate(selected):
        row, = [r for r in quality if r[0] == name]
        found, missed = map(int, row[1:3])
        bar(86 + 42*i, name, found, found + missed, "#275c90", f"{found} из {found+missed}")
    label(28, 216, "Контрольные записи. Эпизод учитывается один раз независимо от числа сигналов.", note)
    out.append('<path d="M28 247H892" stroke="#b8cad5"/>')
    label(28, 291, "Новые карточки ML, показанные за 2 секунды", title)
    if len(timings) != 3:
        raise ValueError("unexpected speed series")
    for i, row in enumerate(timings):
        hits, total = map(int, row[4].split("/"))
        color = "#087569" if 100*hits >= 95*total else "#b74b15"
        percent = f"{100*hits/total:.1f}".replace(".", ",")
        bar(339 + 42*i, "Темп " + row[0], hits, total, color, f"{hits}/{total} · {percent} %")
    out.append('<path d="M709 315V446" stroke="#152e46" stroke-dasharray="4 3" stroke-width="2"/>')
    label(709, 467, "Цель 95 %", ' text-anchor="middle" font-size="14"')
    label(28, 503, "40 повторов training-fri-scan. Два окна Chrome, временная БД в памяти. Пропуски включены.", note)
    return "\n".join([*out, "</g>", "</svg>", ""])


if __name__ == "__main__":
    CHART.write_text(render(REPORT.read_text(encoding="utf-8")), encoding="utf-8")
