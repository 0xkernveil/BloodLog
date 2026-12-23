#!/usr/bin/env python3
"""Build a self-contained comparison from the committed aggregate measurements."""
import argparse
import html
import json
from pathlib import Path
import statistics

RESULTS = Path(__file__).resolve().parent / "results"
NAMES = {"bloodlog-4": ("BloodLog", "4 части"), "bloodlog-1": ("BloodLog", "1 часть"),
         "duckdb": ("DuckDB", "4 потока"), "polars": ("Polars", "4 потока"), "jq": ("jq", "1 процесс")}


def load(name):
    return json.loads((RESULTS / (name + ".json")).read_text())


def num(value, digits=0):
    return f"{value:,.{digits}f}".replace(",", " ").replace(".", ",")


def pair(key, workload, result):
    speed = result["median_mib_s"]
    ms = statistics.median(result["samples_seconds"]) * 1000
    if abs(ms - result["median_ms"]) > 0.001 or speed > 4000:
        raise ValueError(f"review chart scale or timing for {key}")
    kind = "Подсчёт" if workload == "a" else "Группировка"
    return f'''<div class="bar {workload}" role="img" aria-label="{kind}, {num(speed, 1)} МиБ/с, {num(ms, 2)} мс">
      <span class="meter"><i style="width:{speed/40:.4f}%"></i></span>
      <span>{num(speed)}</span><span>{num(ms, 1)}</span></div>'''


def chart(count, group):
    rows = []
    for key, (title, threads) in NAMES.items():
        a = pair(key, "a", count["results"][key])
        b = pair(key, "b", group["results"][key])
        rows.append(f'<div class="line"><div class="engine">{title}<small>{threads}</small></div>'
                    f'<div class="pair">{a}{b}</div></div>')
    return f'''<section aria-label="Сравнение пропускной способности">
      <div class="legend"><span class="a"><i></i>Подсчёт</span><span class="b"><i></i>Группировка</span>
      <span class="meta">Медиана 5 прогонов · 1 млн строк NDJSON</span></div>
      <div class="line names"><span>Движок</span><div class="bar"><span class="scale"><span>0</span>
      <span>2 000</span><span>4 000</span></span><span>МиБ/с</span><span>мс</span></div></div>
      {''.join(rows)}
      <p class="note">Apple M4 · 16 ГиБ RAM · прогретый файл. Полосы показывают МиБ/с, длиннее — быстрее.
      Для <b>ripgrep</b> поиск подстроки занял {num(count["results"]["rg-literal"]["median_ms"], 1)} мс без разбора JSON.</p>
    </section>'''


CSS = """
:root{--ink:var(--foreground,#202627);--soft:var(--muted-foreground,#606d73);--rule:var(--border,#d9e0e0);
--sans:var(--font-sans,system-ui,sans-serif);--mono:var(--font-mono,ui-monospace,Menlo,monospace);
--first:var(--chart-1,#a02c4b);--second:var(--chart-2,#147b84);--space:14px;--label:113px;--n:65px}
*{box-sizing:border-box}
main{color:var(--ink);font:14px/1.53 var(--sans);min-width:0}
.legend,.legend span,.scale{display:flex;align-items:center}
.legend{gap:7px 19px;flex-wrap:wrap;font-size:13px;font-weight:550;margin-bottom:14px}
.legend span{gap:7px}.meta{color:var(--soft);font-size:12px;font-weight:425;margin-left:auto}
.a{--paint:var(--first)}.b{--paint:var(--second)}
.legend i{width:11px;height:11px;background:var(--paint);border-radius:3px}
.line{display:grid;grid-template-columns:var(--label) minmax(0,1fr);align-items:center;
gap:var(--space);border-bottom:1px solid var(--rule);padding:11px 0}
.names{font-size:12px;padding:0 0 6px;color:var(--soft)}
.engine{font-size:14px;font-weight:650;letter-spacing:-.25px}
.engine small{display:block;color:var(--soft);font-size:12px;font-weight:425;letter-spacing:0}
.bar{display:grid;grid-template-columns:minmax(0,1fr) var(--n) var(--n);text-align:right;
font-variant-numeric:tabular-nums;align-items:center;gap:8px;line-height:20px}
.pair{display:grid;gap:3px}.pair .bar{font:13px/20px var(--mono);letter-spacing:-.4px}
.scale{justify-content:space-between;font-size:11px}
.meter{height:13px;display:block;background:color-mix(in srgb,var(--ink) 5%,transparent);
border-radius:2px;position:relative}
.meter:after{content:"";position:absolute;inset:0 auto 0 50%;background:var(--rule);width:1px;z-index:0}
.meter i{display:block;background:var(--paint);border-radius:2px;height:13px;position:relative;z-index:1}
.note{font-size:12.5px;line-height:1.55;color:var(--soft);margin:12px 0 0}
.note b{font-weight:550;color:var(--ink)}
@media(max-width:550px){:root{--space:7px;--label:77px;--n:57px}
.engine{font-size:13px}.engine small,.names{font-size:11px}
.bar{gap:4px}.pair .bar{font-size:11.5px;letter-spacing:-.55px}
.legend{gap:5px 13px}.meta{margin-left:0;flex-basis:100%}.scale{font-size:10px}
.line{padding:10px 0}.names{padding:0 0 5px}}
@media(max-width:355px){.scale span:nth-child(2){display:none}}
"""
STANDALONE = """
:root{color-scheme:light dark;--paper:#fbfcf9;--first:#ab3654;--second:#19777b;--panel:#edf1f0}
body{margin:0;padding:clamp(16px,5vw,60px);background:var(--paper);color:var(--ink)}
main{margin:auto;max-width:915px;font-size:15px}
h1{font-size:clamp(30px,5vw,52px);line-height:1.1;letter-spacing:-.05em;margin:19px 0 16px}
h2{font-size:21px;letter-spacing:-.5px;margin:32px 0 15px}
header{margin-bottom:26px}header b{color:var(--first)}
header p{max-width:675px;font-size:16px;margin:0;color:var(--soft)}
.overline{display:flex;align-items:center;justify-content:space-between;font-size:12px;
font-weight:600;letter-spacing:.08em;text-transform:uppercase;gap:12px;padding-bottom:14px;border-bottom:1px solid var(--rule)}
.tests{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-top:27px}
.tests article{padding:20px;border-radius:12px;background:var(--panel)}
article h3{margin:0 0 9px;font-size:14px;font-weight:500;color:var(--soft)}
article strong{font-size:28px;letter-spacing:-.04em;font-weight:650}
article p{font-size:14px;margin:9px 0 0}
details{border-bottom:1px solid var(--rule);padding:14px 0}summary{cursor:pointer;font-weight:600}
code{font:13px var(--mono);overflow-wrap:anywhere}
.scroll{overflow-x:auto;padding:8px 0}table{width:100%;border-collapse:collapse;font:13px var(--mono)}
th,td{text-align:right;white-space:nowrap;padding:9px 8px;border-bottom:1px solid var(--rule)}
th:first-child,td:first-child{text-align:left;padding-left:0}
footer{color:var(--soft);font-size:12px;margin:18px 0}
@media(max-width:600px){.tests{grid-template-columns:1fr}.overline{font-size:10px}header p{font-size:14px}}
@media(prefers-color-scheme:dark){:root{--ink:#eeefeb;--soft:#aab8bc;--paper:#13191c;
--rule:#364349;--first:#f3869c;--second:#69c7bd;--panel:#1f292d}}
@media print{body{padding:0}section,article{break-inside:avoid}*{print-color-adjust:exact}}
"""


def detailed(count, group, large):
    tests = [load("sigma-" + n) for n in ("main", "emerging", "hunting")]
    compiled = sum(t["static"]["compiled_rules"] for t in tests)
    whole = tests[0]["whole_pack"]
    if whole["different_counts"]:
        raise ValueError("review whole-pack discrepancies")
    cases = sum(t["evtx"]["cases"] for t in tests)
    passed = sum(t["evtx"]["passed"] for t in tests)
    if any(not t["strict_source"] or t["failures"] for t in tests):
        raise ValueError("review regression results")
    timing = []
    for key, (name, threads) in NAMES.items():
        for label, src in (("A", count), ("B", group)):
            row = "".join(f"<td>{num(s * 1000, 3)}</td>" for s in src["results"][key]["samples_seconds"])
            timing.append(f"<tr><td>{name} · {threads} · {label}</td>{row}</tr>")
    return f'''<header><div class="overline"><span><b>Blood</b>Log / 0.1.0-dev</span><span>23 декабря 2026</span></div>
       <h1>Два запроса к миллиону событий</h1>
       <p>На этом файле быстрее всего посчитал события BloodLog с параметром <code>-j 4</code>.
          В запросе с двумя условиями и группировкой по хосту лидировал DuckDB.</p></header>
       {chart(count, group)}
       <div class="tests">
       <article><h3>Файл 17 ГиБ при 16 ГиБ RAM</h3><strong>{num(large["seconds"], 2)} с</strong>
       <p>{num(large["rows"])} строк и {num(large["matches"])} совпадений. Пиковый RSS процесса — {num(large["max_rss_bytes"]/2**20, 2)} МиБ.
       Один проход с фильтром по Event ID. Вход составлен из повторений блока 1 МиБ.</p></article>
       <article><h3>Положительные проверки SigmaHQ на EVTX</h3><strong>{passed} из {cases}</strong>
       <p>444 примера с точным числом совпадений и 30 с проверкой наличия. Всего скомпилировано {num(compiled)} правил.
       Для двух правил задана тестовая подстановка. Доля ложных срабатываний не измерялась.</p></article></div>
       <h2>Как проводилась проверка</h2>
       <p><b>A · Подсчёт.</b> Фильтр <code>event_id=4688</code> вернул {num(count["matches"])} событий.</p>
       <p><b>B · Группировка.</b> Вместе с условием <code>pid&gt;=10000</code> осталось {num(group["matches"])} событий в {len(group["groups"])} группах по хосту.
       Проверены и общий результат, и каждая группа.</p>
       <p>Размер NDJSON — {num(count["input_bytes"])} байт. Перед замерами каждый инструмент сделал один прогрев.
       Порядок запусков перемешивался. Для BloodLog и jq в замер входит запуск процесса.
       DuckDB и Polars вызваны через уже загруженные Python-библиотеки с указанными типами полей.</p>
       <p>На отдельном файле из 7 событий BloodLog, Chainsaw и Hayabusa получили одинаковые частоты 6 Event ID.
       На такой выборке сравнивалось только чтение данных.</p>
       <details><summary>Что показал запуск всего набора Sigma</summary>
       <p>Все {num(tests[0]["static"]["compiled_rules"])} правила основного каталога загружены одновременно.
       В {whole["files"]} контрольных файлах число совпадений целевого правила совпало с отдельными запусками.
       Это {whole["expected_rule_hits"]} ожидаемых совпадений на {whole["rows"]} событиях.
       Ещё {whole["other_rule_hits"]} совпадения относятся к другим правилам. Для них нет эталонной оценки.</p>
       <p>Набор SigmaHQ/sigma зафиксирован на ревизии <code>{tests[0]["revision"][:12]}</code>.
       Два правила из дополнительного каталога при компиляции получили тестовое значение <code>known_cdcs=demo.invalid</code>.
       При проверке событий EVTX подстановки не использовались.</p></details>
       <details><summary>Все пять замеров в миллисекундах</summary><div class="scroll"><table>
       <thead><tr><th>Запрос</th><th>1</th><th>2</th><th>3</th><th>4</th><th>5</th></tr></thead>
       <tbody>{''.join(timing)}</tbody></table></div></details>
       <footer>macOS arm64 · Blood 0.0.19 · DuckDB {html.escape(count["versions"]["duckdb"])} · Polars {html.escape(count["versions"]["polars"])}
       · jq 1.7.1 · ripgrep 16.0.0 · Chainsaw 2.18.1 · Hayabusa 4.5.2</footer>'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inline", action="store_true", help="compact chart for a themed viewer")
    args = parser.parse_args()
    count, group, large = (load(w + "-darwin-arm64") for w in ("count", "group", "large"))
    if count["input_sha256"] != group["input_sha256"] or any(
            x["binary_sha256"] != count["binary_sha256"] for x in (group, large)):
        raise ValueError("expected one build and identical comparison inputs")
    css = CSS if args.inline else CSS + STANDALONE
    content = chart(count, group) if args.inline else detailed(count, group, large)
    print(f'''<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BloodLog · Результаты измерений</title><style>{css}</style></head>
<body><main>{content}</main></body></html>''')


if __name__ == "__main__":
    main()
