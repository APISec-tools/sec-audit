"""The knowledge base as a readable HTML catalogue (--kb-html): an index of the
products, then each product with its fixes as cards, which a search box and filter
buttons narrow down; and the finding ids. Public, so that a tool built on tlsscan
can add its own parts to the same page (prodscan's checklists).

Filtering is a small inline script that only hides and shows what the page already
holds: without it every card is shown, and the controls are hidden. Every card,
group and section says what it is in data-* attributes, which the script matches
against the active filters.

The knowledge base is the user's as much as tlsscan's (~/.config, --kb), so every
value is escaped, attributes included; links are only ever written for http(s)
URLs, as escaped href attributes."""

from __future__ import annotations

import html
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlsplit

from . import __version__
from .findings import FINDING_IDS
from .kb import ACTIONABLE, KnowledgeBase, Product, ProductFix
from .report import md

# One accent per product, in turn: the index tile, the section's title and badge
ACCENTS = ("#58a6ff", "#bc8cff", "#3fb950", "#f0883e", "#d29922", "#f778ba", "#79c0ff",
           "#56d4dd")

CSS = """
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif;background:#0d1117;
color:#c9d1d9;min-height:100vh;padding-bottom:4rem}
a{color:#58a6ff;text-decoration:none}a:hover{text-decoration:underline}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#79c0ff;
background:#0d1117;border:1px solid #30363d;border-radius:4px;padding:0 4px;overflow-wrap:anywhere}
.page-header{background:#161b22;border-bottom:1px solid #30363d;padding:1.1rem 2rem 1rem;
position:sticky;top:0;z-index:100}
.header-inner,.main{max-width:1200px;margin:0 auto}
.header-top{display:flex;align-items:baseline;gap:1rem;flex-wrap:wrap}
.page-title{font-size:1.35rem;font-weight:700;background:linear-gradient(135deg,#58a6ff,#bc8cff);
-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.page-subtitle{color:#8b949e;font-size:.85rem}
.controls{display:none;gap:.6rem 1rem;flex-wrap:wrap;align-items:center;margin-top:.8rem}
.js .controls{display:flex}
#search{flex:1;min-width:220px;max-width:340px;background:#0d1117;border:1px solid #30363d;
border-radius:6px;padding:.4rem .8rem;color:#e6edf3;font-size:.875rem;outline:none}
#search:focus{border-color:#58a6ff}#search::placeholder{color:#6e7681}
.filter-group{display:flex;gap:.35rem;flex-wrap:wrap;align-items:center}
.filter-label{color:#6e7681;font-size:.72rem;text-transform:uppercase;letter-spacing:.05em;
margin-right:.15rem}
.filter-btn{background:#21262d;border:1px solid #30363d;border-radius:6px;color:#8b949e;
font:inherit;font-size:.78rem;padding:.3rem .7rem;cursor:pointer;white-space:nowrap}
.filter-btn:hover{border-color:#58a6ff;color:#e6edf3}
.filter-btn.active{background:#1f6feb22;border-color:#58a6ff;color:#58a6ff}
.main{margin-top:1.75rem;padding:0 2rem}
.index{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:.75rem;
margin-bottom:2.5rem}
.tile{background:#161b22;border:1px solid #30363d;border-top:3px solid var(--accent,#30363d);
border-radius:8px;padding:.75rem .9rem;font-size:.82rem}
.tile .name{display:block;color:#e6edf3;font-weight:600;font-size:.9rem;margin-bottom:.15rem}
.tile .counts{color:#8b949e;margin:.2rem 0 .35rem}
.tile .jumps a{margin-right:.7rem;white-space:nowrap}
.product{margin-bottom:3.5rem;scroll-margin-top:9rem}
.section-header{display:flex;align-items:center;justify-content:space-between;gap:1rem;
flex-wrap:wrap;margin-bottom:.5rem;padding-bottom:.5rem;border-bottom:1px solid #21262d}
.section-title-group{display:flex;align-items:center;gap:.7rem;flex-wrap:wrap}
.product-badge{font:700 .72rem ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.03em;
padding:.2rem .6rem;border-radius:999px;border:1px solid;white-space:nowrap}
.section-title{font-size:1.2rem;font-weight:600}
.section-count{color:#6e7681;font-size:.8rem}
.section-blurb{color:#8b949e;font-size:.86rem;margin:.4rem 0 .8rem;max-width:820px}
details.about{margin:.4rem 0 1.2rem;font-size:.82rem}
details.about summary{cursor:pointer;color:#8b949e}
.kv{display:grid;grid-template-columns:130px 1fr;gap:.3rem .8rem;margin-top:.6rem;
background:#161b22;border:1px solid #30363d;border-radius:6px;padding:.7rem .9rem}
.kv dt{color:#6e7681;font-size:.72rem;text-transform:uppercase;letter-spacing:.04em;padding-top:.15rem}
.kv dd{color:#c9d1d9;overflow-wrap:anywhere}
.group{margin:1.6rem 0 0;scroll-margin-top:9rem}
.group-title{font-size:.95rem;font-weight:600;color:#e6edf3;margin-bottom:.7rem}
.group-title small,.sub-title small{color:#6e7681;font-weight:400}
.sub-title{font-size:.78rem;text-transform:uppercase;letter-spacing:.06em;color:#8b949e;
margin:1rem 0 .5rem}
.group-note{color:#8b949e;font-size:.8rem;margin:-.3rem 0 .7rem;max-width:820px}
.card-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:1rem}
.card-grid.wide{grid-template-columns:repeat(auto-fill,minmax(460px,1fr))}
.card{background:#161b22;border:1px solid #30363d;border-left:3px solid var(--accent,#30363d);
border-radius:8px;padding:.9rem 1rem;display:flex;flex-direction:column;gap:.6rem;min-width:0;
scroll-margin-top:9rem}
.card:hover{border-color:var(--accent,#30363d)}
.card-header{display:flex;align-items:flex-start;justify-content:space-between;gap:.5rem;flex-wrap:wrap}
code.fid{font-size:.8rem;font-weight:600;color:#e6edf3;padding:.1rem .45rem;user-select:all}
.badges{display:flex;gap:.3rem;flex-wrap:wrap;justify-content:flex-end}
.badge{font-size:.66rem;text-transform:uppercase;letter-spacing:.05em;padding:.1rem .45rem;
border-radius:999px;border:1px solid #30363d;white-space:nowrap;font-weight:600;
background:#21262d;color:#8b949e}
.badge.measured{background:#1f6feb22;color:#58a6ff;border-color:#1f6feb55}
.badge.manual{background:#d2992222;color:#d29922;border-color:#d2992255}
.badge.both{background:#8957e522;color:#bc8cff;border-color:#8957e555}
.badge.fix{background:#2ea04322;color:#3fb950;border-color:#2ea04355}
.card-desc{color:#e6edf3;font-size:.9rem;font-weight:500}
.card-desc a{color:#e6edf3}
.card-detail{display:flex;flex-direction:column;gap:.35rem;background:#0d1117;border-radius:6px;
padding:.6rem .75rem;font-size:.82rem}
.detail-row{display:flex;gap:.5rem;align-items:baseline}
.detail-label{color:#6e7681;min-width:78px;flex-shrink:0;font-size:.7rem;text-transform:uppercase;
letter-spacing:.04em}
.detail-value{color:#c9d1d9;min-width:0;overflow-wrap:anywhere}
.detail-value code{margin:0 .2rem .2rem 0;display:inline-block}
.card .text{font-size:.84rem;color:#c9d1d9}
.card details{font-size:.82rem}.card details summary{cursor:pointer;color:#8b949e}
.card pre{margin-top:.4rem;background:#0d1117;border:1px solid #30363d;border-radius:6px;
padding:.6rem .75rem;overflow-x:auto;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;
color:#e6edf3;white-space:pre}
.card pre code{background:none;border:0;padding:0;color:inherit;font:inherit}
.remediation{font-size:.8rem;color:#8b949e;border-top:1px solid #21262d;padding-top:.55rem}
.remediation .src{overflow-wrap:anywhere}
.fix-icon{color:#d29922;margin-right:.25rem}
.note{color:#8b949e;font-size:.8rem}
table{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;
border-radius:8px;overflow:hidden;font-size:.82rem;margin-bottom:.8rem}
th,td{text-align:left;padding:.45rem .75rem;border-bottom:1px solid #21262d;vertical-align:top}
th{background:#0d1117;color:#6e7681;font-weight:600;font-size:.7rem;text-transform:uppercase;
letter-spacing:.04em}
td small{color:#8b949e}
.hidden,.all-hidden{display:none}
.no-results{display:none;color:#6e7681;text-align:center;padding:3rem 0}
.no-results.visible{display:block}
footer{max-width:1200px;margin:3rem auto 0;padding:0 2rem;color:#6e7681;font-size:.78rem}
@media (max-width:600px){.page-header{padding:1rem}.main{padding:0 1rem}
.card-grid,.card-grid.wide{grid-template-columns:1fr}.controls{flex-direction:column;align-items:stretch}
#search{max-width:100%}.kv{grid-template-columns:1fr}}
@media print{.page-header{position:static}.controls{display:none}.hidden,.all-hidden{display:revert}}
"""

# Hides what the filters leave out; changes no text, so it cannot inject any. An item
# (card or block) is shown when it matches the search and, for each filter group,
# the active value ("all", or a word of the item's data-<key>); a group or product
# section with nothing left to show is hidden.
SCRIPT = """
document.body.classList.add('js');
(function(){
const items=Array.from(document.querySelectorAll('.card,.block'));
const active={};let term='';
function text(el){return el.dataset.search||el.textContent.toLowerCase();}
function apply(){
  let any=false;
  items.forEach(el=>{
    const ok=(!term||text(el).includes(term))&&Object.entries(active).every(([k,v])=>
      v==='all'||(el.dataset[k]||'').split(' ').includes(v));
    el.classList.toggle('hidden',!ok);any=any||ok;
  });
  document.querySelectorAll('.group,.product').forEach(g=>{
    g.classList.toggle('all-hidden',!g.querySelector('.card:not(.hidden),.block:not(.hidden)'));
  });
  document.getElementById('no-results').classList.toggle('visible',!any);
}
document.getElementById('search').addEventListener('input',e=>{
  term=e.target.value.toLowerCase().trim();apply();});
document.querySelectorAll('.filter-group').forEach(g=>{
  active[g.dataset.key]='all';
  g.addEventListener('click',e=>{
    const b=e.target.closest('.filter-btn');if(!b)return;
    g.querySelectorAll('.filter-btn').forEach(x=>x.classList.remove('active'));
    b.classList.add('active');active[g.dataset.key]=b.dataset.value;apply();
  });
});
})();
"""


@dataclass
class Filter:
    """A row of filter buttons: items whose data-<key> holds the chosen value."""
    key: str                            # the data attribute, a lowercase word
    label: str
    values: Sequence[tuple[str, str]]   # (value, button text); "all" comes first


def short_url(url: str) -> str:
    """A URL's host, last path segment and fragment: enough to recognise the page."""
    parts = urlsplit(url)
    last = parts.path.rstrip("/").rsplit("/", 1)[-1]
    text = parts.netloc + (f"/…/{last}" if last else "") + (f"#{parts.fragment}" if parts.fragment else "")
    return text if len(text) <= 90 else text[:89] + "…"


def links(urls: Iterable[str], short: bool = False) -> str:
    """Links, one per line; anything but an http(s) URL is shown as text, never as a
    link (a javascript: URL in a shared knowledge-base file would run on a click).
    `short`: show short_url, with the whole URL as the tooltip."""
    e = html.escape
    return "<br>".join(f"<a class='src' href='{e(u, quote=True)}' title='{e(u, quote=True)}' "
                       f"rel='noopener noreferrer'>{e(short_url(u) if short else u)}</a>"
                       if u.startswith(("https://", "http://")) else e(u) for u in urls)


def attrs(**data: str) -> str:
    """data-* attributes, escaped; data-search is lowercased for the search box."""
    e = html.escape
    return "".join(f" data-{k}='{e(v.lower() if k == 'search' else v, quote=True)}'"
                   for k, v in data.items())


def accent(i: int) -> str:
    return ACCENTS[i % len(ACCENTS)]


def detail(rows: Iterable[tuple[str, str]]) -> str:
    """A card's label/value block; values are HTML already escaped."""
    body = "".join(f"<div class='detail-row'><span class='detail-label'>{html.escape(k)}</span>"
                   f"<span class='detail-value'>{v}</span></div>" for k, v in rows if v)
    return f"<div class='card-detail'>{body}</div>" if body else ""


def codes(ids: Iterable[str]) -> str:
    return " ".join(f"<code>{html.escape(i)}</code>" for i in ids)


def fix_card(fx: ProductFix, origin: str = "", product: str = "") -> str:
    """One fix: its id, title, the finding ids it resolves, the file, the steps, the
    snippet and notes (folded), and its sources. `origin`: the file it is inherited
    from; `product`: the product whose section shows it (data-product)."""
    e = html.escape
    badges = ["<span class='badge fix'>fix</span>"]
    if fx.applies_to:
        badges.append(f"<span class='badge'>{e(fx.applies_to)}</span>")
    if fx.component:
        badges.append(f"<span class='badge'>component {e(fx.component)}</span>")
    search = " ".join((fx.id, fx.title, *fx.findings, fx.file or "", fx.steps or "", origin))
    out = [f"<div class='card' id='fix-{e(product or fx.product_id, quote=True)}-"
           f"{e(fx.id, quote=True)}' style='--accent:#3fb950'"
           + attrs(product=product or fx.product_id, kind="fix", search=search) + ">",
           f"<div class='card-header'><code class='fid'>{e(fx.id)}</code>"
           f"<div class='badges'>{''.join(badges)}</div></div>",
           f"<p class='card-desc'>{e(fx.title)}</p>",
           detail([("Resolves", codes(fx.findings)),
                   ("File", f"<code>{e(fx.file)}</code>" if fx.file else ""),
                   ("From", e(origin))])]
    if fx.steps:
        out.append(f"<p class='text'>{md(fx.steps)}</p>")
    if fx.snippet:
        lines = fx.snippet.count("\n") + 1
        out.append(f"<details><summary>Snippet <small>{lines} line{'s' if lines != 1 else ''}"
                   f"</small></summary><pre><code class='lang-{e(fx.lang or 'text', quote=True)}'>"
                   f"{e(fx.snippet)}</code></pre></details>")
    if fx.notes:
        out.append(f"<details><summary>Notes</summary><p class='text'>{md(fx.notes)}</p>"
                   "</details>")
    label = "Source" if len(fx.sources) == 1 else "Sources"
    out.append(f"<div class='remediation'><span class='fix-icon'>⚑</span>{label}: "
               f"{links(fx.sources, short=True)}</div></div>")
    return "".join(out)


def product_header(p: Product, colour: str, count: str, extra: Sequence[tuple[str, str]] = (),
                   on_page: Collection[str] | None = None) -> str:
    """The product's badge, name and count, its description, and the rest (versions,
    components and ports, what it extends, when it was reviewed, documentation, file,
    then `extra` rows: label and escaped HTML) folded under "About". What it extends
    is linked when the page shows it (`on_page`; None: every product)."""
    e = html.escape
    out = [f"<div class='section-header' id='product-{e(p.id, quote=True)}'>"
           "<div class='section-title-group'><span class='product-badge' style='background:"
           f"{colour}22;color:{colour};border-color:{colour}55'>{e(p.id)}</span>"
           f"<h2 class='section-title' style='color:{colour}'>{e(p.name)}</h2></div>"
           f"<span class='section-count'>{e(count)}</span></div>"]
    if p.description:
        out.append(f"<p class='section-blurb'>{md(p.description)}</p>")
    rows = []
    if p.versions:
        rows.append(("Versions", e(p.versions)))
    for c in p.components:
        ports = ", ".join(map(str, c.ports)) or "any port"
        rows.append(("Component", f"<code>{e(p.id)}:{e(c.id)}</code> {e(c.name)} · ports {ports}"))
    if p.extends:
        rows.append(("Extends", " ".join(
            f"<a href='#product-{e(x, quote=True)}'><code>{e(x)}</code></a>"
            if on_page is None or x in on_page else f"<code>{e(x)}</code>" for x in p.extends)))
    if p.reviewed:
        rows.append(("Reviewed", e(p.reviewed)))
    if p.docs:
        rows.append(("Documentation", links(p.docs)))
    rows += list(extra)
    rows.append(("File", f"<code>{e(str(p.path))}</code>"))
    out.append("<details class='about'><summary>About this product</summary><dl class='kv'>"
               + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl></details>")
    return "".join(out)


def fix_count(kb: KnowledgeBase, pid: str) -> int:
    return sum(len(p.fixes) for p in kb.lineage(pid))


def product_fixes(kb: KnowledgeBase, pid: str) -> str:
    """Every fix a report on the product can show: its own, then those of the files
    it extends, each marked with where it comes from."""
    e = html.escape
    out = [f"<div class='group' id='fixes-{e(pid, quote=True)}'><h3 class='group-title'>"
           f"Fixes <small>{fix_count(kb, pid)}</small></h3><div class='card-grid wide'>"]
    for i, p in enumerate(kb.lineage(pid)):
        for fx in p.fixes:
            out.append(fix_card(fx, origin=p.name if i else "", product=pid))
    out.append("</div>")
    gaps = sorted(kb.coverage_gaps(pid))
    if gaps:
        out.append("<p class='note block'" + attrs(product=pid, kind="fix")
                   + ">No fix yet for: " + codes(gaps) + "</p>")
    out.append("</div>")
    return "".join(out)


def index_tile(pid: str, name: str, colour: str, counts: str,
               jumps: Sequence[tuple[str, str]], anchor: str = "") -> str:
    """A product's entry in the index: name (linked to `anchor`, by default the
    product's section), id, counts, and links to its parts."""
    e = html.escape
    anchor = anchor or f"product-{pid}"
    return (f"<div class='tile' style='--accent:{colour}'><a class='name' "
            f"href='#{e(anchor, quote=True)}'>{e(name)}</a>"
            + (f"<code>{e(pid)}</code>" if pid else "") +
            f"<div class='counts'>{e(counts)}</div><div class='jumps'>"
            + "".join(f"<a href='#{e(a, quote=True)}'>{e(label)}</a>" for a, label in jumps)
            + "</div></div>")


def page(title: str, meta: str, index: Sequence[str], body: Sequence[str],
         filters: Sequence[Filter] = (), css: str = "") -> str:
    """A standalone catalogue page: a sticky header with the search box and filter
    buttons, the index (tiles), then the body."""
    e = html.escape
    controls = ["<input id='search' type='search' placeholder='Search ids, titles, findings…' "
                "aria-label='Search'>"]
    for f in filters:
        controls.append(f"<div class='filter-group' data-key='{e(f.key, quote=True)}'>"
                        f"<span class='filter-label'>{e(f.label)}</span>"
                        + "".join(f"<button class='filter-btn{' active' if v == 'all' else ''}' "
                                  f"data-value='{e(v, quote=True)}'>{e(text)}</button>"
                                  for v, text in f.values) + "</div>")
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{e(title)}</title><style>{CSS}{css}</style></head><body>"
            "<header class='page-header'><div class='header-inner'><div class='header-top'>"
            f"<h1 class='page-title'>{e(title)}</h1><span class='page-subtitle'>{meta}</span>"
            f"</div><div class='controls'>{''.join(controls)}</div></div></header>"
            "<main class='main'><nav class='index' aria-label='Index'>" + "".join(index)
            + "</nav><p class='no-results' id='no-results'>Nothing matches the search and "
            "filters.</p>" + "".join(body)
            + "</main><footer>Generated from the knowledge-base files. Edit the files, not this "
            f"page.</footer><script>{SCRIPT}</script></body></html>")


def findings_index(kb: KnowledgeBase, pids: list[str], ids: Iterable[str]) -> str:
    """For each finding id, the products whose fixes resolve it."""
    e = html.escape
    out = ["<section class='product' id='findings'><div class='section-header'>"
           "<div class='section-title-group'><h2 class='section-title'>Finding ids</h2></div>"
           "</div><div class='group'><table><tr><th>Finding</th><th>Fixed in</th></tr>"]
    for fid in sorted(ids):
        where = [pid for pid in pids
                 if any(fid in fx.findings for p in kb.lineage(pid) for fx in p.fixes)]
        cell = " ".join(f"<a href='#product-{e(pid, quote=True)}'><code>{e(pid)}</code></a>"
                        for pid in where)
        if not where:
            cell = ("<small>needs no fix</small>" if fid not in ACTIONABLE
                    else "<small>no product</small>")
        out.append(f"<tr class='block'{attrs(product=' '.join(where), kind='finding')}>"
                   f"<td><code>{e(fid)}</code></td><td>{cell}</td></tr>")
    out.append("</table></div></section>")
    return "".join(out)


def render_kb_html(kb: KnowledgeBase, today: date | None = None) -> str:
    """tlsscan's catalogue: an index, every product with its fixes, the finding ids."""
    today = today or date.today()
    products = sorted((p for p in kb.products.values() if p.kind == "product"),
                      key=lambda p: p.name.lower())
    stacks = sorted((p for p in kb.products.values() if p.kind != "product"),
                    key=lambda p: p.name.lower())
    body, index = [], []
    for i, p in enumerate([*products, *stacks]):
        colour = accent(i)
        if p.kind == "product":
            n = fix_count(kb, p.id)
            count = f"{n} fix{'es' if n != 1 else ''}"
            fixes = product_fixes(kb, p.id)
        else:
            n = len(p.fixes)
            count = f"shared settings · {n} fix{'es' if n != 1 else ''}"
            fixes = (f"<div class='group' id='fixes-{html.escape(p.id, quote=True)}'>"
                     "<p class='group-note'>Products extend it, and their reports show its "
                     "fixes.</p><div class='card-grid wide'>"
                     + "".join(fix_card(fx, product=p.id) for fx in p.fixes) + "</div></div>")
        body.append(f"<section class='product'{attrs(product=p.id)}>"
                    + product_header(p, colour, count) + fixes + "</section>")
        index.append(index_tile(p.id, p.name, colour, count, [(f"fixes-{p.id}", "Fixes")]))
    body.append(findings_index(kb, [p.id for p in products], FINDING_IDS))
    index.append(index_tile("", "Finding ids", "#8b949e",
                            f"{len(FINDING_IDS)} ids, with the products that fix each",
                            [], anchor="findings"))
    filters = [Filter("product", "Product", [("all", "All")] + [
        (p.id, p.name.split(" (")[0]) for p in [*products, *stacks]])]
    meta = (f"{len(products)} products · {sum(len(p.fixes) for p in kb.products.values())} "
            f"fixes · generated {today.isoformat()} · tlsscan {__version__}")
    return page("tlsscan knowledge base", html.escape(meta), index, body, filters)
