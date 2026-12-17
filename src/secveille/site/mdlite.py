"""Convertisseur Markdown minimal et sûr pour les pages de documentation du site.

Tout le texte est échappé avant toute mise en forme : un document ne peut pas injecter de HTML.
Pris en charge : titres, paragraphes, listes, blocs de code, tableaux, citations, gras, code en ligne,
liens (http(s) en lien externe, fichiers .md de docs/ en lien interne, le reste en texte simple).
"""
from __future__ import annotations

import html
import re

_CODE_SPAN = re.compile(r"`([^`]+)`")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_BOLD = re.compile(r"\*\*([^*]+)\*\*")


def _slug(text: str) -> str:
    s = re.sub(r"[^\w\s-]", "", text.lower(), flags=re.UNICODE)
    return re.sub(r"\s+", "-", s.strip()) or "section"


def _link(match: re.Match, known: dict[str, str]) -> str:
    label, url = match.group(1), html.unescape(match.group(2))
    low = url.lower()
    if low.startswith(("http://", "https://")):
        return f'<a href="{html.escape(url)}" rel="noopener noreferrer">{label}</a>'
    base, _, frag = url.partition("#")
    name = base.replace("\\", "/").rsplit("/", 1)[-1]
    if name.lower().endswith(".md") and name in known:
        target = known[name]
        return f'<a href="{html.escape(target)}' + (f"#{html.escape(frag)}" if frag else "") + f'">{label}</a>'
    if url.startswith("#"):
        return f'<a href="{html.escape(url)}">{label}</a>'
    return label


def inline(text: str, known: dict[str, str]) -> str:
    out = []
    pos = 0
    for m in _CODE_SPAN.finditer(text):
        out.append(_fmt(text[pos:m.start()], known))
        out.append("<code>" + html.escape(m.group(1)) + "</code>")
        pos = m.end()
    out.append(_fmt(text[pos:], known))
    return "".join(out)


def _fmt(text: str, known: dict[str, str]) -> str:
    esc = html.escape(text, quote=False)
    esc = _BOLD.sub(r"<strong>\1</strong>", esc)
    return _LINK.sub(lambda m: _link(m, known), esc)


def _cells(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip() for c in line.split("|")]


def render(md: str, known_docs: dict[str, str]) -> str:
    lines = md.replace("\r\n", "\n").split("\n")
    for k, first in enumerate(lines):  # le premier titre de niveau 1 devient le h1 de la page
        if first.strip():
            if re.match(r"^#\s+", first):
                del lines[k]
            break
    out: list[str] = []
    i, n = 0, len(lines)
    used_ids: dict[str, int] = {}
    last_heading = "Tableau"
    while i < n:
        line = lines[i]
        if line.strip().startswith("```"):
            i += 1
            buf = []
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            out.append("<pre><code>" + html.escape("\n".join(buf)) + "</code></pre>")
            continue
        m = re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
        if m:
            level = max(2, len(m.group(1)))  # le h1 de la page est le titre du document
            last_heading = m.group(2)
            sid = _slug(m.group(2))
            used_ids[sid] = used_ids.get(sid, 0) + 1
            if used_ids[sid] > 1:
                sid = f"{sid}-{used_ids[sid]}"
            out.append(f'<h{level} id="{html.escape(sid)}">{inline(m.group(2), known_docs)}</h{level}>')
            i += 1
            continue
        if re.match(r"^\s*([-*_])\1{2,}\s*$", line):
            out.append("<hr>")
            i += 1
            continue
        if line.lstrip().startswith("|") and i + 1 < n and re.match(r"^\s*\|?\s*:?-{2,}", lines[i + 1]):
            head = _cells(line)
            i += 2
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(_cells(lines[i]))
                i += 1
            t = ['<div class="table-wrap"><table><caption class="visually-hidden">'
                 + html.escape(last_heading) + '</caption><thead><tr>']
            t += [f'<th scope="col">{inline(c, known_docs)}</th>' for c in head]
            t.append("</tr></thead><tbody>")
            for r in rows:
                t.append("<tr>" + "".join(f"<td>{inline(c, known_docs)}</td>" for c in r) + "</tr>")
            t.append("</tbody></table></div>")
            out.append("".join(t))
            continue
        if re.match(r"^\s*([-*]|\d+\.)\s+", line):
            ordered = bool(re.match(r"^\s*\d+\.", line))
            tag = "ol" if ordered else "ul"
            items = []
            while i < n and re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                text = re.sub(r"^\s*([-*]|\d+\.)\s+", "", lines[i])
                i += 1
                while i < n and lines[i].strip() and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]) \
                        and not lines[i].lstrip().startswith(("#", "```", "|", ">")):
                    text += " " + lines[i].strip()
                    i += 1
                items.append(f"<li>{inline(text, known_docs)}</li>")
            out.append(f"<{tag}>" + "".join(items) + f"</{tag}>")
            continue
        if line.startswith(">"):
            buf = []
            while i < n and lines[i].startswith(">"):
                buf.append(lines[i].lstrip(">").strip())
                i += 1
            out.append("<blockquote><p>" + inline(" ".join(buf), known_docs) + "</p></blockquote>")
            continue
        if not line.strip():
            i += 1
            continue
        buf = []
        while i < n and lines[i].strip() and not re.match(r"^(#{1,6}\s|```|>|\s*([-*]|\d+\.)\s+|\s*\|)", lines[i]):
            buf.append(lines[i].strip())
            i += 1
        if not buf:  # garde-fou : une ligne que rien ne reconnaît ne doit pas boucler
            buf.append(lines[i].strip())
            i += 1
        out.append("<p>" + inline(" ".join(buf), known_docs) + "</p>")
    return "\n".join(out)
