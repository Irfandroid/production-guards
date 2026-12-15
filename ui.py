"""Shared page shell and form helpers for the single-project apps."""

from __future__ import annotations

from html import escape

STYLE = "/static/styles.css"


def esc(value) -> str:
    return escape(str(value), quote=True)


def field(label: str, name: str, value="", *, type: str = "number",
          min: str | None = None, max: str | None = None, step: str | None = None,
          placeholder: str = "", required: bool = True, hint: str = "") -> str:
    attrs = [f'type="{type}"', f'name="{name}"', f'id="{name}"', f'value="{esc(value)}"']
    if min is not None:
        attrs.append(f'min="{min}"')
    if max is not None:
        attrs.append(f'max="{max}"')
    if step is not None:
        attrs.append(f'step="{step}"')
    if placeholder:
        attrs.append(f'placeholder="{esc(placeholder)}"')
    if required:
        attrs.append("required")
    hint_html = f'<small>{esc(hint)}</small>' if hint else ""
    return (f'<label class="field" for="{name}"><span>{esc(label)}</span>'
            f'<input class="input" {" ".join(attrs)}>{hint_html}</label>')


def select(label: str, name: str, options: list[str], selected: str = "") -> str:
    body = "".join(
        f'<option value="{esc(option)}"{" selected" if option == selected else ""}>{esc(option)}</option>'
        for option in options)
    return (f'<label class="field" for="{name}"><span>{esc(label)}</span>'
            f'<select class="select" name="{name}" id="{name}">{body}</select></label>')


def textarea(label: str, name: str, value: str = "", rows: int = 4,
             placeholder: str = "") -> str:
    return (f'<label class="field" for="{name}"><span>{esc(label)}</span>'
            f'<textarea class="textarea" name="{name}" id="{name}" rows="{rows}" '
            f'placeholder="{esc(placeholder)}">{esc(value)}</textarea></label>')


def submit(label: str = "Run") -> str:
    return f'<div class="actions"><button class="btn btn-primary" type="submit">{esc(label)}</button></div>'


def badge(text: str, kind: str = "ok") -> str:
    return f'<span class="badge {kind}">{esc(text)}</span>'


def metrics(items: list[tuple[str, str]]) -> str:
    return '<div class="metrics">' + "".join(
        f'<div class="metric"><b>{esc(value)}</b><span>{esc(label)}</span></div>'
        for label, value in items) + "</div>"


def pre(text: str) -> str:
    return f"<pre>{esc(text)}</pre>"


def layout(*, number: str, level: str, title: str, summary: str, body: str,
           evidence: list[tuple[str, str]], result: str = "", note: str = "",
           repo: str, stack: list[str]) -> str:
    rows = "".join(f"<div><dt>{esc(k)}</dt><dd>{esc(v)}</dd></div>" for k, v in evidence)
    chips = "".join(f'<span class="chip">{esc(item)}</span>' for item in stack)
    result_block = (f'<div class="result" id="result" role="status" aria-live="polite">{result}</div>'
                    if result else '<div class="result" id="result" role="status" aria-live="polite"></div>')
    note_block = f'<p class="note">{esc(note)}</p>' if note else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="theme-color" content="#20281f">
<link rel="stylesheet" href="{STYLE}">
</head>
<body>
<header class="topbar">
  <a class="brand" href="{esc(repo)}">
    <span class="mark">AI</span><span><strong>AI Project</strong><small>project {esc(number)}</small></span>
  </a>
  <p class="crumb">{esc(number)} / {esc(level)}</p>
  <a class="source" href="{esc(repo)}" target="_blank" rel="noreferrer">GitHub ↗</a>
</header>

<main>
  <p class="eyebrow">AI Project / {esc(level)}</p>
  <h1>{esc(title)}</h1>
  <p class="lede">{esc(summary)}</p>
  <div class="chips">{chips}</div>

  <div class="grid">
    <section class="panel">
      <div class="panel-head"><h2>Try it</h2><span>localhost</span></div>
      {body}
      {result_block}
    </section>
    <aside class="panel aside">
      <h2>Evidence</h2>
      <dl class="kv">{rows}</dl>
      {note_block}
    </aside>
  </div>
</main>

<footer class="foot">
  <span>Runs locally. No API key. Synthetic data where labeled.</span>
</footer>
</body>
</html>"""
