"""toolspec: lint LLM tool definitions (OpenAI, Anthropic, MCP) for quality and safety."""
from __future__ import annotations

import argparse
import json
import sys

from .checks import SEV, check_all, token_estimate
from .load import FormatError, load


def to_markdown(files, findings) -> str:
    lines = ["# Tool definition lint", ""]
    for path, tools in files:
        lines.append(f"- `{path}`: {len(tools)} tools ({tools[0].source if tools else '-'} format), "
                     f"about {token_estimate(tools)} tokens")
    counts = {s: sum(1 for _, f in findings if f.severity == s) for s in reversed(SEV)}
    lines += ["", "Findings: " + ", ".join(f"{c} {s}" for s, c in counts.items() if c) if findings else "No findings."]
    if findings:
        lines += ["", "| ID | Severity | File | Tool | Where | Finding |", "|---|---|---|---|---|---|"]
        for path, f in findings:
            lines.append(f"| {f.id} | {f.severity} | {path} | {f.tool} | `{f.where}` | {f.message.replace('|', '/')} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="toolspec", description=__doc__)
    ap.add_argument("files", nargs="+", help="JSON files: OpenAI tools, Anthropic tools or an MCP tools/list result")
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--fail-on", choices=SEV + ["none"], default="high")
    ap.add_argument("--max-tokens", type=int, default=4000, help="warn when one file's tools exceed this")
    ap.add_argument("--similarity", type=float, default=0.6, help="flag tool pairs at or above this similarity")
    a = ap.parse_args(argv)
    files, findings = [], []
    try:
        for p in a.files:
            tools = load(p)
            files.append((p, tools))
            findings += [(p, f) for f in check_all(tools, a.max_tokens, a.similarity)]
    except (OSError, FormatError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    md = to_markdown(files, findings)
    if a.md:
        open(a.md, "w", encoding="utf-8").write(md)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(json.dumps(
            [dict(file=p, **f.to_dict()) for p, f in findings], indent=2, ensure_ascii=False) + "\n")
    if not a.md and not a.json:
        print(md)
    if a.fail_on == "none":
        return 0
    return 1 if any(SEV.index(f.severity) >= SEV.index(a.fail_on) for _, f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
