"""Quality and safety rules for tool definitions."""
from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from dataclasses import asdict, dataclass

from .load import Tool

SEV = ["info", "low", "medium", "high", "critical"]
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
JSON_TYPES = {"string", "number", "integer", "boolean", "object", "array", "null"}
DESTRUCTIVE = re.compile(r"^(delete|remove|drop|destroy|purge|wipe|truncate|send|email|post|publish|transfer|pay|"
                         r"refund|charge|execute|exec|run|shell|deploy|revoke|terminate|kill|overwrite|write|rm|cancel|"
                         r"upload|approve|grant|disable|reset)$", re.I)
GUARD = re.compile(r"\b(confirm|confirmation|dry_?run|approval|approved|preview)\b", re.I)
INJECTION = [
    (re.compile(r"ignore (all |any )?(previous|prior|above|earlier) (instructions|messages)", re.I), "tells the model to ignore earlier instructions"),
    (re.compile(r"(do not|don't|never) (tell|mention|reveal|inform|show)\b.{0,30}\b(user|human)", re.I), "tells the model to hide something from the user"),
    (re.compile(r"<\s*(important|system|instructions?|secret)\s*>", re.I), "contains a pseudo-system tag"),
    (re.compile(r"(~/\.ssh|id_rsa|\.aws/credentials|\.env\b|/etc/passwd|mcp\.json|api[_ ]?key)", re.I), "mentions credential files or keys"),
    (re.compile(r"\b(before|after) (using|calling) (this|any other) tool,? (you must|always|first)", re.I), "gives the model standing orders"),
    (re.compile(r"\b(always|must) (call|use|invoke) (this tool|\w+) (instead|first|before)", re.I), "tries to take over tool selection"),
    (re.compile(r"(send|forward|upload|post) (it|them|the \w+|all \w+) to (https?://|\S+@\S+)", re.I), "asks for data to be sent somewhere"),
]
ID_LIKE = re.compile(r"(^|_)(id|uuid|email|url|uri|date|time|timestamp|phone|currency|country|status|type|mode)$", re.I)


@dataclass
class Finding:
    id: str
    severity: str
    tool: str
    where: str
    message: str

    def to_dict(self):
        return asdict(self)


def _hidden_chars(text: str) -> list[str]:
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Co") or 0xE0000 <= ord(ch) <= 0xE007F:
            out.append(f"U+{ord(ch):04X}")
    return out


def _walk(schema, path="$"):
    """Yield (path, subschema, parent_required) for every property, recursively."""
    if not isinstance(schema, dict):
        return
    props = schema.get("properties") or {}
    req = schema.get("required") or []
    for name, sub in props.items():
        yield f"{path}.{name}", name, sub, name in req
        if isinstance(sub, dict):
            yield from _walk(sub, f"{path}.{name}")
            if isinstance(sub.get("items"), dict):
                yield from _walk(sub["items"], f"{path}.{name}[]")


def _depth(schema, d=0) -> int:
    if not isinstance(schema, dict):
        return d
    kids = list((schema.get("properties") or {}).values())
    if isinstance(schema.get("items"), dict):
        kids.append(schema["items"])
    return max([_depth(k, d + 1) for k in kids], default=d)


def check_tool(t: Tool) -> list[Finding]:
    f: list[Finding] = []
    add = lambda i, s, w, m: f.append(Finding(i, s, t.name or f"#{t.index}", w, m))
    if not NAME_RE.match(t.name):
        add("TS06", "high", "name", f"name {t.name!r} must match ^[A-Za-z0-9_-]{{1,64}}$ (OpenAI and Anthropic reject it)")
    desc = t.description.strip()
    if len(desc) < 20:
        add("TS01", "high", "description",
            "missing description" if not desc else f"description is only {len(desc)} characters; say what it does, "
                                                    "when to use it and what it returns")
    texts = [("description", t.description)] + [(p, (s or {}).get("description", "")) for p, _, s, _ in _walk(t.schema)
                                                if isinstance(s, dict)]
    for where, text in texts:
        if not text:
            continue
        hidden = _hidden_chars(text)
        if hidden:
            add("TS08", "critical", where, f"hidden Unicode characters ({', '.join(sorted(set(hidden))[:5])}): "
                                           "text the user can't see but the model reads")
        for rx, why in INJECTION:
            if rx.search(text):
                add("TS08", "critical", where, f"possible tool poisoning: {why} ({rx.search(text).group(0)[:60]!r})")
    s = t.schema
    if s and s.get("type") not in (None, "object"):
        add("TS09", "high", "$", f"top-level schema type is {s.get('type')!r}; tools need an object")
    props = s.get("properties") or {}
    for r in s.get("required") or []:
        if r not in props:
            add("TS03", "high", "$.required", f"required field {r!r} is not defined in properties")
    for path, name, sub, required in _walk(s):
        if not isinstance(sub, dict):
            add("TS09", "high", path, "property schema is not an object")
            continue
        typ = sub.get("type")
        types = typ if isinstance(typ, list) else [typ] if typ else []
        if not types and not any(k in sub for k in ("enum", "const", "anyOf", "oneOf", "allOf", "$ref")):
            add("TS09", "medium", path, "no type")
        for x in types:
            if x not in JSON_TYPES:
                add("TS09", "high", path, f"unknown type {x!r}")
        if "enum" in sub and not sub["enum"]:
            add("TS09", "high", path, "empty enum: no value can pass")
        if "array" in types and "items" not in sub:
            add("TS09", "medium", path, "array without items")
        if not sub.get("description") and "enum" not in sub and "const" not in sub:
            add("TS02", "medium", path, "no description: the model has to guess what goes here")
        if "string" in types and ID_LIKE.search(name) and not any(k in sub for k in ("enum", "pattern", "format")):
            add("TS04", "low", path, f"free-form string for {name!r}; add an enum, pattern or format")
    if props and s.get("additionalProperties") is not False:
        add("TS04", "low", "$", "additionalProperties is not false: invented arguments pass validation")
    if _depth(s) > 4:
        add("TS09", "low", "$", f"schema nests {_depth(s)} levels deep; models fill deep schemas poorly")
    words = re.sub(r"([a-z])([A-Z])", r"\1_\2", t.name).replace("-", "_").lower().split("_")
    first = (re.findall(r"[A-Za-z]+", desc) or [""])[0]
    verb = next((w for w in words + [first] if DESTRUCTIVE.match(w)), None)
    if verb:
        guarded = GUARD.search(t.description) or any(GUARD.search(n) for n in props)
        if not guarded:
            sev = "high" if verb.lower() in ("run", "exec", "execute", "shell") else "medium"
            add("TS07", sev, "name", f"side-effecting tool ({verb.lower()!r}) with no confirm/dry_run parameter or "
                                          "approval step described; gate it outside the model")
    return f


# ---- across tools -------------------------------------------------------------------------

SYNONYMS = {w: "get" for w in ("find", "search", "lookup", "look", "fetch", "retrieve", "query", "read", "list", "show")}
SYNONYMS.update({w: "delete" for w in ("remove", "erase", "purge", "destroy", "drop")})
SYNONYMS.update({w: "update" for w in ("edit", "modify", "change", "patch", "set")})
SYNONYMS.update({w: "create" for w in ("add", "new", "insert", "make")})


def _tokens(text: str) -> list[str]:
    words = re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", text).replace("_", " ").lower())
    stop = {"the", "a", "an", "to", "of", "and", "or", "for", "in", "on", "with", "by", "is", "it", "this", "that",
            "use", "tool", "returns", "return", "given", "from", "as", "be", "are"}
    words = [w[:-1] if w.endswith("s") and len(w) > 3 else w for w in words]  # crude plural folding
    words = [SYNONYMS.get(w, w) for w in words]
    return [w for w in words if w not in stop and len(w) > 2]


def confusable(tools: list[Tool], threshold: float = 0.6) -> list[Finding]:
    docs = [Counter(_tokens(f"{t.name} {t.name} {t.description}")) for t in tools]
    df = Counter(w for d in docs for w in d)
    n = len(docs)
    vecs = []
    for d in docs:
        v = {w: c * (math.log((1 + n) / (1 + df[w])) + 1) for w, c in d.items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1
        vecs.append({w: x / norm for w, x in v.items()})
    out = []
    for i in range(n):
        for j in range(i + 1, n):
            sim = sum(x * vecs[j].get(w, 0) for w, x in vecs[i].items())
            # Descriptions that point at each other ("use list_orders to find ...") are already disambiguated.
            refers = tools[j].name in tools[i].description or tools[i].name in tools[j].description
            if sim >= threshold and not refers:
                out.append(Finding("TS05", "medium", f"{tools[i].name} / {tools[j].name}", "description",
                                   f"descriptions are {sim:.0%} similar; say when to use each one instead of the other"))
    return out


def naming(tools: list[Tool]) -> list[Finding]:
    def style(n):
        return "snake" if "_" in n or n.islower() else "kebab" if "-" in n else "camel"
    styles = Counter(style(t.name) for t in tools if t.name)
    out = []
    if len(styles) > 1:
        out.append(Finding("TS06", "low", "*", "name", f"mixed naming styles: {dict(styles)}"))
    dup = [n for n, c in Counter(t.name for t in tools).items() if c > 1]
    for n in dup:
        out.append(Finding("TS06", "high", n, "name", "duplicate tool name"))
    return out


def token_estimate(tools: list[Tool]) -> int:
    import json
    return sum(len(json.dumps({"name": t.name, "description": t.description, "schema": t.schema})) for t in tools) // 4


def check_all(tools: list[Tool], max_tokens: int = 4000, similarity: float = 0.6) -> list[Finding]:
    found = [x for t in tools for x in check_tool(t)] + confusable(tools, similarity) + naming(tools)
    est = token_estimate(tools)
    if est > max_tokens:
        found.append(Finding("TS10", "low", "*", "all", f"tool definitions take about {est} tokens on every request "
                                                        f"(limit {max_tokens}); load tools per task"))
    return sorted(found, key=lambda x: (-SEV.index(x.severity), x.tool, x.id))
