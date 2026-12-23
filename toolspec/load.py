"""Normalise tool definitions from OpenAI, Anthropic and MCP formats."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class Tool:
    name: str
    description: str
    schema: dict
    source: str  # openai | anthropic | mcp
    index: int


class FormatError(ValueError):
    pass


def _one(d: Any, i: int) -> Tool:
    if not isinstance(d, dict):
        raise FormatError(f"tool #{i} is not an object")
    if d.get("type") == "function" and isinstance(d.get("function"), dict):
        f = d["function"]
        return Tool(str(f.get("name", "")), f.get("description") or "", f.get("parameters") or {}, "openai", i)
    if "input_schema" in d:
        return Tool(str(d.get("name", "")), d.get("description") or "", d["input_schema"] or {}, "anthropic", i)
    if "inputSchema" in d:
        return Tool(str(d.get("name", "")), d.get("description") or "", d["inputSchema"] or {}, "mcp", i)
    if "parameters" in d and "name" in d:  # legacy OpenAI "functions"
        return Tool(str(d["name"]), d.get("description") or "", d["parameters"] or {}, "openai", i)
    raise FormatError(f"tool #{i}: unknown format (keys: {', '.join(sorted(d)) or 'none'})")


def parse(data: Any) -> list[Tool]:
    if isinstance(data, dict):
        if "tools" in data:                      # MCP tools/list result or a request body
            data = data["tools"]
        elif "result" in data and isinstance(data["result"], dict):  # JSON-RPC envelope
            data = data["result"].get("tools", [])
        elif "functions" in data:
            data = data["functions"]
        else:
            data = [data]
    if not isinstance(data, list):
        raise FormatError("expected a list of tools")
    return [_one(d, i) for i, d in enumerate(data)]


def load(path: str | Path) -> list[Tool]:
    try:
        return parse(json.loads(Path(path).read_text(encoding="utf-8")))
    except json.JSONDecodeError as e:
        raise FormatError(f"{path}: invalid JSON ({e})") from None
