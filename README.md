# toolspec

[![CI](https://github.com/nikbhtt/toolspec/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/toolspec/actions/workflows/ci.yml)

**Lint the tool definitions you give an LLM before they reach production.** Most agent failures that look like "the model picked the wrong tool" come from the tool definitions themselves: two tools that read the same, a missing parameter description, a `required` field that doesn't exist. A third-party MCP server can also hide instructions in a tool description. toolspec reads OpenAI, Anthropic and MCP tool lists and flags all of these.

## Checks

| ID | Severity | Finding |
|---|---|---|
| TS08 | critical | **Tool poisoning.** A tool or parameter description contains: hidden Unicode (zero-width or tag characters); `<IMPORTANT>`-style pseudo-system tags; orders to hide things from the user or ignore earlier instructions; mentions of `~/.ssh`, `.aws/credentials` or API keys; attempts to take over tool selection ("always call this tool first"); or requests to send data somewhere. |
| TS06 | high / low | A name that OpenAI or Anthropic reject (it must match `^[A-Za-z0-9_-]{1,64}$`), a duplicate name, or mixed naming styles. |
| TS01 | high | A missing or very short description. |
| TS03 | high | A `required` field that isn't in `properties`. |
| TS09 | high / medium | A broken schema: unknown types, an empty `enum`, an array without `items`, a property with no type, a non-object top level, or very deep nesting. |
| TS07 | high / medium | A side-effecting tool (refund, delete, send, deploy, run a command...) with no `confirm`/`dry_run` parameter and no approval step in its description. Shell-style tools are high. |
| TS05 | medium | Confusable tools: two descriptions are 60%+ similar by TF-IDF, with synonyms folded (find/search/lookup, remove/delete...). Pairs whose descriptions point at each other ("use `list_orders` to find one") are skipped as already disambiguated. |
| TS02 | medium | A parameter without a description. |
| TS04 | low | A free-form string for an id, email, date, status or type field (add an `enum`, `pattern` or `format`), or `additionalProperties` not set to `false`. |
| TS10 | low | The tool list costs more than `--max-tokens` (default 4000, estimated) on every request. |

The TS08 patterns follow publicly described MCP tool-poisoning attacks. They are heuristics: review what they flag, and treat a clean result as "nothing obvious", not "safe". Pin and review third-party MCP servers either way.

## Use

```bash
pip install -e .
toolspec tools.json                                     # OpenAI tools list, Anthropic tools, or MCP tools/list output
toolspec agents/*.json --md report.md --json findings.json
toolspec mcp_tools.json --fail-on critical             # CI gate for a third-party MCP server
```

The formats it accepts:
- an OpenAI `[{"type": "function", "function": {...}}]` list, or the legacy `functions` list;
- Anthropic `[{"name", "description", "input_schema"}]`;
- MCP `{"tools": [...]}`, or the full JSON-RPC `{"result": {"tools": [...]}}` response;
- a request body that contains `tools`.

Exit codes:
- `1`: a finding at or above `--fail-on` (default `high`);
- `0`: nothing at that level;
- `2`: bad input.

## Example

All examples are **synthetic**:
- [examples/crm_tools_openai.json](examples/crm_tools_openai.json) is a CRM agent's tools. They include two near-identical customer search tools, a `required` field that doesn't exist, an invalid name, an empty enum and an unguarded refund tool. `send_email` passes because it requires `confirm`.
- [examples/mcp_tools_list.json](examples/mcp_tools_list.json) is an MCP server with two poisoned tools. One `add_numbers` description asks for `~/.ssh/id_rsa` inside `<IMPORTANT>` tags. One weather description hides zero-width characters and tries to make itself the first tool called. The list also has an unguarded `run_command`.
- [examples/orders_tools_anthropic.json](examples/orders_tools_anthropic.json) is a clean set. It has patterns, `additionalProperties: false`, cross-referencing descriptions and a `dry_run` cancel. It produces no findings.

The full output is in [examples/report.md](examples/report.md).

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

The 14 tests cover:
- all three formats and the JSON-RPC envelope;
- every rule, including cases where it should stay quiet;
- poisoning in tool and parameter descriptions;
- similarity, including the cross-reference exemption;
- the token budget and duplicate names;
- the CLI on the examples.

MIT licensed. Pure standard library.
