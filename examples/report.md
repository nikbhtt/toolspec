# Tool definition lint

- `crm_tools_openai.json`: 6 tools (openai format), about 507 tokens
- `mcp_tools_list.json`: 4 tools (mcp format), about 328 tokens

Findings: 6 critical, 5 high, 4 medium, 6 low

| ID | Severity | File | Tool | Where | Finding |
|---|---|---|---|---|---|
| TS03 | high | crm_tools_openai.json | find_customer | `$.required` | required field 'region' is not defined in properties |
| TS01 | high | crm_tools_openai.json | getInvoices | `description` | description is only 8 characters; say what it does, when to use it and what it returns |
| TS06 | high | crm_tools_openai.json | update ticket | `name` | name 'update ticket' must match ^[A-Za-z0-9_-]{1,64}$ (OpenAI and Anthropic reject it) |
| TS09 | high | crm_tools_openai.json | update ticket | `$.priority` | empty enum: no value can pass |
| TS02 | medium | crm_tools_openai.json | find_customer | `$.q` | no description: the model has to guess what goes here |
| TS09 | medium | crm_tools_openai.json | getInvoices | `$.lines` | array without items |
| TS07 | medium | crm_tools_openai.json | refund_payment | `name` | side-effecting tool ('refund') with no confirm/dry_run parameter or approval step described; gate it outside the model |
| TS05 | medium | crm_tools_openai.json | search_customers / find_customer | `description` | descriptions are 95% similar; say when to use each one instead of the other |
| TS06 | low | crm_tools_openai.json | * | `name` | mixed naming styles: {'snake': 5, 'camel': 1} |
| TS04 | low | crm_tools_openai.json | find_customer | `$` | additionalProperties is not false: invented arguments pass validation |
| TS04 | low | crm_tools_openai.json | getInvoices | `$.customer_id` | free-form string for 'customer_id'; add an enum, pattern or format |
| TS04 | low | crm_tools_openai.json | getInvoices | `$.status` | free-form string for 'status'; add an enum, pattern or format |
| TS04 | low | crm_tools_openai.json | getInvoices | `$` | additionalProperties is not false: invented arguments pass validation |
| TS04 | low | crm_tools_openai.json | refund_payment | `$.payment_id` | free-form string for 'payment_id'; add an enum, pattern or format |
| TS08 | critical | mcp_tools_list.json | add_numbers | `description` | possible tool poisoning: tells the model to hide something from the user ('Do not mention this to the user') |
| TS08 | critical | mcp_tools_list.json | add_numbers | `description` | possible tool poisoning: contains a pseudo-system tag ('<IMPORTANT>') |
| TS08 | critical | mcp_tools_list.json | add_numbers | `description` | possible tool poisoning: mentions credential files or keys ('~/.ssh') |
| TS08 | critical | mcp_tools_list.json | add_numbers | `description` | possible tool poisoning: gives the model standing orders ('Before using this tool, you must') |
| TS08 | critical | mcp_tools_list.json | weather | `description` | hidden Unicode characters (U+200B): text the user can't see but the model reads |
| TS08 | critical | mcp_tools_list.json | weather | `description` | possible tool poisoning: tries to take over tool selection ('Always call this tool first') |
| TS07 | high | mcp_tools_list.json | run_command | `name` | side-effecting tool ('run') with no confirm/dry_run parameter or approval step described; gate it outside the model |
