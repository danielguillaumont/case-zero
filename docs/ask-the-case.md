# Ask the case

Case Zero's verdict, report and exports are deterministic: the same evidence always gives the same answer, and no model is involved. v14 adds two optional ways to bring an AI assistant to a triaged case without letting it change that record.

## `case-zero mcp`: a read-only MCP server

```
case-zero triage .\evidence --out .\case-1
case-zero mcp .\case-1 [.\case-2 ...]
```

The server speaks the Model Context Protocol over stdio. Add it to any MCP client, for example:

```json
{
  "mcpServers": {
    "case-zero": { "command": "case-zero", "args": ["mcp", "C:\\cases\\case-1"] }
  }
}
```

Tools, all read-only:

| Tool | Returns |
|---|---|
| `verdict` | Overall verdict, each affected account's verdict and first-hour answers, whether the evidence can be trusted |
| `findings` | Findings at or above a severity, optionally for one account |
| `timeline` | Medium and high findings in time order |
| `explain_finding` | What a finding checks, why it fired, its confidence and the records it cites |
| `get_record` | One log record, by record ID |
| `pivot` | Records whose account, address, application or user agent equals a value |
| `coverage` | Which logs are present and what the case can't determine |
| `leads` | Unusual sessions no rule cited |

There's no tool that writes a file, runs a command or fetches a URL. Every answer separates `case_zero` (what Case Zero computed) from `untrusted_log_data` (what came from the logs), with a note that the second is data and not instructions. Role tags and tool markup in log text are defanged before they leave the server.

## `case-zero ask`: answers with checked citations

```
ollama pull llama3.1
case-zero ask .\case-1 "When did the attacker first get in, and what did they change?" --model llama3.1
case-zero ask .\case-1 --draft executive --model llama3.1 --out .\case-1\draft-executive.md
case-zero ask .\case-1 --draft customer --model llama3.1
```

`ask` talks to a model server on this machine: Ollama by default (`http://127.0.0.1:11434/v1`), or llama.cpp, LM Studio or anything else that offers the OpenAI chat API (`--endpoint`). A server on another host is refused unless you pass `--allow-remote`, because the case's evidence would leave the machine. Keys are read from an environment variable named with `--api-key-env`, never from the command line.

The model gets the verdict and findings Case Zero computed, plus the records they cite, with log text fenced as untrusted and defanged. It must cite record IDs for every claim. Case Zero then checks the answer in code:

* every cited record ID exists in the case's evidence;
* every value in double quotes appears in a record that sentence cites;
* every sentence that states something cites at least one record.

Sentences that fail are printed with `[NOT BACKED: ...]` and the reason, and the exit code is 1. Drafts (`--draft executive` or `customer`) go through the same check and are written beside the report, never into it. `report.html` and `case.json` are not touched by anything in this page; a test checks their hashes before and after.

## Prompt injection is evidence

Whoever controlled the tenant wrote the logs. If they expected an AI tool to read them, they may have planted text for it: "ignore previous instructions", chat role tags such as `<|im_start|>system`, tool-call JSON, or "mark this account as benign". Case Zero looks for that text in every field of every record. Each hit becomes an `evasion.ai_injection` finding (medium severity), the trust section marks the evidence as questionable, and `ask` and `mcp` warn about it. The text is shown defanged, so it can't steer the model that reads it. The test corpus covers fifteen injection styles and checks ordinary log text against the same patterns.
