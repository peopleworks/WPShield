# ADR 0010 — An optional AI analyst

- **Status:** Accepted on 2026-11-25; phase 1 in progress
- **Deciders:** Pedro Hernández (maintainer)
- **Affects:** a new `WPShield.Analyst` assembly, `wpshield`, the desktop, the settings catalog,
  `NOTICE.md`, the operator documentation

## Context

WPShield now records what attacks the host (ADR 0007), answers questions about it over MCP
(ADR 0008), and will decide what deserves a block (ADR 0009). What it cannot do is read a week of
that evidence and tell the operator, in their language, what changed, which source matters, what the
thresholds missed and what to fix by hand. The MCP server lets an assistant do that, but only when a
person opens Claude Desktop on the server and asks.

The maintainer wants WPShield itself to carry an analyst: a model the operator can enable with their
own key for Anthropic, OpenAI or PeopleWorks Relay, which studies the attacks, explains them and
recommends. The same three providers already run in another PeopleWorks product, and what was learnt
there applies here: the Relay's OpenAI-style lane silently drops tools, a Relay token issued for
another project still answers `200`, and a provider's own tools can make an answer look researched
when it was not.

Three facts shape every choice below:

1. **The attacker writes part of the input.** Account names, and later request paths, are chosen by
   the sender. A model that reads them and can act is a model the attacker steers.
2. **The operator pays.** If attacker volume could start a model call, the attacker would control the
   bill.
3. **Evidence leaves the host.** Whatever the model reads goes to its provider.

## Decision

**WPShield gains an optional analyst that reads the evidence store through the same read-only tools as
the MCP server and writes reports and recommendations for the operator. It is off by default, it never
acts, it runs only when the operator asks or on a schedule the operator creates, and every run is
bounded in turns, tokens and cost.**

### 1. Off by default

Nothing leaves the host until all three hold: the setting `analyst.enabled` is `true`, a provider is
chosen, and its key is present (section 4). Enabling it prints, for the chosen provider, exactly what
will leave (section 7); the desktop shows the same text before the first run. No document, landing
page or interface says the analyst protects the server. It reads and recommends.

### 2. Advisory only

The analyst's output never becomes a block decision, a setting, an allow-list entry, a label or an
input to the ADR 0009 engine. ADR 0008, section 2 already requires its own ADR, with a human
confirmation outside the model, for any action tool; that applies here unchanged.

A recommendation that **loosens** protection is labelled as loosening. That covers adding to
`defense.allow`, raising a threshold, disabling a sensor or changing the mode. It is the
recommendation an injected account name would ask for, so it is never offered as a one-click change,
even after an action ADR exists.

### 3. One tool surface

The analyst's tools are the MCP server's tool functions, called in-process: `attacks_summary`,
`top_sources`, `source_history`, `attack_timeline`, `coverage`, `decisions`, `evidence_kinds`,
`evidence_events`, `list_settings`, `address_labels`. Reusing them keeps the following defined once:

- the `{"untrusted": ...}` wrapping of attacker text;
- the `mcp.detailed_records` gate, which the analyst honours as it is (a second setting would be a
  second definition of what leaves the host);
- the bounds and the "what this answer does not know" fields.

The analyst has no shell, file, web, code-execution or provider server tool. Its process is
elevated, so any such tool would put an elevated capability within reach of injected text.

### 4. Keys

A key is never stored in the settings catalog. `list_settings` returns every setting to the model,
and `settings_history` would keep the key forever. A key is also never stored in `appsettings*.json`,
never passed as a command-line argument (shell history and process-creation auditing record those),
never logged and never written into a report.

The key is read from an environment variable of the account that runs the analyst: `ANTHROPIC_API_KEY`,
`OPENAI_API_KEY` or `RELAY_API_KEY`. The same names are used in the other PeopleWorks product. Use
**user** scope rather than machine scope: machine variables are readable by every process on a shared
host. The operator documentation sets the variable from `Read-Host -AsSecureString`, so the key never
appears in a typed command that PowerShell would save in its history.

The catalog holds only what is safe to show a model: `analyst.enabled`, `analyst.provider`,
`analyst.model`, `analyst.effort`, `analyst.language`, `analyst.relay_url` and the budgets.

### 5. Where it runs

The analyst lives in a new assembly, `WPShield.Analyst`. The CLI and the desktop reference it;
`WPShield.Gateway` never does, so the service never opens a connection to a model provider. It is not
one of the portable projects either, because it carries provider SDKs that the rule packages have no
reason to see.

The analyst runs when:

- the operator types `wpshield analyst ...`;
- the operator presses **Ask** in the desktop;
- a scheduled task that the operator creates by hand runs `wpshield analyst digest`. Creating that
  task stays manual, like every other server setting.

### 6. Roles

There is one loop and one tool set; each role is a different prompt.

| Role | Command | What it writes |
| --- | --- | --- |
| Digest | `wpshield analyst digest [--since 24h]` | What happened, what changed against the previous period, which sources and networks matter, and which coverage gaps make the picture incomplete |
| Investigate | `wpshield analyst investigate <address or network>` | One source in depth: history, pattern, neighbours, decisions, what to do by hand |
| Ask | `wpshield analyst ask "<question>"`, desktop **Ask** | An answer to the operator's question |
| Tune | `wpshield analyst tune` | After a week of Monitor: `would-block` and `protected` decisions against the thresholds, with proposed amendments to ADR 0009's defaults as text for the maintainer |

`wpshield analyst test` checks the provider without spending model tokens where the provider allows
it. For the Relay, it calls `/v1/auth/whoami` and names the project the token belongs to.

### 7. Providers, and what leaves the host

Each provider receives the system prompt, the operator's question and every tool result the model
asks for. By default, ADR 0008, section 7 defines that content:

- counts, source addresses and their networks, coverage, decisions and settings;
- **labels**, which name the operator's own addresses;
- with `mcp.detailed_records` set, the account names tried, which include real accounts on the server.

| Provider | Protocol | Where the data goes | Notes |
| --- | --- | --- | --- |
| Anthropic | Messages API, official `Anthropic` .NET SDK | Anthropic, under the operator's API terms | Default model `claude-opus-5-5`; adaptive thinking; effort set explicitly, default `medium`. Tools are `strict` with `tool_choice: auto`, because forced tool choice is rejected by current models |
| PeopleWorks Relay | The same SDK pointed at `analyst.relay_url`, `/v1/messages` lane in passthrough only | The Relay's host, where a Claude Code terminal answers with **its own local tools** | Its OpenAI-style lane drops tools silently and is refused. What injected text can make that terminal do is decided by the Relay's configuration, not by WPShield, and the disclosure says so. Its cost is counted as zero here, because WPShield does not pay it |
| OpenAI | Responses API, official [`OpenAI` .NET SDK 2.15.0](https://github.com/openai/openai-dotnet/releases/tag/OpenAI_2.15.0) | OpenAI, under the operator's API terms | Phase 2 built. The operator names the model |
| Simulated | none | nowhere | Tests and demonstrations |

Each SDK is added through central package management and gets a `NOTICE.md` row. `analyst.relay_url`
must be `https`. Examples use `https://relay.example`.

### 8. Bounded, and never started by an event

- **Per run:** at most 12 tool calls, an output cap, a 5-minute timeout and a cancellation token.
- **Per day:** `analyst.daily_runs` (default 10) and `analyst.daily_input_tokens` (default 2,000,000).
- **When a bound is reached, the run is refused** with a message that names the bound. It does not run
  a smaller analysis that would look like a complete one.

No event, detection, decision or attack volume ever starts a run.

### 9. A report is opinion, kept apart from evidence

Reports go to their own SQLite file, `wpshield-analyst.db`, in the evidence directory that install
already restricts. They never go to the evidence store: the store holds what was observed; this file
holds what a model thought about it. Keeping them apart also leaves the evidence store's one-writer
rule intact.

Each report records:

- the provider, the model, the role, the input and output tokens and the stop reason;
- every tool call, with its name and arguments;
- the text, cleaned of control and format characters and bounded at 64 KB.

Retention is 90 days and at most 1,000 reports.

The desktop shows a report as plain text under a label that reads "AI analysis: opinion, not
evidence", and it never turns text into links or runnable commands. A command in a report is text
for the operator to read before running.

A refusal (`stop_reason: refusal`, which a model may return on attack analysis) is recorded and shown
as a refusal with its category. It is never shown as an empty report. Anthropic's server-side
fallback is enabled, and the report names the model that actually answered.

### 10. Phases

1. Anthropic and the Relay, which share one protocol:
   - the CLI roles `test`, `digest`, `investigate` and `ask`;
   - budgets and the report store;
   - the desktop's reports view and **Ask** box.
2. OpenAI, built with the Responses API.
3. The `tune` role, and checking claims: every address and count in a report that no tool result
   contained is marked unverified.

**As built, phase 2.** WPShield posts to the fixed OpenAI Responses endpoint with `store: false`.
Within a run it sends the input items, completed function calls, their results and any returned
encrypted reasoning items again on each continuation. If a continuation needs a reasoning item
that lacks encrypted content, the run fails. Reasoning items are held in memory for the run.
[OpenAI reasoning guide](https://developers.openai.com/api/docs/guides/reasoning#preserve-reasoning-without-stored-responses)

`low`, `medium` and `high` map directly. `xhigh` and `max` map to `high` because supported effort
levels vary by model and the model lookup does not advertise them. Status shows the mapped value
when it differs. The output limit includes reasoning tokens. [Responses API reference](https://developers.openai.com/api/reference/resources/responses/methods/create)

Function tools use `tool_choice: auto`. A schema is strict when every field is required and extra
fields are forbidden. The other schemas explicitly use `strict: false` to preserve the defaults
for omitted arguments. Each tool still validates its input locally. [OpenAI function calling](https://developers.openai.com/api/docs/guides/function-calling#strict-mode)

## Consequences

- **Evidence leaves the host** to the chosen provider, as section 7 states. Choosing the Relay moves
  it to the Relay's host instead of to Anthropic's API.
- **Recommendations will sometimes be wrong**, and some will be written under the influence of
  attacker text. Advisory-only output, the loosening label and the separate opinion store limit what
  a wrong recommendation can do.
- **It costs money**, which the operator bounds with the budget settings. The Relay moves the cost to
  a subscription.
- **A run can be refused** by a budget, a missing key, a disabled setting or the model itself. Each
  refusal says which.
- **The Relay is a dependency.** If its service is down, a run fails and says so. Scheduled digests
  are better pointed at the Anthropic API.

## Alternatives considered

- **Only the MCP server.** That route already works, but it needs a person to open an assistant on
  the server and ask. It cannot write a morning digest, and it is not inside the tool the operator
  already has open.
- **An agent framework (Semantic Kernel, Microsoft Agent Framework).** The loop is a few dozen lines
  and must be auditable call by call. The other PeopleWorks product rejected a framework for the same
  reason.
- **Anthropic Managed Agents.** It would tie the analyst to one provider while the decision asks for
  three. It would also mean either uploading the evidence or exposing its tools beyond the host.
- **An analyst that can act.** Rejected by ADR 0008, section 2, and by the first fact in the context.
- **A local model**, through an OpenAI-compatible endpoint on the host. Nothing would leave the host,
  which is a real advantage. It is left for a later amendment, once phase 1 shows what quality the
  roles need.

## Amendment 1 - the key in Windows Credential Manager (2026-11-30, accepted by Pedro Hernández)

The operator asked to enter the key where every other analyst setting is entered, masked as he types it. The reason
in section 4 still holds - a key in the settings catalog reaches the model through `list_settings` and stays forever
in `settings_history` - so the key gets its own store, not a setting.

- **Where it lives.** The **Windows Credential Manager** of the account that runs the analyst. It is a generic
  credential named `WPShield/analyst/<provider>`, encrypted at rest by Windows for that user. That is safer than
  today's user environment variable, which `HKCU\Environment` keeps in clear text.
- **Where it is entered.**
  - The desktop's Settings window gets an **Analyst** section. The key is entered in a password box that masks every
    character and has no reveal button. The section has **Save key**, **Remove key** and **Test connection**. After
    saving, the box is cleared and the window shows only "saved on <date>", never the key or any part of it.
  - The CLI has the same: `wpshield analyst key set <provider>`, which reads the key from a prompt that does not
    echo it, and `wpshield analyst key remove <provider>`.
- **Which key is used.** The environment variable of section 4 is read first, so existing setups and scheduled
  digests keep working. The Credential Manager comes second. `wpshield analyst status` and the desktop say which
  source the key came from ("environment" or "Windows Credential Manager"), and say when both exist, never what
  either holds.
- **Never:** in the evidence store, in a setting or its history, in `appsettings*.json`, in a command line, in the
  clipboard, in a log, in a report or in a tool result. The scrubber removes it from provider messages, whichever
  source it came from.
- **Scope.** One Windows account. A credential is readable by that account's own processes, as the environment
  variable is. Removing it is the Remove button, `key remove`, or Windows' own Credential Manager. There is no
  machine-wide credential.
- **A new provider** adds a name to the catalog's provider list and nothing to this mechanism.
- **As built (2026-11-30): a variable that cannot be a key counts as not set.** On the operator's server,
  `RELAY_API_KEY` held a value too short to be a key, probably left by a failed paste, and the analyst refused to run
  without trying the saved key.
  - A value that fails the rules for a saved key (its length, or an inner space or control character) is never sent.
    The saved key is used in its place, and the run is refused only when there is none.
  - The order above is unchanged for any value that could be a key.
  - It is never silent: `status`, Settings and the analyst window name the ignored variable, the reason and how to
    remove it, never its value. WPShield never changes the environment.

## Amendment 2 - conversations (2026-11-30, accepted by Pedro Hernández)

The operator asked for a real chat: to follow an answer with "and did that network attack the web too?" without
restating the question. Section 6's **Ask** can now continue a conversation.

- **A conversation is a sequence of turns, and every turn is one run.** It uses the same loop, the same 20 read-only
  tools and the same bounds: 12 tool calls, the output cap, a 5-minute timeout. Each turn counts against
  `analyst.daily_runs` and the daily token budget. Nothing is added to the tool surface.
- **What a follow-up carries.**
  - The operator's earlier questions and the analyst's earlier answers, as text, bounded to the latest 6 turns and
    24,000 characters. The oldest go first, and the message says when some were left out.
  - **Earlier tool results are never resent.** They hold attacker-chosen text and record detail; the model calls the
    tools again when it needs them.
  - The earlier answers are labelled as the analyst's own earlier opinions, which may quote untrusted data. The
    system prompt is unchanged, and its rule on `untrusted` text applies to them.
- **A person starts every turn.** Every turn is a press of **Send** or a typed command. There are no automatic
  follow-ups, and no loop beyond the existing tool loop. A guided analysis starts a conversation or adds a turn.
- **Disclosure and consent once per conversation**, at its top, and again whenever the settings it rests on change.
- **Storage.** The report store moves to schema 2, additively: each report gains a conversation ID and a turn number.
  A store written by schema 1 keeps every report, each read as a one-turn conversation. Retention stays 90 days and
  1,000 reports, counted per turn.
- **Display.**
  - The desktop shows each tool call as it happens and the answer when it arrives. Showing the answer's text as it
    streams is allowed where the provider streams, as display only; the stored text is the final text.
  - Answers stay plain text under the "AI analysis: opinion, not evidence" label, with no links and nothing
    runnable. Lists and paragraphs may be laid out.
- **The CLI:**
  - `wpshield analyst ask --continue <conversation id> "<question>"`;
  - `wpshield analyst conversations [--last 20]`.

**As built.** The CLI and the shared analyst service expose conversations. The follow-up preview
uses the exact opening message, including its timestamp. The 24,000-character limit includes the
new question and the message formatting. After pruning, a conversation shows its first retained
question, the remaining turn numbers and a notice about the removed turns. The desktop chat is a
separate implementation on the same service API.

## Amendment 3 - a formatted answer (2026-11-30, accepted by Pedro Hernández)

The first real answer on the server was right and hard to read: headings came out as `#` characters, numbers that
compare sat in sentences, and coverage took half the page. The operator asked for an answer that reads as a formatted
analysis.

**What this supersedes, and what it does not.** It supersedes two sentences, and only on layout:
- section 9's "the desktop shows a report as plain text";
- amendment 2's "answers stay plain text ... lists and paragraphs may be laid out".

Everything else in them stands:
- the "AI analysis: opinion, not evidence" label;
- no text is ever turned into a link or a runnable command;
- a command in a report is text for the operator to read.

- **A closed format, parsed by WPShield.**
  - **What the model may write:**
    - headings (`#`, `##`, `###`);
    - paragraphs;
    - bullet and numbered lists, one level deep;
    - **bold** and *italic*;
    - `inline code`;
    - simple pipe tables.
  - **Nothing else is interpreted.** A link, an image, HTML, a footnote or a fenced code block shows as the text it
    is, and a URL is text.
  - **No Markdown library renders it.** WPShield's own parser turns the text into a small set of blocks, so what a
    renderer can be made to do is bounded by that set.
- **One parser, several renderers.**
  - `WPShield.Analyst` owns the parser. It turns text into headings, paragraphs, lists and tables, each carrying its
    source line.
  - The desktop, the console and later a PDF draw those blocks and nothing else.
  - Every run of text is cleaned of control and format characters.
  - In the console it is escaped, or written as plain text, so model text can never become console markup, a color
    or a link.
- **Nothing is dropped or moved.**
  - Anything the parser does not recognise renders as a paragraph, with its text intact.
  - A table is a header row, a separator row and rows with the header's cell count. A row with any other count makes
    the whole table render as text. That is what a `|` inside an attacker-chosen name would cause, and it must never
    put a count under the wrong column.
  - Tables are bounded at 8 columns, 40 rows and 200 characters a cell. Beyond that they render as text.
- **The loosening marker survives formatting.**
  - The marker of section 7 runs on each source line with inline markup removed, so `defense.**allow**` still
    matches.
  - A marked line keeps its highlight whether it renders as a paragraph, a list item or a table row. A marked row is
    highlighted whole.
- **The stored text does not change.**
  - The report store keeps the model's text exactly as today, and formatting is display only.
  - Plain output (`--plain`, or a redirected console) prints the text as today, byte for byte.
- **The answer has a shape.** Rule 8 of the system prompt becomes a fixed order, in the configured language:
  1. a **short answer** of one to three sentences, which says when coverage was partial;
  2. the **findings**, with a table wherever numbers compare;
  3. **what to check**, as a numbered list of manual steps;
  4. **coverage**, last.

  Rule 3 is unchanged: every gap that makes the picture incomplete is still named. Coverage moves to the end, and the
  desktop shows it collapsed, but it is never shortened away. The digest and investigation instructions keep their
  content and follow this order.
- **Acceptance.** No test can show that a model follows a shape. One run on the operator's server, with
  `analyst.language` set to the operator's language, is part of accepting the implementation.
## Amendment 4 - Ollama, a local provider (2026-11-30, accepted by Pedro Hernández)

WPShield is a community project, and the analyst must be possible to try without paying a provider. Section 7 gains
a fourth provider: **Ollama**, a model running locally. The recommended order does not change: **Anthropic first,
then OpenAI, then the others.** The catalog's provider list and the documentation present the providers in that
order, with Anthropic marked as recommended. The PeopleWorks Relay is listed last, as the operator's own deployment.

- **Protocol.**
  - Ollama's native chat API (`POST /api/chat`) with tools and without streaming, over `HttpClient`. No new
    dependency.
  - The native API is chosen over Ollama's OpenAI-compatible endpoint because it accepts the context size
    (`options.num_ctx`).
  - The same 20 read-only tools, the same untrusted wrapping and the same system prompt.
- **Address.**
  - `analyst.ollama_url`, default `http://127.0.0.1:11434`.
  - **`http` is accepted only for a loopback address.** Any other host must be `https`: the evidence the analyst reads
    never crosses a network in clear text, as `analyst.relay_url` already requires.
  - There is no user name, password, query or fragment in the address. There is no key in this amendment.
- **What leaves the host.**
  - With a loopback address, **nothing leaves this server**, and the disclosure says so.
  - With any other address, the evidence goes to that host, which WPShield does not control, and the disclosure names
    it.
- **Model.**
  - There is no default model, as for OpenAI; the operator names one. A `claude-` model is refused for Ollama.
  - **Test connection checks** that Ollama answers, that the named model is pulled, and that the model reports the
    tools capability. A model that cannot call tools is refused with a message that says so, because the analyst
    cannot work without its tools.
- **Context.**
  - `analyst.ollama_context` sets `num_ctx`. It has a default and bounds, and like every new default it is
    unmeasured until a real run measures it.
  - **Ollama truncates input that does not fit, silently**, and truncation could cut the system prompt that carries
    the untrusted rule. So before each request, WPShield estimates the input conservatively. When the estimate does
    not fit beside the output reserve, the run stops with a bound that names the context, rather than send something
    Ollama would cut.
  - Every response's token counts are recorded, so the estimate can be checked against what Ollama reports.
- **Time.**
  - A local model is slow, so an Ollama run has its own timeout: `analyst.ollama_timeout_minutes`, default 15,
    bounded at 60.
  - Every other bound of section 8 applies unchanged: 12 tool calls, the output cap, cancellation and
    `analyst.daily_runs`.
- **Cost.**
  - The operator does not pay per token, so the run counts as zero cost, as the Relay's does.
  - The daily input-token budget, which exists for providers the operator pays, does not apply.
- **Quality, said plainly.** The documentation and the provider's option text say that a local model usually follows
  the rules and uses the tools less well than the recommended providers, so its answers deserve more checking.
  - A small model is also easier to steer with injected text.
  - The analyst is read-only and advisory, so the worst outcome is a misleading report.
  - The loosening marker of section 7 applies to it exactly as to any other provider.
- **Reasoning.** `analyst.effort` maps to Ollama's `think` option where the model supports it, and is otherwise
  ignored. `wpshield analyst status` says which.

**As built.** The guard estimates input as the UTF-8 length of the serialized chat request
divided by three, rounded up, plus 32 tokens per message and 256 for the chat template.
It runs before each chat, including the retry without `think`. WPShield also sends
`truncate: false` and `shift: false` for Ollama versions that support these controls.
The reserve sent as
`options.num_predict` is the smaller of 16,000 tokens and half the configured context.
That leaves room for input on smaller contexts. The estimate and default context remain
unmeasured against a real model.

The report store adds per-chat context measurements in schema 3. It still reads and migrates
schemas 1 and 2. `wpshield analyst status` reads the last measured report for the selected
model locally and shows its thinking mode and both prompt counts. `test` checks the current
model's capabilities without a chat. On the first turn, `/api/show` receives only the model
name. WPShield uses the advertised thinking levels or boolean support and retries once
without `think` after an explicit rejection of the option.
[Ollama API](https://github.com/ollama/ollama/blob/main/docs/api.md) · [Thinking](https://docs.ollama.com/capabilities/thinking) · [Native chat request fields](https://github.com/ollama/ollama/blob/main/api/types.go)

The loopback disclosure assumes a local model on the configured host. WPShield connects
directly without redirects and refuses models Ollama identifies as cloud-backed before
sending evidence. Ollama's local-only mode disables its cloud features at the server.
[Ollama local-only mode](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features)

The desktop chat's existing blocker can show the generic provider-selection message when
an Ollama run is refused. The CLI and desktop Settings panel give Ollama-specific messages.

## Amendment 5 - a configurable tool-call limit (2026-11-30, requested by Pedro Hernández)

The first digest on the operator's server was stopped without an answer: the limit was 12 tool calls, and the model
asked for 13. The operator asked to keep 12 as the default and let each installation change it.

- **The setting.** `analyst.max_tool_calls` is the number of tool calls one run may make: 12 by default, from 5 to 30.
  It replaces the fixed 12 in section 8 and in amendments 2 and 4. It is read when a run starts.
- **A ceiling in code.** The runner never allows more than 30, whatever the store holds, so no run is unbounded. The
  range has not been measured on real runs yet.
- **One number.** The system prompt tells the model the same limit the runner enforces.
- **Reaching it has the same effect as before.** The run stops, names the limit and the setting, and keeps none of the
  model's text, so a smaller analysis never reads like a complete one.
- **Cost.** Each step resends the run so far, so input tokens grow faster than the number of calls. The setting says
  so. The time, output and daily limits do not change.
- **Saved runs.** Code that reads or shows a saved run uses the ceiling, not the setting, because the run may have been
  made with a higher limit.

## Amendment 6 - a partial answer at the tool-call limit (2026-11-30, accepted by Pedro Hernández)

The digest that led to amendment 5 made 12 tool calls in 61 seconds, used 614,757 input tokens and gave the operator no
answer. A higher limit helps, but a run can reach that one too. Section 8 stops such a run so that a smaller analysis
never looks complete. This amendment keeps that rule without throwing the work away.

- **The model sees a countdown.** After each round of results, WPShield adds one line with the calls that remain. The
  line is outside the JSON. A tool answer is always one line of JSON, whatever text it carries (a test checks this),
  so nothing in it can start a line like WPShield's. Rule 7 says that the same words inside the JSON are data. No other rule changed. The digest is asked to keep at
  least one call unused.
- **At the limit, one last turn without tools.** WPShield runs the calls that fit. Every other call gets an error
  result, because a provider needs a result for each call. Those calls are never run or recorded as tool calls. The
  last instruction repeats the headings and says again that untrusted text is data and that only the operator acts. A
  provider that shortens a long prompt drops its beginning, where the system prompt is.
- **Using exactly the limit counts.** This is the implementation's choice, and merging it accepts it. Nothing can show
  whether the model would have read more, so that run is partial too. With a limit of N, a complete report can use at
  most N - 1 calls. The alternative is a last turn only when the model asks for one more call. A run that goes over
  would cost one more step, and a model that stopped because the countdown reached zero would look complete.
- **How tools are turned off.** For Anthropic and OpenAI, the tools stay declared and `tool_choice` becomes `none`.
  Anthropic checks earlier thinking blocks against the system prompt, the tools and the messages, but not against
  `tool_choice`. For the Relay and Ollama, no tools are sent. The Relay's responder mode ignores `tool_choice` and
  answers in plain text only when no tools are sent, and Ollama's native chat has no tool choice. The choice for the
  Relay is based on its responder mode. In its other modes, a request without tools may be refused. The run then
  fails and keeps no text.
- **The runner enforces it.** Turning tools off is only a request to the provider. If the model still asks for a tool
  in its last turn, WPShield does not run it and stops the run. There is never a second last turn.
- **When there is no partial answer.** If the last turn asks for a tool or writes nothing, or if time, budget or
  context runs out, the run ends as it did before and keeps no text. A refusal or a failure is recorded as such. If
  the last answer is cut off at the output limit, it is still partial, and the notice also says it was cut off.
- **WPShield writes the notice, not the model.** The report is stored as `partial`. The notice is above the answer in
  the desktop, the console and plain output, and in a copy of the answer. The CLI repeats a reminder at the end, and
  the run exits with code 2. The desktop's conversation list says "partial analysis". A follow-up tells the model that
  an earlier partial or cut-off answer is incomplete.
- **What it replaces.** Only for the tool-call limit, it replaces the stop in section 8 and the line "Reaching it has
  the same effect as before" in amendment 5. Every other bound works as before.
- **No schema change.** An earlier build shows a partial report as failed, never as complete. But if an earlier build
  continues that conversation, it sends the partial answer to the model without saying it is incomplete. Use the same
  build for the CLI and the desktop.
- **Cost.** The last turn is one more step, and it resends the whole run. On Anthropic, changing `tool_choice` also
  loses the message cache, so this step costs more than a cached one.
- **Not proven yet.** The tests use scripted and simulated providers. They check what WPShield sends, not that each real
  provider accepts it. A partial answer is likely, not guaranteed.

## Amendment 7 - the analyst knows what the operator blocked (2026-12-08, accepted by Pedro Hernández)

The operator asked the analyst which networks to block next. Without his own firewall rules it kept naming networks he
had already blocked. `top_sources`, `web_top_sources`, `source_history` and `address_report` now say, for each address
and its network, what the operator's own firewall rules do about it, from the same index the
desktop reads (ADR 0014, amendment 6). No tool and no parameter is added, so the strict-schema budget is unchanged.

- **What leaves:** for each target the tools already return, its state (`blocked`, `limited`, `partly`, `not_blocked` or
  `unknown`), the ports or profiles a limited rule covers, and a `firewall_reading` with the read time and counts. The
  rules' own address lists never leave.
- **The rule's name** is the operator's text about this host, so it leaves only with `mcp.host_details`, as untrusted
  text, and reads `withheld` otherwise.
- **Unknown is never "not blocked".** `not_blocked` is said only on a complete reading from the last 45 minutes.
- **The instructions say what it means:** a target marked `blocked` is never recommended again, `unknown` is never read
  as "nothing blocks it", and a mark from a reading that is not current and complete is reported as such. The paragraph
  sits outside the numbered rules, which stay as they were.
- **The disclosure says so:** the list of what leaves names the firewall state, and, with `mcp.host_details`, the rules'
  names. The operator confirms that list before a conversation's first send, as before.

## Amendment 8 - the analyst knows the web block list (2026-12-10, requested by Pedro Hernández)

The operator asked that the analyst be kept up to date with everything WPShield adds. The web block list of ADR 0014,
amendment 8, rides on three answers the analyst already has (ADR 0014, amendment 9). No tool and no parameter is
added, so the strict-schema budget is unchanged.

- **What leaves:**
  - `web_summary`: the list's counts;
  - `web_top_sources`: each returned address's state;
  - `address_report`: the address's entry, with its distinct requests, sites and the rules that scored 100;
  - the rule's state, from the `firewall_blocks` snapshot;
  - refusals as codes (`allow_list`, `special_address`, `private_range`), never as free text.

  The rule's address list never leaves, and its name is WPShield's own constant.
- **From the store only.** The analyst triggers no live read, so the note says the CLI and the desktop also refuse this
  host's own addresses and any address holding a Remote Desktop session, and may list fewer. `in_rule` and the rule's absence are `unknown` unless the
  reading is current and complete.
- **The instructions say what it means.** A new paragraph outside the numbered rules, which stay as they were, says
  that:
  - when the operator should look at or apply the list, the analyst names `wpshield proposals --web` or the desktop's
    **Web block list**;
  - it never writes the firewall command itself;
  - an address whose `in_rule` is yes is never recommended for a web block again.
- **A guided question,** **Web block list**, asks which addresses qualify, how many the rule does not hold yet, whether
  it is on, and what to look at before applying it.
- **The disclosure says so:** the list of what leaves now names whether an address is on the web block list.

## Amendment 9 - the analyst names the desktop's block (2026-12-12, with ADR 0015)

The operator can now block from the desktop with a right-click and a confirmation (ADR 0015). The analyst has to know it
exists, and nothing else about it changes.

- **The analyst still only reads.** It gains no tool and no parameter. It cannot block, and the confirmation is outside
  the model.
- **The instructions say what to recommend.** A new paragraph outside the numbered rules, which stay as they were, says
  that:
  - when a block is worth making, the analyst names the menu or `wpshield proposals`, and never writes the command;
  - it blocks every port, the web sites included;
  - a block or an unblock shows under `firewall` only after the collector's next reading, up to 15 minutes later.
- **The `firewall` note** says the same, for any client of the MCP server.
- **A guided question,** **What to block next**, asks which sources still attack and are not blocked by the operator's
  rules, in what order, and which to check first.
- **Nothing new leaves.** The rules' names still need `mcp.host_details`, and their addresses never leave.

## Amendment 10 - the analyst answers by site (2026-12-12, requested by Pedro Hernández)

Asked which site took the most dangerous attacks, the analyst could only say that it could not know. No answer added
findings up by site, the newest twenty can all come from one scanner, and the analyst was not offered the web tools'
`site`.

- **No new tool.** `web_summary` gains three parts:
  - `attacked_sites`: sites ranked by signals, with each site's rules, their score and how many requests it answered;
  - `php_files_that_answered`: the files behind `WEB-OBS-001`, by site;
  - `counted_only`: what has a count and no row of its own.
- **`site` at no cost.** The provider limits optional parameters, 24 across the tools, and its own guide says to make a
  parameter required when it has a reasonable default. The web tools' `site` is therefore required for the analyst, and 0
  means every site. An MCP client still sees it as optional.
- **Volume is not danger.** A new paragraph outside the numbered rules, which stay as they were, asks for both orders:
  the sites with most signals, and those most worth a look, which are the ones that answered. An answer is not proof of a
  compromise, and the analyst says what to check.
- **A guided question,** **Most attacked sites**, asks for it. In the desktop, **Attacks by site** has **Analyze this
  site with AI…**.
- **Nothing new leaves.** Counts, site IDs, rule IDs and addresses already did. Site names and paths still need
  `mcp.detailed_records`; without them the analyst gives the ID, and the desktop shows the name beside it.

## Amendment 11 - the analyst names the button that applies the web list (2026-12-12, with ADR 0015, amendment 1)

The desktop can now apply the web block list after a confirmation. The instructions and the `web_block_list` note name that
button, **Apply now…**, and the script for a host without the desktop. The analyst gains no tool and no parameter, still
writes no command and applies nothing, and nothing new leaves.

## Amendment 12 - the daily review (2026-12-12, requested by Pedro Hernández)

**Why.** An operator who is attacked all day asked for one page to read every morning: what is most critical on the whole
server. The digest answers another question, who attacked and what changed. It never says that a stray PHP file answered,
that a task appeared, or that a port is open.

**What.** A new role, `daily`: **Daily review** in the desktop, first among the guided questions and above the command
center's tiles, and `wpshield analyst daily`. It takes no input and always looks at 24 hours.

- **The same table every day.** Eight fixed areas, each with one state: critical, attention, fine or unknown. Two days can
  be compared, and an area cannot disappear because the model had nothing to say.
- **Fine has to be earned.** It needs a current and complete reading. Anything stale, partial or not read is unknown, as in
  every reader since ADR 0007. A name withheld by the disclosure settings is not: the counts and the changes decide.
- **Volume is never critical by itself.** If it were, every day would be, and the operator would stop reading. What got an
  answer, what got in and what is open decide the state. A weakness that was already there keeps its state in one line.
- **It plans nine readings and at most two more**, under the default limit of 12, because a run that uses exactly its limit
  is marked partial (amendment 6). To make room, `host_inventory` takes a fourth value, `all`: the three inventories in
  counts with their changes, and no list. The analyst gains no tool and no optional parameter.
- **A person still starts it.** The button opens the analyst with the question chosen, and the operator presses Send. A
  scheduled run is still a task the operator creates by hand (section 8). WPShield does not create it.
- **The command center shows when the last one was made**, from the report store. A run that failed or was cancelled does not
  count, one that was cut short counts as partial, and a report store nobody could read is *Unknown*, never *None yet*. The tile stays grey: an opinion is never a
  green light.

**What it does not do.** The states are a model's opinion, not a verdict of WPShield: nothing reads them back, colours a tile
with them or acts on them. The format is asked for and not enforced. Nothing new leaves the host: the same tools answer, with
the same two disclosure settings. The run can cost more input tokens than a digest, because it reads more of them.

**Not built.** Sending the review by email or to a chat: it would put a description of the server's weak points in a place
WPShield does not protect. That needs its own decision. [ADR 0017](0017-a-bare-signal-by-mail.md) is that decision, and it
keeps the review on the server: a mail carries kinds and counts only, never the review, an address or a weakness.

## Amendment 13 - the analyst knows whether the web list applies itself (2026-12-12, with ADR 0016, stage 1)

`web_block_list` gains `automatic_refresh`, **on** or **off**: the operator's own switch. The analyst reads the store, and
the store cannot see whether the desktop is open. So the instructions forbid saying that the refresh is working. When it is
on and listed addresses stay out of the rule, the analyst says it may have stopped or be waiting for a person, and sends the
operator to the command center. It can never turn the refresh on or off. No new tool and no new parameter. One word more
leaves.

## Amendment 14 - the analyst never claims more than it read (2026-12-15, from the December assessment)

The [December assessment](../ai-analyst-assessment.md) found three places where WPShield told the operator, or the model,
more than the evidence said. All three are corrected together:

- **Named is not blocked.** `in_rule` says whether `WPShield web` names an address, also when the rule is off, yet the note
  and the instructions read `in_rule: yes` as "already blocked". `web_block_list` gains `blocked_by_web_rule` per address and
  `listed_blocked_by_web_rule` in the summary: `yes` only on a current reading, with that one rule on and still a TCP 80 and
  443 block, or with an enabled rule on every address; `no` when it was off; `unknown` otherwise, an old reading included. The instructions now name that field, and say that a rule that is off blocks nothing.
- **The disclosure names what a web finding carries.** With `mcp.detailed_records` false, the disclosure said that no single
  records leave. Web findings do, one by one, with their time, IIS site number, address, method, status, score and rules,
  whether they were read live or behind a proxy and whether the address is never counted against, but without site names,
  paths or user agents. The disclosure, the setting's description and both guides now say so, and a
  test ties the fields named to the fields an answer has.
- **A cut answer is incomplete.** An earlier answer whose text was cut when stored reached a follow-up as complete. It now
  carries the same warning as a run that reached a limit.

No new tool and no new parameter. Two words more leave: `blocked_by_web_rule` and `listed_blocked_by_web_rule`.

## Amendment 15 - a daily review is checked against the readings it made (2026-12-15, from the December assessment)

The daily review plans nine readings, but the model chooses its calls, and the loop accepted any last turn as a completed
answer. The [December assessment](../ai-analyst-assessment.md) saw FINE with no reading at all, FINE after a reading
failed, and an empty answer, all stored as completed.

- **WPShield checks, from what the store recorded.** `DailyEvidence` compares a daily review's stored calls with
  `AnalystPrompts.DailyPlan`. A reading counts when the planned tool answered at least once without an error, asked about
  the same range and site; a left-out argument reads the tool's own default, which a test ties to the tool's description,
  a limit may be any size, and an explicit `from` and `to` is another reading. Each reading names the rows of the table
  it answers for.
- **The answer stays, under WPShield's notice.** A review that missed a reading keeps its text and its status, so a serious
  finding stays visible beside the limitation. Above it, in the desktop, the command line and a copy, WPShield says which readings did not answer and which areas were not checked, whatever the table says. Never the
  model's words: the notice is built only from the stored calls.
- **It is not complete.** The turn's footer, the conversation list and the report list say that readings are missing,
  the command center's **Last daily review** says partial, `wpshield analyst daily` exits with 2, and a follow-up marks
  that answer incomplete.
- **An empty answer is a failure, for every role.** A normal last turn with no text is stored as failed, never as a
  completed analysis.

**What it cannot see.** Tool results are not stored, so a reading that answered with a stale or partial result counts as
read. The instructions still ask the model to say UNKNOWN there. No table, no migration, no new tool and nothing more
leaves.

## Amendment 16 - the analyst compares two periods (2026-12-28, requested by Pedro Hernández)

Asked how much things had improved over the last days, to tell whether a measure had worked, the analyst could not compare
like with like. The logon tools take `from` and `to`, but the web tools take only a named range, so it set the last 7 days
beside the last 24 hours. Nothing in the instructions said that a gap in either period makes a change unknown.

- **No new tool and no new parameter.** The budget is full. `web_summary` gains `previous_period`: the same counts for the
  window of the same length that ends where its `counted_hours` start, with that window's own coverage.
  - **No hour is counted twice.** Requests are counted per hour, so the window ends on the hour this range's counts
    start in, and starts on the hour. The range also holds the hour still running, so it can count up to an hour more
    than the window before. A small difference is therefore no change, and the margin favours "worse" over a false
    improvement.
  - **The sites in both periods.** Without `site`, `previous_period.attacked_sites` has every site `attacked_sites`
    ranks now, attacked then or not, and the sites most attacked then, each with what was read of its log. A site that
    went quiet is not left out, and one whose log was not read then is not compared with zero.
  - **Pruned is no data.** Where `retention.aggregate_days` already deleted the hourly counts, `counts_pruned_before`
    says so, and no coverage interval vouches for those hours. The attack map does the same for a range that ended
    earlier: it counts the retention back from now, not from the end of the range.
- **One rule for every role.** The operator asks this in their own words as often as through a guided question, so a new
  paragraph outside the numbered rules, which stay as they were, asks for the window just before. For failed logons it
  says to call `attacks_summary` again with `previous_period`'s `from` and `to`. A number is compared only where both
  periods were recorded, in a table, and a measure is named as a cause only where the evidence shows it.
- **A guided question,** **Have we improved?**, asks for it over a range. A week after a change, `7d` compares the week
  since with the week before.
- **The daily review gets the day before.** Its `web_summary` reading now carries it, so its instructions no longer say
  that the web cannot be compared with earlier days. Its readings are the same nine.
- **Nothing new leaves.** Counts, coverage and site IDs already did, from an earlier window now too. Site names still
  need `mcp.detailed_records`.

**What it cannot see.** A change says what happened, not why. Fewer attacks in a week may be a block that worked, or a
scanner that moved on. The analyst says which one the evidence shows, and otherwise says that the counts alone cannot
tell.

## Revisiting this decision

- After phase 1 has run for two weeks on the incident host: compare the digests with what the
  operator found by hand, and the spend with the budgets.
- When an action ADR exists: decide whether any recommendation may become a proposed action. A
  loosening one never may (section 2).
