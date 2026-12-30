# dsh-plugin-handoff-mem

**English** | [简体中文](README.zh-CN.md)

A zero-dependency ESM [Cordis](https://cordis.js.org/) plugin for **DeepSeek Harness (`@deepseek-ai/dsh`)** that bridges the local [`handoff-mem`](https://github.com/yclenove/handoff-mem) engine directly into DSH.

## What it adds to DeepSeek Harness

- **Dead-end-proof cold memory**: injects top-5 `active` locked decisions and `[DEAD_END / 禁区]` red lines into the system prompt (`order: 120`, cached by SQLite + WAL mtime/size so unchanged vaults spawn zero subprocesses). Stays silent and never creates a database in uninitialized folders.
- **4D cache-aware handoff sentinel**: evaluates context pressure, freeze zone, media wire load (`W5`), and Prompt Cache TTL from `AssembleContext.session` / telemetry. Silent in GREEN, warm-cache, and frozen-YELLOW turns; emits a single gentle handoff hint only on RED lines or cold-cache swap windows (with per-session cooldown). If a host build does not expose live session telemetry in `AssembleContext`, the sentinel stays silent and the model can invoke `handoff_session_status` explicitly at any time.
- **6 orthogonal native tools**: registers status, cold-memory search/detail/record, verbatim JSONL receipt search, and G1–G5 gated handoff creation via Cordis v4 sub-plugins (`inject: ['tools']` and `inject: ['systemPrompt']` mounted independently so neither service blocks the other).
- **Safe by construction**: pure Node.js 20+ built-ins (`dependencies: {}`), invokes `handoff-mem` strictly via `execFile` / `execFileSync` array arguments (zero shell interpolation), strict timeouts, fail-open fallback when `handoff-mem` is not installed yet, and reversible cleanup via `ctx.effect`.

## 2-step setup

### Step 1: Install the `handoff-mem` CLI core (pure Python 3.9+ stdlib)

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/yclenove/handoff-mem/main/install.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/yclenove/handoff-mem/main/install.ps1 | iex
```

### Step 2: Add this plugin to DeepSeek Harness

From npm (replace `web` with your target profile, e.g. `headless` or `desktop`):

```bash
dsh plugin --profile web add dsh-plugin-handoff-mem
```

Or directly from GitHub:

```bash
dsh plugin --profile web add "github:yclenove/dsh-plugin-handoff-mem#main"
```

Restart DSH (or reload the active profile) so the bundle patch takes effect.

## Tools registered

| Tool | CLI backing | Purpose |
|---|---|---|
| `handoff_session_status` | `handoff-mem status --json` | Score 4D session health & Prompt Cache warmth (`KEEP` / `TRIM` / `COMPACT` / `HANDOFF`) |
| `handoff_memory_search` | `handoff-mem search --json` | L1 search over active cold-vault records (superseded items filtered out by default) |
| `handoff_memory_detail` | `handoff-mem detail --json` | L2 full-body expansion and optional supersession lineage |
| `handoff_memory_record` | `handoff-mem record --json` | Record `decision`, `dead_end`, `preference`, `fact`, or atomically supersede an older ID |
| `handoff_receipt_search` | `handoff-mem receipt --json` | Zero-LLM verbatim JSONL transcript search & zoom with `@receipt:...` citations |
| `handoff_create` | `handoff-mem handoff --json` | Validate G1–G5 gates, publish a `<=150`-line snapshot, and return the Single-Line Pointer Seed |

## Configuration (`cordis.patch.yml`)

Default bundle patch shipped with the package:

```yaml
- insert:
    - id: plugin-handoff-mem
      name: dsh-plugin-handoff-mem
      config:
        role: "auto"
        cooldownSec: 900
        maxPromptChars: 1500
        autoWakeup: true
        autoSentinel: true
```

| Option | Default | Description |
|---|---|---|
| `role` | `"auto"` | Role profile (`auto`, `orchestrator`, `coding`, `visual`, `writing`, `ops`, `critic`). `auto` reads `.handoff-mem/config.json` or falls back to `coding`. |
| `cooldownSec` | `900` | Minimum seconds between repeated sentinel hints per session (bypassed on zone escalation or new compaction). |
| `maxPromptChars` | `1500` | Hard character cap for the injected system prompt section. |
| `autoWakeup` | `true` | Inject top-5 active decisions & dead-end red lines when `.handoff-mem/memory.sqlite3` exists. |
| `autoSentinel` | `true` | Emit a 1-line handoff hint when session telemetry crosses RED or cold-cache swap thresholds (respects Freeze Zone). |
| `cliPath` | *(auto)* | Explicit path to the `handoff-mem` binary (overrides `HANDOFF_MEM_BIN`, `HANDOFF_MEM_VENV`, default venv paths, and `PATH`). |
| `workspace` | *(process cwd)* | Default workspace root directory when not supplied by DSH `AssembleContext` or tool arguments. |
| `dbPath` | *(`<workspace>/.handoff-mem/memory.sqlite3`)* | Optional override path to the SQLite cold vault file. |
| `timeoutMs` | `8000` | Per-invocation CLI timeout in milliseconds (synchronous system-prompt hooks are capped at `2000ms`). |

## License & upstream

- License: [MIT](LICENSE)
- Core engine: [yclenove/handoff-mem](https://github.com/yclenove/handoff-mem)
