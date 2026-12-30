# dsh-plugin-handoff-mem

[English](README.md) | **简体中文**

面向 **DeepSeek Harness (`@deepseek-ai/dsh`)** 的零依赖 ESM [Cordis](https://cordis.js.org/) 插件，将本机 [`handoff-mem`](https://github.com/yclenove/handoff-mem) 引擎原生接入 DSH。

## 解决什么问题

- **防废方案复活的冷记忆唤醒**：当工作区存在 `.handoff-mem/memory.sqlite3` 时，在 System Prompt（`order: 120`）注入 Top-5 `active` 锁定决策与 `[DEAD_END / 禁区]` 红线，并按 SQLite + WAL 的 `mtimeMs + size` 缓存（库未变化时 0 次子进程）；未初始化冷库的项目严格返回空串，绝不偷偷建库。
- **四维缓存感知换窗哨兵**：自动兼容读取 `AssembleContext.session` 与遥测字段，综合评估上下文水位、冻结区、多模态重传流量（`W5`）与 Prompt Cache 窗口。绿灯、热缓存期及冻结区 YELLOW 严格静默，仅在跨入红线或非冻结冷窗换窗点且不在冷却期时附加 1 行温和建议。若当前宿主版本未在 `AssembleContext` 中传递实时遥测，哨兵保持静默，模型随时可显式调用 `handoff_session_status` 完成评估。
- **6 个正交原生工具**：通过 Cordis v4 独立子插件（`inject: ['tools']` 与 `inject: ['systemPrompt']` 各自挂载，互不阻塞）暴露会话评估、冷库检索/详情/记录、JSONL 原文回执检索，以及通过 G1–G5 门禁生成 `<=150` 行交接简报与一行接班种子。
- **零依赖安全桥接**：纯 Node.js 20+ 内置模块（`dependencies: {}`），全部使用 `execFile` / `execFileSync` 数组参数调用（无 shell 字符串拼接），带超时与 fail-open 兜底（未装 CLI 时返回友好安装提示，不崩坏 DSH 运行时），并通过 `ctx.effect` 实现可逆卸载清理。

## 2 步极速安装

### 第 1 步：一行安装 `handoff-mem` 核心（纯 Python 3.9+ 标准库）

**macOS / Linux：**

```bash
curl -fsSL https://raw.githubusercontent.com/yclenove/handoff-mem/main/install.sh | bash
```

**Windows (PowerShell)：**

```powershell
irm https://raw.githubusercontent.com/yclenove/handoff-mem/main/install.ps1 | iex
```

### 第 2 步：在 DeepSeek Harness 中加载本插件

通过 npm 安装（请按实际使用的 profile 替换 `web`，例如 `headless` 或 `desktop`）：

```bash
dsh plugin --profile web add dsh-plugin-handoff-mem
```

或直接从 GitHub 安装：

```bash
dsh plugin --profile web add "github:yclenove/dsh-plugin-handoff-mem#main"
```

安装完成后重启 DSH（或重载当前 profile）使 bundle patch 生效。

## 6 个注册工具速查

| 工具名 | 对应 CLI 命令 | 用途 |
|---|---|---|
| `handoff_session_status` | `handoff-mem status --json` | 评估四维会话健康度与缓存窗口，给出 `KEEP` / `TRIM` / `COMPACT` / `HANDOFF` 建议 |
| `handoff_memory_search` | `handoff-mem search --json` | L1 检索冷库 `active` 记录（默认自动过滤已被替代的旧决策） |
| `handoff_memory_detail` | `handoff-mem detail --json` | L2 展开指定 ID 的完整正文、原文回执与替代链（`lineage`） |
| `handoff_memory_record` | `handoff-mem record --json` | 写入 `decision` / `dead_end` / `preference` / `fact`，支持 `supersedes_id` 原子替代旧决策 |
| `handoff_receipt_search` | `handoff-mem receipt --json` | 零 LLM 检索本地 JSONL 对话原文并支持行号放大，返回 `@receipt:...` 精确引用 |
| `handoff_create` | `handoff-mem handoff --json` | 执行 G1–G5 门禁校验，发布 `<=150` 行交接快照并返回一行接班指针（Pointer Seed） |

## 配置项速查（`cordis.patch.yml`）

默认随包附带的 bundle patch 配置：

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

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `role` | `"auto"` | 角色预设（`auto` / `orchestrator` / `coding` / `visual` / `writing` / `ops` / `critic`）；`auto` 自动读取 `.handoff-mem/config.json` 或回退 `coding` |
| `cooldownSec` | `900` | 同一会话换窗提醒冷却时间（秒）；发生水位升级或新增压缩时自动穿透 |
| `maxPromptChars` | `1500` | System Prompt 注入文本的硬字符上限 |
| `autoWakeup` | `true` | 工作区存在 `.handoff-mem/memory.sqlite3` 时自动注入 Top-5 决策与死胡同红线 |
| `autoSentinel` | `true` | 开启四维换窗哨兵（绿灯、热缓存期及冻结区 YELLOW 严格静默） |
| `cliPath` | *（自动探测）* | 手动指定 `handoff-mem` 可执行文件路径（优先级高于 `HANDOFF_MEM_BIN`、`HANDOFF_MEM_VENV`、默认 venv 与 `PATH`） |
| `workspace` | *（当前工作目录）* | 当 DSH `AssembleContext` 或工具参数未提供工作区时的默认根目录 |
| `dbPath` | *（`<workspace>/.handoff-mem/memory.sqlite3`）* | 可选自定义 SQLite 冷库文件路径 |
| `timeoutMs` | `8000` | 单次 CLI 调用超时（毫秒；System Prompt 同步钩子上限自动收紧至 `2000ms`） |

## 开源协议与主仓

- 协议：[MIT License](LICENSE)
- 主引擎仓库：[yclenove/handoff-mem](https://github.com/yclenove/handoff-mem)
