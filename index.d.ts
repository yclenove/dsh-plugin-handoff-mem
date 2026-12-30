export type HandoffMemRole =
  | 'auto'
  | 'orchestrator'
  | 'coding'
  | 'visual'
  | 'writing'
  | 'ops'
  | 'critic';

export type HandoffMemRecordKind =
  | 'decision'
  | 'dead_end'
  | 'preference'
  | 'fact'
  | 'handoff';

export type HandoffMemHarness =
  | 'dsh'
  | 'antigravity'
  | 'claude-code'
  | 'codex'
  | 'cursor'
  | 'cline'
  | 'opencode';

export type HandoffMemExternalOpStatus = 'SUCCESS' | 'FAILED' | 'UNKNOWN' | 'PENDING';

export interface HandoffMemExternalOp {
  op_id?: string;
  action: string;
  status?: HandoffMemExternalOpStatus;
  receipt?: string;
  retryable?: boolean;
}

export interface HandoffMemInstallCommands {
  readonly posix: string;
  readonly windows: string;
  readonly docs: string;
}

export interface HandoffMemTelemetry {
  role?: HandoffMemRole;
  harness?: HandoffMemHarness;
  scanPath?: string;
  scan_path?: string;
  transcriptPath?: string;
  transcript_path?: string;
  sessionPath?: string;
  session_path?: string;
  contextPct?: number;
  context_pct?: number;
  contextTokens?: number;
  context_tokens?: number;
  contextLimit?: number;
  context_limit?: number;
  turns?: number;
  effectiveTurns?: number;
  effective_turns?: number;
  idleSec?: number;
  idle_sec?: number;
  compactCount?: number;
  compact_count?: number;
  w5Mib?: number;
  w5_mib?: number;
  b10Mib?: number;
  b10_mib?: number;
  mediaCount?: number;
  media_count?: number;
  driftCount?: number;
  drift_count?: number;
  cacheTtlSec?: number;
  cache_ttl_sec?: number;
  freeze?: boolean;
  sessionId?: string;
  session_id?: string;
  nowMs?: number;
}

export interface HandoffMemConfig {
  /** 显式指定 handoff-mem CLI 可执行文件路径。 */
  cliPath?: string;
  /** 默认角色预设（auto 会读取工作区 .handoff-mem/config.json 或回退到 coding）。 */
  role?: HandoffMemRole;
  /** 换窗哨兵冷却秒数（默认 900）。 */
  cooldownSec?: number;
  /** System Prompt 注入的最大字符预算（默认 1500）。 */
  maxPromptChars?: number;
  /** 是否自动唤醒工作区已初始化冷库中的 Top-5 决策与死胡同红线（默认 true）。 */
  autoWakeup?: boolean;
  /** 是否开启四维缓存感知换窗哨兵（默认 true）。 */
  autoSentinel?: boolean;
  /** 默认工作区目录。 */
  workspace?: string;
  /** 可选自定义 SQLite 冷库文件路径。 */
  dbPath?: string;
  /** 单次 CLI 调用超时时间（毫秒，默认 8000；System Prompt 同步路径自动收紧至 <= 2000ms）。 */
  timeoutMs?: number;
  /** 可选默认遥测上下文。 */
  telemetry?: HandoffMemTelemetry;
  /** 可选时间函数（便于测试冷却窗口与负缓存）。 */
  now?: () => number;
}

export interface HandoffMemCliResult<T = unknown> {
  ok: boolean;
  unavailable?: boolean;
  aborted?: boolean;
  timedOut?: boolean;
  binary?: string;
  exitCode?: number | null;
  data?: T;
  raw?: string;
  stderr?: string;
  error?: string;
  install?: HandoffMemInstallCommands;
  hint?: string;
}

export interface HandoffMemToolResult {
  ok: boolean;
  unavailable?: boolean;
  aborted?: boolean;
  gate_failed?: boolean;
  error?: string;
  install?: HandoffMemInstallCommands;
  hint?: string;
  [key: string]: unknown;
}

export interface HandoffMemBridgeStats {
  asyncSpawns: number;
  syncSpawns: number;
  wakeupCacheHits: number;
  negativeCacheHits: number;
}

export interface HandoffMemBridge {
  readonly config: Required<
    Pick<
      HandoffMemConfig,
      'role' | 'cooldownSec' | 'maxPromptChars' | 'autoWakeup' | 'autoSentinel' | 'timeoutMs'
    >
  > &
    HandoffMemConfig;
  readonly stats: HandoffMemBridgeStats;
  clearCaches(): void;
  resolveBinary(): string;
  resolveRole(role?: string, workspace?: string): string;
  resolveDbPath(workspace: string): string;
  hasColdDb(workspace: string): boolean;
  run(
    args: string[],
    options?: { timeoutMs?: number; signal?: AbortSignal; cwd?: string },
  ): Promise<HandoffMemCliResult>;
  runSync(
    args: string[],
    options?: { timeoutMs?: number; cwd?: string; useNegativeCache?: boolean },
  ): HandoffMemCliResult;
  sessionStatus(
    params?: Record<string, unknown>,
    options?: { signal?: AbortSignal; workspace?: string },
  ): Promise<HandoffMemToolResult>;
  memorySearch(
    params?: Record<string, unknown>,
    options?: { signal?: AbortSignal; workspace?: string },
  ): Promise<HandoffMemToolResult>;
  memoryDetail(
    params?: Record<string, unknown>,
    options?: { signal?: AbortSignal; workspace?: string },
  ): Promise<HandoffMemToolResult>;
  memoryRecord(
    params?: Record<string, unknown>,
    options?: { signal?: AbortSignal; workspace?: string },
  ): Promise<HandoffMemToolResult>;
  receiptSearch(
    params?: Record<string, unknown>,
    options?: { signal?: AbortSignal; workspace?: string },
  ): Promise<HandoffMemToolResult>;
  handoffCreate(
    params?: Record<string, unknown>,
    options?: { signal?: AbortSignal; workspace?: string },
  ): Promise<HandoffMemToolResult>;
  buildWakeupBlock(workspace?: string, maxChars?: number): string;
  evaluateSentinelLine(
    assembleContext: Record<string, unknown> | undefined,
    workspace: string | undefined,
    sentinelState?: Map<string, { ts: number; zone: string; action: string; compactCount: number }>,
  ): string;
}

export type Disposer = () => void;

export interface CordisLogger {
  debug?(message: string, ...args: unknown[]): void;
  info?(message: string, ...args: unknown[]): void;
  warn?(message: string, ...args: unknown[]): void;
  error?(message: string, ...args: unknown[]): void;
}

export interface CordisToolExecution {
  signal?: AbortSignal;
  workspace?: string;
  cwd?: string;
}

export interface CordisToolTextContent {
  type: 'text';
  text: string;
}

export interface CordisToolOutputSpec {
  schema: Record<string, unknown>;
  render(args: Record<string, unknown>, value: HandoffMemToolResult): CordisToolTextContent[];
}

export interface CordisToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  parameters: Record<string, unknown>;
  output: CordisToolOutputSpec;
  execute(args?: Record<string, unknown>, runtime?: CordisToolExecution): Promise<HandoffMemToolResult>;
}

export interface CordisToolsService {
  register(tool: CordisToolDefinition): Disposer | void;
}

export interface CordisSessionSnapshot {
  id?: string;
  sessionId?: string;
  workspace?: string;
  cwd?: string;
  workspacePath?: string;
  projectRoot?: string;
  transcriptPath?: string;
  messages?: Array<{ role?: string; [key: string]: unknown }>;
  usage?: {
    totalTokens?: number;
    promptTokens?: number;
    inputTokens?: number;
    contextTokens?: number;
    contextLimit?: number;
    contextPct?: number;
  };
  stats?: {
    turns?: number;
    contextTokens?: number;
    contextLimit?: number;
    contextPct?: number;
    compactCount?: number;
  };
  model?: {
    contextLimit?: number;
  };
  updatedAt?: number | string;
  lastActivityAt?: number | string;
  [key: string]: unknown;
}

export interface CordisPromptAssembleContext extends HandoffMemTelemetry {
  workspace?: string;
  cwd?: string;
  workspacePath?: string;
  projectRoot?: string;
  telemetry?: HandoffMemTelemetry;
  session?: CordisSessionSnapshot;
  agent?: { session?: CordisSessionSnapshot };
  [key: string]: unknown;
}

export interface CordisPromptSection {
  name: string;
  order: number;
  interpolate?: boolean;
  text: string | ((context?: CordisPromptAssembleContext) => string);
}

export interface CordisSystemPromptService {
  section(section: CordisPromptSection): Disposer | void;
}

export interface CordisSubPlugin {
  name: string;
  inject?: readonly string[];
  apply(ctx: CordisContext, config?: unknown): void;
}

export interface CordisContext {
  logger?: CordisLogger;
  tools?: CordisToolsService;
  systemPrompt?: CordisSystemPromptService;
  plugin?(subPlugin: CordisSubPlugin, config?: unknown): unknown;
  effect?(callback: () => Disposer | void): Disposer | void;
  on?(event: string, listener: (...args: unknown[]) => void): Disposer | void;
}

export interface ExtractedTelemetry {
  hasSignal: boolean;
  telemetry: Record<string, unknown>;
  sessionKey: string;
  workspace?: string;
  nowMs?: number;
}

export declare const name: 'handoff-mem';

export declare const DEFAULT_CONFIG: Readonly<{
  role: 'auto';
  cooldownSec: 900;
  maxPromptChars: 1500;
  autoWakeup: true;
  autoSentinel: true;
  timeoutMs: 8000;
}>;

export declare const INSTALL_COMMANDS: HandoffMemInstallCommands;

export declare function unwrapWindowsCmdShim(filePath: string): string;

export declare function extractTelemetryFromContext(
  assembleContext?: CordisPromptAssembleContext,
  fallbackTelemetry?: HandoffMemTelemetry,
  nowFn?: () => number,
): ExtractedTelemetry;

export declare function resolveCliBinary(config?: HandoffMemConfig): string;

export declare function createBridge(config?: HandoffMemConfig): HandoffMemBridge;

export declare function apply(ctx: CordisContext, config?: HandoffMemConfig): void;

declare const plugin: {
  readonly name: typeof name;
  readonly DEFAULT_CONFIG: typeof DEFAULT_CONFIG;
  readonly INSTALL_COMMANDS: typeof INSTALL_COMMANDS;
  readonly unwrapWindowsCmdShim: typeof unwrapWindowsCmdShim;
  readonly extractTelemetryFromContext: typeof extractTelemetryFromContext;
  readonly resolveCliBinary: typeof resolveCliBinary;
  readonly createBridge: typeof createBridge;
  readonly apply: typeof apply;
};

export default plugin;
