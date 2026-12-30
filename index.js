/**
 * dsh-plugin-handoff-mem
 * 面向 DeepSeek Harness (DSH / @deepseek-ai/dsh) 的轻量零依赖 Cordis v4 插件。
 * 通过 node:child_process 的 execFile / execFileSync（严格数组参数、零 shell）
 * 安全桥接本机 handoff-mem CLI，提供：
 *   1. 动态 System Prompt 注入（SQLite WAL 变更缓存冷记忆唤醒 + 四维缓存感知换窗哨兵）
 *   2. 6 个正交原生工具（完整 output.schema + output.render 契约）
 *   3. Cordis v4 子插件独立依赖挂载、严格 fail-open 降级与可逆卸载清理
 */

import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const name = 'handoff-mem';

export const DEFAULT_CONFIG = Object.freeze({
  role: 'auto',
  cooldownSec: 900,
  maxPromptChars: 1500,
  autoWakeup: true,
  autoSentinel: true,
  timeoutMs: 8000,
});

export const INSTALL_COMMANDS = Object.freeze({
  posix: 'curl -fsSL https://raw.githubusercontent.com/yclenove/handoff-mem/main/install.sh | bash',
  windows: 'irm https://raw.githubusercontent.com/yclenove/handoff-mem/main/install.ps1 | iex',
  docs: 'https://github.com/yclenove/handoff-mem',
});

const MAX_BUFFER_BYTES = 4 * 1024 * 1024;
const MAX_SENTINEL_SESSIONS = 64;
const MAX_WAKEUP_CACHE_ENTRIES = 64;
const UNAVAILABLE_NEGATIVE_CACHE_MS = 30_000;
const SYNC_PROMPT_TIMEOUT_CAP_MS = 2000;

const VALID_ROLES = new Set(['orchestrator', 'coding', 'visual', 'writing', 'ops', 'critic']);
const ROLE_ALIASES = Object.freeze({
  control: 'orchestrator',
  lead: 'orchestrator',
  code: 'coding',
  'heavy-code': 'coding',
  dev: 'coding',
  engineering: 'coding',
  multimodal: 'visual',
  'multimodal-av': 'visual',
  media: 'visual',
  video: 'visual',
  creative: 'writing',
  'creative-prose': 'writing',
  prose: 'writing',
  'ops-live': 'ops',
  sre: 'ops',
  incident: 'ops',
  review: 'critic',
  audit: 'critic',
  'blind-audit': 'critic',
  qa: 'critic',
});
const VALID_KINDS = new Set(['decision', 'dead_end', 'preference', 'fact', 'handoff']);
const VALID_STATUS_HARNESSES = new Set([
  'antigravity',
  'claude-code',
  'codex',
  'cursor',
  'cline',
  'opencode',
]);
const VALID_RECEIPT_HARNESSES = new Set(['antigravity', 'claude-code', 'codex', 'generic']);
const VALID_EXTERNAL_OP_STATUSES = new Set(['SUCCESS', 'FAILED', 'UNKNOWN', 'PENDING']);
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ZONE_RANK = Object.freeze({
  GREEN: 0,
  UNKNOWN: 0,
  YELLOW: 1,
  BLOCKED: 2,
  RED: 3,
});
const CMD_SKIP_LINE_RE =
  /^(?:@?echo(?:\s|$|\.)|rem(?:\s|$)|::|set(?:\s|$)|setlocal(?:\s|$)|endlocal(?:\s|$)|if(?:\s|$)|goto(?:\s|$)|chcp(?:\s|$)|title(?:\s|$)|pushd(?:\s|$)|popd(?:\s|$)|cd(?:\s|$))/i;

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * 递归剔除对象中的 undefined 属性，确保返回值与 JSON 往返结果完全同构。
 */
function stripUndefined(value) {
  if (Array.isArray(value)) {
    return value.map((item) => stripUndefined(item));
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) {
        out[k] = stripUndefined(v);
      }
    }
    return out;
  }
  return value;
}

function expandHome(inputPath, homeDir = os.homedir(), pathImpl = path) {
  if (typeof inputPath !== 'string') return '';
  const trimmed = inputPath.trim();
  if (!trimmed) return '';
  if (trimmed === '~') return homeDir;
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return pathImpl.join(homeDir, trimmed.slice(2));
  }
  return trimmed;
}

function isRegularFile(filePath, fsImpl = fs) {
  try {
    return fsImpl.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isExistingDirectory(dirPath, fsImpl = fs) {
  try {
    return fsImpl.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function isUncPath(targetPath) {
  return /^(?:\\\\|\/\/)/.test(targetPath);
}

/**
 * 在 Windows 上，Node.js (CVE-2024-27980 之后) 禁止不带 shell 直接 execFile('.cmd')。
 * 本函数只读逐行解析 .cmd/.bat shim：
 *   - 跳过空行与 @echo / REM / :: / set / if 等控制行
 *   - 仅安全展开 %~dp0，拒绝任何其他 %VAR% 环境变量引用
 *   - 拒绝 UNC 路径（\\server\... 或 //server/...）
 *   - 严格校验目标文件名 basename 为 handoff-mem.exe 且磁盘上存在
 * 从而继续全程使用 shell: false 的纯 execFile 调用，严防非本程序或 UNC 劫持。
 */
export function unwrapWindowsCmdShim(filePath, fsImpl = fs) {
  if (typeof filePath !== 'string' || !/\.(cmd|bat)$/i.test(filePath) || !isRegularFile(filePath, fsImpl)) {
    return filePath;
  }
  try {
    const raw = String(fsImpl.readFileSync(filePath, 'utf8')).slice(0, 4096);
    const shimDir = path.win32.dirname(filePath);
    const dp0 = shimDir.endsWith('\\') || shimDir.endsWith('/') ? shimDir : `${shimDir}\\`;

    for (const rawLine of raw.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (!trimmed || CMD_SKIP_LINE_RE.test(trimmed)) continue;

      let line = trimmed;
      if (line.startsWith('@')) line = line.slice(1).trimStart();
      if (/^call\s+/i.test(line)) line = line.slice(4).trimStart();
      if (!line) continue;

      let token = '';
      if (line.startsWith('"')) {
        const endQuote = line.indexOf('"', 1);
        if (endQuote <= 1) continue;
        token = line.slice(1, endQuote).trim();
      } else {
        const wsIdx = line.search(/\s/);
        token = (wsIdx === -1 ? line : line.slice(0, wsIdx)).trim();
      }
      if (!token) continue;

      // 展开前即拒绝显式 UNC 路径
      if (isUncPath(token)) continue;

      // 仅展开 %~dp0；拒绝任何其余 %...% 环境变量或批处理参数引用
      const expanded = token.replace(/%~dp0/gi, dp0);
      if (expanded.includes('%') || expanded.includes('\0')) continue;
      if (isUncPath(expanded)) continue;

      const candidate = path.win32.isAbsolute(expanded)
        ? path.win32.normalize(expanded)
        : path.win32.resolve(shimDir, expanded);

      if (isUncPath(candidate)) continue;
      if (path.win32.basename(candidate).toLowerCase() !== 'handoff-mem.exe') continue;
      if (isRegularFile(candidate, fsImpl)) {
        return candidate;
      }
    }
  } catch {
    // 解析失败保持原路径，由上层 fail-open 处理
  }
  return filePath;
}

function findInPath(envPath, platform, fsImpl = fs) {
  if (typeof envPath !== 'string' || !envPath.trim()) return null;
  const pathImpl = platform === 'win32' ? path.win32 : path.posix;
  const delimiter = platform === 'win32' ? ';' : ':';
  const dirs = envPath.split(delimiter).filter(Boolean);
  const candidates =
    platform === 'win32'
      ? ['handoff-mem.exe', 'handoff-mem.cmd', 'handoff-mem.bat']
      : ['handoff-mem'];

  for (const dir of dirs) {
    const cleanDir = dir.trim().replace(/^"(.*)"$/, '$1');
    if (!cleanDir) continue;
    for (const binName of candidates) {
      const fullPath = pathImpl.join(cleanDir, binName);
      if (isRegularFile(fullPath, fsImpl)) {
        if (platform === 'win32') {
          const unwrapped = unwrapWindowsCmdShim(fullPath, fsImpl);
          if (/\.(cmd|bat)$/i.test(unwrapped)) {
            // 未能安全解包成 handoff-mem.exe 的 .cmd/.bat，继续寻找下一个有效候选
            continue;
          }
          return unwrapped;
        }
        return fullPath;
      }
    }
  }
  return null;
}

/**
 * 按优先级解析本机 handoff-mem CLI 可执行文件路径：
 *   1. config.cliPath
 *   2. process.env.HANDOFF_MEM_BIN
 *   3. process.env.HANDOFF_MEM_VENV（指向 venv 根目录）
 *   4. 默认隔离 venv（POSIX: ~/.handoff-mem/venv/bin/handoff-mem；
 *      Windows: %LOCALAPPDATA%\handoff-mem\venv\Scripts\handoff-mem.exe）
 *   5. PATH 中的 handoff-mem
 */
export function resolveCliBinary(config = {}) {
  const cfg = config && typeof config === 'object' ? config : {};
  const platform = cfg._platform || process.platform;
  const pathImpl = platform === 'win32' ? path.win32 : path.posix;
  const env = cfg._env || process.env;
  const homeDir = cfg._homeDir || os.homedir();
  const fsImpl = cfg._fs || fs;

  // 1. 显式配置 cliPath（原样尊重，确保测试/自定义路径不会被静默覆盖）
  if (typeof cfg.cliPath === 'string' && cfg.cliPath.trim()) {
    const explicit = expandHome(cfg.cliPath, homeDir, pathImpl);
    if (explicit.includes('\0')) {
      throw new Error('Invalid cliPath: NUL byte is not allowed');
    }
    return platform === 'win32' ? unwrapWindowsCmdShim(explicit, fsImpl) : explicit;
  }

  // 2. 环境变量 HANDOFF_MEM_BIN
  if (typeof env.HANDOFF_MEM_BIN === 'string' && env.HANDOFF_MEM_BIN.trim()) {
    const fromEnv = expandHome(env.HANDOFF_MEM_BIN, homeDir, pathImpl);
    if (fromEnv.includes('\0')) {
      throw new Error('Invalid HANDOFF_MEM_BIN: NUL byte is not allowed');
    }
    return platform === 'win32' ? unwrapWindowsCmdShim(fromEnv, fsImpl) : fromEnv;
  }

  // 3. 环境变量 HANDOFF_MEM_VENV
  const venvCandidates = [];
  if (typeof env.HANDOFF_MEM_VENV === 'string' && env.HANDOFF_MEM_VENV.trim()) {
    const customVenv = expandHome(env.HANDOFF_MEM_VENV, homeDir, pathImpl);
    if (!customVenv.includes('\0')) {
      venvCandidates.push(
        platform === 'win32'
          ? pathImpl.join(customVenv, 'Scripts', 'handoff-mem.exe')
          : pathImpl.join(customVenv, 'bin', 'handoff-mem'),
      );
    }
  }

  // 4. 标准隔离 venv 安装路径
  if (platform === 'win32') {
    const localAppData = env.LOCALAPPDATA || pathImpl.join(homeDir, 'AppData', 'Local');
    venvCandidates.push(pathImpl.join(localAppData, 'handoff-mem', 'venv', 'Scripts', 'handoff-mem.exe'));
    venvCandidates.push(pathImpl.join(homeDir, '.handoff-mem', 'venv', 'Scripts', 'handoff-mem.exe'));
  } else {
    venvCandidates.push(pathImpl.join(homeDir, '.handoff-mem', 'venv', 'bin', 'handoff-mem'));
    venvCandidates.push(pathImpl.join(homeDir, '.local', 'bin', 'handoff-mem'));
  }

  for (const candidate of venvCandidates) {
    if (isRegularFile(candidate, fsImpl)) {
      return candidate;
    }
  }

  // 5. PATH 中搜索
  const fromPath = findInPath(env.PATH || env.Path || '', platform, fsImpl);
  if (fromPath) {
    return fromPath;
  }

  // 6. 兜底名称（执行时若不存在将由 fail-open 捕获 ENOENT 返回安装指引）
  return platform === 'win32' ? 'handoff-mem.exe' : 'handoff-mem';
}

function normalizePositiveInt(value, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) {
  if (typeof value === 'number' && Number.isFinite(value) && value >= min) {
    return Math.min(max, Math.floor(value));
  }
  return fallback;
}

function normalizeNonNegativeInt(value, fallback, max = Number.MAX_SAFE_INTEGER) {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return Math.min(max, Math.floor(value));
  }
  return fallback;
}

function normalizeConfig(config = {}) {
  const cfg = config && typeof config === 'object' ? config : {};
  return {
    ...DEFAULT_CONFIG,
    ...cfg,
    role: typeof cfg.role === 'string' && cfg.role.trim() ? cfg.role.trim() : DEFAULT_CONFIG.role,
    cooldownSec: normalizeNonNegativeInt(cfg.cooldownSec, DEFAULT_CONFIG.cooldownSec),
    maxPromptChars: normalizePositiveInt(cfg.maxPromptChars, DEFAULT_CONFIG.maxPromptChars, 120, 32000),
    autoWakeup: cfg.autoWakeup !== false,
    autoSentinel: cfg.autoSentinel !== false,
    timeoutMs: normalizePositiveInt(cfg.timeoutMs, DEFAULT_CONFIG.timeoutMs, 500, 60000),
  };
}

function sanitizeString(value, fieldName, { required = false, allowEmpty = true } = {}) {
  if (value === undefined || value === null) {
    if (required) {
      throw new Error(`Missing required string parameter '${fieldName}'`);
    }
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new Error(`Parameter '${fieldName}' must be a string`);
  }
  if (value.includes('\0')) {
    throw new Error(`Parameter '${fieldName}' contains forbidden NUL byte`);
  }
  if (!allowEmpty && !value.trim()) {
    throw new Error(`Parameter '${fieldName}' must not be empty`);
  }
  return value;
}

function sanitizeStringList(value, fieldName) {
  if (value === undefined || value === null) return undefined;
  const list = Array.isArray(value) ? value : [value];
  const out = [];
  for (let i = 0; i < list.length; i += 1) {
    const item = sanitizeString(list[i], `${fieldName}[${i}]`, { required: true, allowEmpty: false });
    out.push(item);
  }
  return out;
}

function sanitizePositiveInt(value, fieldName, { required = false } = {}) {
  if (value === undefined || value === null) {
    if (required) {
      throw new Error(`Missing required integer parameter '${fieldName}'`);
    }
    return undefined;
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
    throw new Error(`Parameter '${fieldName}' must be a positive integer`);
  }
  return value;
}

function sanitizeNonNegativeInt(value, fieldName) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw new Error(`Parameter '${fieldName}' must be a non-negative integer`);
  }
  return value;
}

function sanitizeNonNegativeNumber(value, fieldName) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error(`Parameter '${fieldName}' must be a non-negative finite number`);
  }
  return value;
}

function sanitizeBoolean(value, fieldName) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'boolean') {
    throw new Error(`Parameter '${fieldName}' must be a boolean`);
  }
  return value;
}

function assertSafeIdentifier(value, fieldName) {
  const str = sanitizeString(value, fieldName, { required: true, allowEmpty: false });
  if (str.includes('..') || !SAFE_ID_RE.test(str)) {
    throw new Error(
      `Invalid '${fieldName}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ without '..'`,
    );
  }
  return str;
}

function truncateText(text, maxChars) {
  if (!maxChars || maxChars <= 0 || text.length <= maxChars) return text;
  if (maxChars <= 3) return text.slice(0, maxChars);
  return `${text.slice(0, maxChars - 1).trimEnd()}…`;
}

function buildUnavailableResult(binary, detail = '') {
  const reason = detail ? ` (${detail})` : '';
  return {
    ok: false,
    unavailable: true,
    binary,
    error: `handoff-mem CLI is not available at '${binary}'${reason}.`,
    install: { ...INSTALL_COMMANDS },
    hint:
      'Install handoff-mem in one line:\n' +
      `  macOS / Linux: ${INSTALL_COMMANDS.posix}\n` +
      `  Windows (PS):  ${INSTALL_COMMANDS.windows}\n` +
      `  Docs:          ${INSTALL_COMMANDS.docs}`,
  };
}

function isAbortError(err) {
  if (!err || typeof err !== 'object') return false;
  return err.name === 'AbortError' || err.code === 'ABORT_ERR';
}

/**
 * 仅在 cwd 确定存在时将 ENOENT/EACCES/EPERM 识别为 CLI 缺失；
 * 排除 EINVAL（如 Windows 无法安全解包的 .cmd），防止误诊。
 */
function isBinaryMissingError(err, cwdExists) {
  if (!cwdExists || !err || typeof err !== 'object') return false;
  return err.code === 'ENOENT' || err.code === 'EACCES' || err.code === 'EPERM';
}

function tryParseJson(raw) {
  if (typeof raw !== 'string') return { ok: false, value: null };
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, value: null };
  try {
    return { ok: true, value: JSON.parse(trimmed) };
  } catch {
    return { ok: false, value: null };
  }
}

function buildChildEnv() {
  return {
    ...process.env,
    PYTHONIOENCODING: 'utf-8',
    PYTHONUTF8: '1',
  };
}

function resolveWorkspacePath(explicitWorkspace, fallbackWorkspace) {
  const candidate =
    (typeof explicitWorkspace === 'string' && explicitWorkspace.trim() ? explicitWorkspace.trim() : '') ||
    (typeof fallbackWorkspace === 'string' && fallbackWorkspace.trim() ? fallbackWorkspace.trim() : '') ||
    process.cwd();
  if (candidate.includes('\0')) {
    throw new Error("Parameter 'workspace' contains forbidden NUL byte");
  }
  return path.resolve(expandHome(candidate));
}

function resolveRoleName(requestedRole, workspace, defaultRole = 'auto') {
  const raw = (
    typeof requestedRole === 'string' && requestedRole.trim()
      ? requestedRole
      : defaultRole || 'auto'
  )
    .trim()
    .toLowerCase();

  if (raw && raw !== 'auto') {
    if (VALID_ROLES.has(raw)) return raw;
    if (ROLE_ALIASES[raw]) return ROLE_ALIASES[raw];
  }

  if (workspace) {
    const cfgPath = path.join(workspace, '.handoff-mem', 'config.json');
    try {
      if (fs.existsSync(cfgPath)) {
        const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
        const wsRole = typeof parsed?.default_role === 'string' ? parsed.default_role.trim().toLowerCase() : '';
        if (VALID_ROLES.has(wsRole)) return wsRole;
        if (ROLE_ALIASES[wsRole]) return ROLE_ALIASES[wsRole];
      }
    } catch {
      // 配置文件损坏时静默回退到 coding
    }
  }
  return 'coding';
}

function normalizeStatusHarness(requestedHarness) {
  const raw = typeof requestedHarness === 'string' ? requestedHarness.trim().toLowerCase() : '';
  if (VALID_STATUS_HARNESSES.has(raw)) return raw;
  return 'opencode';
}

function expandZoomSpec(zoom) {
  const idx = zoom.lastIndexOf(':');
  if (idx <= 0) return zoom;
  const rawPath = zoom.slice(0, idx);
  const linePart = zoom.slice(idx + 1);
  return `${expandHome(rawPath)}:${linePart}`;
}

function buildStatusCliArgs(params, workspace, defaultRole, dbPathOverride) {
  const role = resolveRoleName(params.role, workspace, defaultRole);
  const harness = normalizeStatusHarness(params.harness);
  const args = ['status', `--workspace=${workspace}`, `--role=${role}`, `--harness=${harness}`];
  if (dbPathOverride) args.push(`--db=${dbPathOverride}`);

  const turns = params.effective_turns ?? params.turns;
  const turnsVal = sanitizeNonNegativeInt(turns, 'effective_turns');
  if (turnsVal !== undefined) args.push(`--turns=${turnsVal}`);

  const ctxPct = sanitizeNonNegativeNumber(params.context_pct, 'context_pct');
  if (ctxPct !== undefined) args.push(`--context-pct=${ctxPct}`);

  const ctxTokens = sanitizeNonNegativeInt(params.context_tokens, 'context_tokens');
  if (ctxTokens !== undefined) args.push(`--context-tokens=${ctxTokens}`);

  const ctxLimit = sanitizePositiveInt(params.context_limit, 'context_limit');
  if (ctxLimit !== undefined) args.push(`--context-limit=${ctxLimit}`);

  const b10 = sanitizeNonNegativeNumber(params.b10_mib, 'b10_mib');
  if (b10 !== undefined) args.push(`--b10-mib=${b10}`);

  const mediaCount = sanitizeNonNegativeInt(params.media_count, 'media_count');
  if (mediaCount !== undefined) args.push(`--media-count=${mediaCount}`);

  const mediaEquiv = sanitizeNonNegativeNumber(params.media_equiv, 'media_equiv');
  if (mediaEquiv !== undefined) args.push(`--media-equiv=${mediaEquiv}`);

  const w5 = sanitizeNonNegativeNumber(params.w5_mib, 'w5_mib');
  if (w5 !== undefined) args.push(`--w5-mib=${w5}`);

  const drift = sanitizeNonNegativeInt(params.drift_count, 'drift_count');
  if (drift !== undefined) args.push(`--drift-count=${drift}`);

  const compact = sanitizeNonNegativeInt(params.compact_count, 'compact_count');
  if (compact !== undefined) args.push(`--compact-count=${compact}`);

  const idleSec = sanitizeNonNegativeNumber(params.idle_sec, 'idle_sec');
  if (idleSec !== undefined) args.push(`--idle-sec=${idleSec}`);

  const cacheTtl = params.cache_ttl_sec ?? params.cache_ttl;
  const cacheTtlVal = sanitizeNonNegativeInt(cacheTtl, 'cache_ttl_sec');
  if (cacheTtlVal !== undefined) args.push(`--cache-ttl=${cacheTtlVal}`);

  const hitRatio = params.cache_hit_ratio ?? params.prompt_cache_hit_ratio;
  const hitRatioVal = sanitizeNonNegativeNumber(hitRatio, 'cache_hit_ratio');
  if (hitRatioVal !== undefined) args.push(`--cache-hit-ratio=${hitRatioVal}`);

  const freezeReason = sanitizeString(params.freeze_reason, 'freeze_reason');
  if (freezeReason) args.push(`--freeze-reason=${freezeReason}`);

  const stateAge = sanitizeNonNegativeInt(params.state_age_sec, 'state_age_sec');
  if (stateAge !== undefined) args.push(`--state-age-sec=${stateAge}`);

  const scanPath = sanitizeString(params.scan_path, 'scan_path');
  if (scanPath) args.push(`--scan-path=${expandHome(scanPath)}`);

  const boolFlags = [
    [params.freeze, '--freeze', 'freeze'],
    [params.dynamic_state ?? params.depends_on_dynamic_state, '--dynamic-state', 'dynamic_state'],
    [params.authority_changed, '--authority-changed', 'authority_changed'],
    [params.fact_conflict ?? params.critical_fact_conflict, '--fact-conflict', 'fact_conflict'],
    [
      params.version_pollution ?? params.confirmed_version_pollution,
      '--version-pollution',
      'version_pollution',
    ],
    [params.file_ref ?? params.file_ref_verified, '--file-ref', 'file_ref'],
    [params.facts_externalized, '--facts-externalized', 'facts_externalized'],
    [params.params_externalized, '--params-externalized', 'params_externalized'],
    [params.checkpoint_ready, '--checkpoint-ready', 'checkpoint_ready'],
    [params.unconfirmed_ops ?? params.unconfirmed_external_ops, '--unconfirmed-ops', 'unconfirmed_ops'],
    [params.review_contaminated, '--review-contaminated', 'review_contaminated'],
    [
      params.next_step_exceeds_capacity,
      '--next-step-exceeds-capacity',
      'next_step_exceeds_capacity',
    ],
    [
      params.unknown_telemetry ?? params.required_signals_unknown,
      '--unknown-telemetry',
      'unknown_telemetry',
    ],
    [params.auto_scan, '--auto-scan', 'auto_scan'],
  ];

  for (const [val, flag, field] of boolFlags) {
    if (sanitizeBoolean(val, field) === true) {
      args.push(flag);
    }
  }

  args.push('--json');
  return args;
}

function normalizeLockedDecisions(rawList) {
  if (!Array.isArray(rawList) || rawList.length === 0) {
    throw new Error("Parameter 'locked_decisions' must be a non-empty array");
  }
  return rawList.map((entry, idx) => {
    if (typeof entry === 'string') {
      const decision = sanitizeString(entry, `locked_decisions[${idx}]`, {
        required: true,
        allowEmpty: false,
      });
      return { id: `D-${String(idx + 1).padStart(3, '0')}`, decision };
    }
    if (isPlainObject(entry)) {
      const decision = sanitizeString(entry.decision, `locked_decisions[${idx}].decision`, {
        required: true,
        allowEmpty: false,
      });
      const out = {
        id:
          sanitizeString(entry.id, `locked_decisions[${idx}].id`) ||
          `D-${String(idx + 1).padStart(3, '0')}`,
        decision,
      };
      const approvedBy = sanitizeString(entry.approved_by, `locked_decisions[${idx}].approved_by`);
      const sourceRef = sanitizeString(entry.source_ref, `locked_decisions[${idx}].source_ref`);
      if (approvedBy) out.approved_by = approvedBy;
      if (sourceRef) out.source_ref = sourceRef;
      return out;
    }
    throw new Error(`locked_decisions[${idx}] must be a string or plain object`);
  });
}

function normalizeFileLocators(rawList) {
  if (!Array.isArray(rawList) || rawList.length === 0) {
    throw new Error("Parameter 'file_locators' must be a non-empty array");
  }
  return rawList.map((entry, idx) => {
    if (typeof entry === 'string') {
      const filePath = sanitizeString(entry, `file_locators[${idx}]`, {
        required: true,
        allowEmpty: false,
      });
      return { path: filePath, purpose: 'key file' };
    }
    if (isPlainObject(entry)) {
      const filePath = sanitizeString(entry.path, `file_locators[${idx}].path`, {
        required: true,
        allowEmpty: false,
      });
      const out = { path: filePath };
      for (const key of ['symbol', 'version', 'purpose']) {
        const val = sanitizeString(entry[key], `file_locators[${idx}].${key}`);
        if (val) out[key] = val;
      }
      return out;
    }
    throw new Error(`file_locators[${idx}] must be a string or plain object`);
  });
}

function normalizeRejectedOptions(rawList) {
  if (rawList === undefined || rawList === null) return [];
  if (!Array.isArray(rawList)) {
    throw new Error("Parameter 'rejected_options' must be an array");
  }
  return rawList.map((entry, idx) => {
    if (typeof entry === 'string') {
      const str = sanitizeString(entry, `rejected_options[${idx}]`, {
        required: true,
        allowEmpty: false,
      });
      const sep = str.indexOf('::');
      const option = sep >= 0 ? str.slice(0, sep).trim() : str.trim();
      const reason = sep >= 0 ? str.slice(sep + 2).trim() : '';
      return { id: `R-${String(idx + 1).padStart(3, '0')}`, option, reason };
    }
    if (isPlainObject(entry)) {
      const option = sanitizeString(entry.option, `rejected_options[${idx}].option`, {
        required: true,
        allowEmpty: false,
      });
      const out = {
        id:
          sanitizeString(entry.id, `rejected_options[${idx}].id`) ||
          `R-${String(idx + 1).padStart(3, '0')}`,
        option,
        reason: sanitizeString(entry.reason, `rejected_options[${idx}].reason`) || '',
      };
      const reopen = sanitizeString(
        entry.reopen_condition,
        `rejected_options[${idx}].reopen_condition`,
      );
      if (reopen) out.reopen_condition = reopen;
      return out;
    }
    throw new Error(`rejected_options[${idx}] must be a string or plain object`);
  });
}

/**
 * 强校验 external_ops 对齐 handoff.py 字段：op_id / action / status / receipt / retryable。
 * 拒绝非 plain object、非法类型或 NUL 字节，防 Python 侧抛 AttributeError。
 */
function normalizeExternalOps(rawList) {
  if (rawList === undefined || rawList === null) return [];
  if (!Array.isArray(rawList)) {
    throw new Error("Parameter 'external_ops' must be an array");
  }
  return rawList.map((entry, idx) => {
    if (!isPlainObject(entry)) {
      throw new Error(`external_ops[${idx}] must be a plain object`);
    }
    const opId =
      sanitizeString(entry.op_id, `external_ops[${idx}].op_id`) ||
      `OP-${String(idx + 1).padStart(3, '0')}`;
    const action = sanitizeString(entry.action, `external_ops[${idx}].action`, {
      required: true,
      allowEmpty: false,
    });
    const rawStatus = sanitizeString(entry.status, `external_ops[${idx}].status`) || 'UNKNOWN';
    const status = rawStatus.trim().toUpperCase();
    if (!VALID_EXTERNAL_OP_STATUSES.has(status)) {
      throw new Error(
        `Invalid external_ops[${idx}].status (${rawStatus}); expected one of: ${[
          ...VALID_EXTERNAL_OP_STATUSES,
        ].join(', ')}`,
      );
    }
    const out = { op_id: opId, action, status };
    const receipt = sanitizeString(entry.receipt, `external_ops[${idx}].receipt`);
    if (receipt) out.receipt = receipt;
    const retryable = sanitizeBoolean(entry.retryable, `external_ops[${idx}].retryable`);
    if (retryable !== undefined) out.retryable = retryable;
    return out;
  });
}

function normalizePreferences(rawList) {
  if (rawList === undefined || rawList === null) return [];
  if (!Array.isArray(rawList)) {
    throw new Error("Parameter 'preferences' must be an array");
  }
  return rawList.map((entry, idx) => {
    if (typeof entry === 'string') {
      const text = sanitizeString(entry, `preferences[${idx}]`, {
        required: true,
        allowEmpty: false,
      });
      return { text, scope: 'task', confirmed: false };
    }
    if (isPlainObject(entry)) {
      const text = sanitizeString(entry.text, `preferences[${idx}].text`, {
        required: true,
        allowEmpty: false,
      });
      const out = {
        text,
        scope: sanitizeString(entry.scope, `preferences[${idx}].scope`) || 'task',
        confirmed: sanitizeBoolean(entry.confirmed, `preferences[${idx}].confirmed`) ?? false,
      };
      const id = sanitizeString(entry.id, `preferences[${idx}].id`);
      if (id) out.id = id;
      const verbatimQuote = sanitizeString(
        entry.verbatim_quote,
        `preferences[${idx}].verbatim_quote`,
      );
      if (verbatimQuote) out.verbatim_quote = verbatimQuote;
      return out;
    }
    throw new Error(`preferences[${idx}] must be a string or plain object`);
  });
}

function parseTimestampMs(raw, refNowMs) {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    // 仅当参考时间为现代 Unix 毫秒（>= 1e12）且入参落于 10 位 Unix 秒区间 [1e9, 1e12) 时转为毫秒
    if (refNowMs >= 1e12 && raw >= 1e9 && raw < 1e12) {
      return raw * 1000;
    }
    return raw;
  }
  if (typeof raw === 'string' && raw.trim()) {
    const parsed = Date.parse(raw.trim());
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function inferTurnsFromMessages(messages) {
  if (!Array.isArray(messages) || messages.length === 0) return undefined;
  let userCount = 0;
  let hasRoleField = false;
  for (const msg of messages) {
    if (msg && typeof msg === 'object' && typeof msg.role === 'string') {
      hasRoleField = true;
      if (msg.role.toLowerCase() === 'user') userCount += 1;
    }
  }
  if (hasRoleField) return userCount;
  return Math.ceil(messages.length / 2);
}

/**
 * 兼容真实 DSH AssembleContext（顶层字段、telemetry、session、agent.session）提取遥测与工作区。
 */
export function extractTelemetryFromContext(assembleContext, fallbackTelemetry, nowFn = () => Date.now()) {
  const ctxObj = assembleContext && typeof assembleContext === 'object' ? assembleContext : {};
  const session =
    (ctxObj.session && typeof ctxObj.session === 'object' && ctxObj.session) ||
    (ctxObj.agent?.session && typeof ctxObj.agent.session === 'object' && ctxObj.agent.session) ||
    null;
  const sessionUsage = session?.usage && typeof session.usage === 'object' ? session.usage : null;
  const sessionStats = session?.stats && typeof session.stats === 'object' ? session.stats : null;
  const telemetryObj =
    ctxObj.telemetry && typeof ctxObj.telemetry === 'object' ? ctxObj.telemetry : null;
  const fallbackObj =
    fallbackTelemetry && typeof fallbackTelemetry === 'object' ? fallbackTelemetry : null;

  // 按优先级排列数据源：显式 telemetry -> 顶层字段 -> session -> session.stats -> session.usage -> fallback
  const sources = [telemetryObj, ctxObj, session, sessionStats, sessionUsage, fallbackObj].filter(
    Boolean,
  );

  const pickNum = (...keys) => {
    for (const src of sources) {
      for (const k of keys) {
        if (typeof src[k] === 'number' && Number.isFinite(src[k])) return src[k];
      }
    }
    return undefined;
  };
  const pickBool = (...keys) => {
    for (const src of sources) {
      for (const k of keys) {
        if (typeof src[k] === 'boolean') return src[k];
      }
    }
    return undefined;
  };
  const pickStr = (...keys) => {
    for (const src of sources) {
      for (const k of keys) {
        if (typeof src[k] === 'string' && src[k].trim()) return src[k].trim();
      }
    }
    return undefined;
  };

  const explicitNowMs = pickNum('nowMs', 'now_ms');
  const refNowMs = explicitNowMs !== undefined ? explicitNowMs : nowFn();

  let effectiveTurns = pickNum('effectiveTurns', 'effective_turns', 'turns');
  if (effectiveTurns === undefined && session?.messages) {
    effectiveTurns = inferTurnsFromMessages(session.messages);
  }

  let idleSec = pickNum('idleSec', 'idle_sec');
  if (idleSec === undefined && session) {
    const lastTs = parseTimestampMs(
      session.lastActivityAt ??
        session.last_activity_at ??
        session.updatedAt ??
        session.updated_at,
      refNowMs,
    );
    if (lastTs !== undefined) {
      idleSec = Math.max(0, Math.round((refNowMs - lastTs) / 1000));
    }
  }

  const contextTokens = pickNum(
    'contextTokens',
    'context_tokens',
    'totalTokens',
    'total_tokens',
    'promptTokens',
    'prompt_tokens',
    'inputTokens',
    'input_tokens',
  );
  const contextLimit =
    pickNum('contextLimit', 'context_limit', 'maxTokens', 'max_tokens') ??
    (typeof session?.model?.contextLimit === 'number' && Number.isFinite(session.model.contextLimit)
      ? session.model.contextLimit
      : undefined);

  const telemetry = {
    role: pickStr('role'),
    harness: pickStr('harness'),
    scan_path: pickStr(
      'scanPath',
      'scan_path',
      'transcriptPath',
      'transcript_path',
      'sessionPath',
      'session_path',
    ),
    context_pct: pickNum('contextPct', 'context_pct'),
    context_tokens: contextTokens,
    context_limit: contextLimit,
    effective_turns: effectiveTurns,
    idle_sec: idleSec,
    compact_count: pickNum('compactCount', 'compact_count'),
    w5_mib: pickNum('w5Mib', 'w5_mib'),
    b10_mib: pickNum('b10Mib', 'b10_mib'),
    media_count: pickNum('mediaCount', 'media_count'),
    drift_count: pickNum('driftCount', 'drift_count'),
    cache_ttl_sec: pickNum('cacheTtlSec', 'cache_ttl_sec', 'cacheTtl', 'cache_ttl'),
    freeze: pickBool('freeze'),
  };

  const hasSignal =
    Boolean(telemetry.scan_path) ||
    telemetry.context_pct !== undefined ||
    telemetry.context_tokens !== undefined ||
    telemetry.effective_turns !== undefined ||
    telemetry.idle_sec !== undefined ||
    telemetry.compact_count !== undefined ||
    telemetry.w5_mib !== undefined ||
    telemetry.b10_mib !== undefined ||
    telemetry.media_count !== undefined ||
    telemetry.drift_count !== undefined;

  const sessionKey =
    pickStr(
      'sessionId',
      'session_id',
      'conversationId',
      'conversation_id',
      'threadId',
      'thread_id',
    ) ||
    (typeof session?.id === 'string' && session.id.trim() ? session.id.trim() : '') ||
    telemetry.scan_path ||
    'default';

  const workspace =
    (typeof ctxObj.workspace === 'string' && ctxObj.workspace.trim() ? ctxObj.workspace.trim() : '') ||
    (typeof ctxObj.cwd === 'string' && ctxObj.cwd.trim() ? ctxObj.cwd.trim() : '') ||
    (typeof ctxObj.workspacePath === 'string' && ctxObj.workspacePath.trim()
      ? ctxObj.workspacePath.trim()
      : '') ||
    (typeof ctxObj.projectRoot === 'string' && ctxObj.projectRoot.trim()
      ? ctxObj.projectRoot.trim()
      : '') ||
    (typeof session?.workspace === 'string' && session.workspace.trim() ? session.workspace.trim() : '') ||
    (typeof session?.cwd === 'string' && session.cwd.trim() ? session.cwd.trim() : '') ||
    (typeof session?.workspacePath === 'string' && session.workspacePath.trim()
      ? session.workspacePath.trim()
      : '') ||
    (typeof session?.projectRoot === 'string' && session.projectRoot.trim()
      ? session.projectRoot.trim()
      : '') ||
    undefined;

  return {
    hasSignal,
    telemetry,
    sessionKey,
    workspace,
    nowMs: explicitNowMs,
  };
}

function getColdDbStamp(dbPath) {
  try {
    const mainStat = fs.statSync(dbPath);
    if (!mainStat.isFile()) return null;
    let walPart = '0:0';
    try {
      const walStat = fs.statSync(`${dbPath}-wal`);
      if (walStat.isFile()) {
        walPart = `${walStat.mtimeMs}:${walStat.size}`;
      }
    } catch {
      // 无 WAL 文件属正常情况
    }
    return `${mainStat.mtimeMs}:${mainStat.size}|${walPart}`;
  } catch {
    return null;
  }
}

/**
 * 创建 handoff-mem CLI 桥接器（纯 execFile / execFileSync 数组参数调用，严格超时、缓存与 fail-open）。
 */
export function createBridge(config = {}) {
  const cfg = normalizeConfig(config);
  const nowFn = typeof cfg.now === 'function' ? cfg.now : () => Date.now();
  const wakeupCache = new Map();
  let unavailableNegativeCache = null;
  const stats = {
    asyncSpawns: 0,
    syncSpawns: 0,
    wakeupCacheHits: 0,
    negativeCacheHits: 0,
  };

  function clearCaches() {
    wakeupCache.clear();
    unavailableNegativeCache = null;
  }

  function resolveBinary() {
    return resolveCliBinary(cfg);
  }

  function resolveDbPath(workspace) {
    if (typeof cfg.dbPath === 'string' && cfg.dbPath.trim()) {
      return path.resolve(expandHome(cfg.dbPath));
    }
    return path.join(workspace, '.handoff-mem', 'memory.sqlite3');
  }

  function hasColdDb(workspace) {
    return isRegularFile(resolveDbPath(workspace));
  }

  function checkNegativeCache(binary) {
    if (!unavailableNegativeCache) return false;
    if (unavailableNegativeCache.binary !== binary) {
      unavailableNegativeCache = null;
      return false;
    }
    if (nowFn() >= unavailableNegativeCache.expiresAtMs) {
      unavailableNegativeCache = null;
      return false;
    }
    stats.negativeCacheHits += 1;
    return true;
  }

  function markUnavailable(binary) {
    unavailableNegativeCache = {
      binary,
      expiresAtMs: nowFn() + UNAVAILABLE_NEGATIVE_CACHE_MS,
    };
  }

  function clearUnavailable(binary) {
    if (unavailableNegativeCache && unavailableNegativeCache.binary === binary) {
      unavailableNegativeCache = null;
    }
  }

  function assertWorkspaceExists(ws) {
    if (!isExistingDirectory(ws)) {
      return {
        ok: false,
        error: `Workspace directory does not exist: ${ws}`,
      };
    }
    return null;
  }

  function formatCliError(binary, err, stdout, stderr, cwdExists) {
    if (isAbortError(err)) {
      return {
        ok: false,
        aborted: true,
        error: 'handoff-mem CLI execution aborted',
      };
    }
    if (!cwdExists) {
      return {
        ok: false,
        unavailable: false,
        error: `Working directory does not exist: ${err?.path || '(unknown)'}`,
      };
    }
    if (isBinaryMissingError(err, cwdExists)) {
      markUnavailable(binary);
      return buildUnavailableResult(binary, err.code || err.message);
    }
    const parsedOut = tryParseJson(stdout);
    const errText = (stderr || err?.message || 'handoff-mem CLI execution failed').trim();
    if (err?.killed || err?.code === 'ETIMEDOUT') {
      return stripUndefined({
        ok: false,
        unavailable: false,
        timedOut: true,
        exitCode: typeof err.code === 'number' ? err.code : null,
        error: `handoff-mem CLI timed out after ${cfg.timeoutMs}ms`,
        stderr: errText || undefined,
      });
    }
    const result = {
      ok: false,
      unavailable: false,
      exitCode: typeof err?.code === 'number' ? err.code : 1,
      error:
        (parsedOut.ok && Array.isArray(parsedOut.value?.errors) && parsedOut.value.errors.join('; ')) ||
        (parsedOut.ok && typeof parsedOut.value?.error === 'string' && parsedOut.value.error) ||
        errText,
    };
    if (parsedOut.ok) result.data = stripUndefined(parsedOut.value);
    if (errText) result.stderr = errText;
    return result;
  }

  /**
   * 异步执行 handoff-mem CLI（execFile + 数组参数 + shell: false + 超时 + AbortSignal）。
   */
  function run(args, options = {}) {
    const binary = resolveBinary();
    const timeout = normalizePositiveInt(options.timeoutMs, cfg.timeoutMs, 500, 60000);
    const cwd = options.cwd || cfg.workspace || process.cwd();
    const cwdExists = isExistingDirectory(cwd);

    if (!cwdExists) {
      return Promise.resolve({
        ok: false,
        unavailable: false,
        error: `Workspace directory does not exist: ${cwd}`,
      });
    }

    if (options.signal?.aborted) {
      return Promise.resolve({
        ok: false,
        aborted: true,
        error: 'handoff-mem CLI execution aborted',
      });
    }

    stats.asyncSpawns += 1;
    return new Promise((resolve) => {
      try {
        execFile(
          binary,
          args,
          {
            cwd,
            env: buildChildEnv(),
            timeout,
            maxBuffer: MAX_BUFFER_BYTES,
            windowsHide: true,
            shell: false,
            signal: options.signal,
          },
          (err, stdout = '', stderr = '') => {
            if (err) {
              resolve(formatCliError(binary, err, stdout, stderr, cwdExists));
              return;
            }
            clearUnavailable(binary);
            const parsed = tryParseJson(stdout);
            const okOut = {
              ok: true,
              unavailable: false,
              exitCode: 0,
              raw: stdout,
              stderr: stderr || '',
            };
            if (parsed.ok) okOut.data = stripUndefined(parsed.value);
            resolve(okOut);
          },
        );
      } catch (err) {
        resolve(formatCliError(binary, err, '', '', cwdExists));
      }
    });
  }

  /**
   * 同步执行 handoff-mem CLI（用于 System Prompt 同步组装阶段；严格超时与 fail-open）。
   */
  function runSync(args, options = {}) {
    const binary = resolveBinary();
    const timeout = normalizePositiveInt(options.timeoutMs, cfg.timeoutMs, 200, 60000);
    const cwd = options.cwd || cfg.workspace || process.cwd();
    const cwdExists = isExistingDirectory(cwd);

    if (!cwdExists) {
      return {
        ok: false,
        unavailable: false,
        error: `Workspace directory does not exist: ${cwd}`,
      };
    }

    if (options.useNegativeCache && checkNegativeCache(binary)) {
      return buildUnavailableResult(binary, 'cached unavailable');
    }

    stats.syncSpawns += 1;
    try {
      const stdout = execFileSync(binary, args, {
        cwd,
        env: buildChildEnv(),
        encoding: 'utf8',
        timeout,
        maxBuffer: MAX_BUFFER_BYTES,
        windowsHide: true,
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      clearUnavailable(binary);
      const parsed = tryParseJson(stdout);
      const okOut = {
        ok: true,
        unavailable: false,
        exitCode: 0,
        raw: stdout,
        stderr: '',
      };
      if (parsed.ok) okOut.data = stripUndefined(parsed.value);
      return okOut;
    } catch (err) {
      const stdout = typeof err?.stdout === 'string' ? err.stdout : err?.stdout?.toString('utf8') || '';
      const stderr = typeof err?.stderr === 'string' ? err.stderr : err?.stderr?.toString('utf8') || '';
      return formatCliError(binary, err, stdout, stderr, cwdExists);
    }
  }

  async function sessionStatus(params = {}, options = {}) {
    try {
      const input = params && typeof params === 'object' ? params : {};
      const ws = resolveWorkspacePath(input.workspace, options.workspace || cfg.workspace);
      const missingWs = assertWorkspaceExists(ws);
      if (missingWs) return missingWs;

      const dbOverride = cfg.dbPath ? path.resolve(expandHome(cfg.dbPath)) : undefined;
      const cliArgs = buildStatusCliArgs(input, ws, cfg.role, dbOverride);
      const res = await run(cliArgs, { cwd: ws, signal: options.signal });
      if (!res.ok) return stripUndefined(res);
      return stripUndefined({
        ok: true,
        ...(res.data && typeof res.data === 'object' ? res.data : { raw: res.raw }),
      });
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async function memorySearch(params = {}, options = {}) {
    try {
      const input = params && typeof params === 'object' ? params : {};
      const ws = resolveWorkspacePath(input.workspace, options.workspace || cfg.workspace);
      const missingWs = assertWorkspaceExists(ws);
      if (missingWs) return missingWs;

      if (!hasColdDb(ws)) {
        return {
          ok: true,
          initialized: false,
          count: 0,
          items: [],
          truncated: false,
        };
      }

      const query = sanitizeString(input.query, 'query') ?? '';
      const scope = sanitizeString(input.scope, 'scope');
      const kind = sanitizeString(input.kind, 'kind');
      if (kind && !VALID_KINDS.has(kind)) {
        return {
          ok: false,
          error: `Invalid 'kind' (${kind}); expected one of: ${[...VALID_KINDS].join(', ')}`,
        };
      }
      const topic = sanitizeString(input.topic ?? input.topic_key, 'topic');
      const includeHistory = sanitizeBoolean(input.include_history, 'include_history') ?? false;
      const limit = sanitizePositiveInt(input.limit, 'limit') ?? 10;
      const maxChars = sanitizeNonNegativeInt(input.max_chars, 'max_chars') ?? 0;

      const args = ['search', `--workspace=${ws}`, `--limit=${Math.min(limit, 100)}`];
      if (cfg.dbPath) args.push(`--db=${resolveDbPath(ws)}`);
      if (scope) args.push(`--scope=${scope}`);
      if (kind) args.push(`--kind=${kind}`);
      if (topic) args.push(`--topic=${topic}`);
      if (includeHistory) args.push('--include-history');
      if (maxChars > 0) args.push(`--max-chars=${maxChars}`);
      args.push('--json', '--', query);

      const res = await run(args, { cwd: ws, signal: options.signal });
      if (!res.ok) return stripUndefined(res);

      if (Array.isArray(res.data)) {
        return stripUndefined({
          ok: true,
          initialized: true,
          count: res.data.length,
          items: res.data,
          truncated: false,
        });
      }
      if (res.data && typeof res.data === 'object' && Array.isArray(res.data.items)) {
        const out = {
          ok: true,
          initialized: true,
          count: res.data.items.length,
          items: res.data.items,
          truncated: Boolean(res.data.truncated),
        };
        if (typeof res.data.omitted_count === 'number') out.omitted_count = res.data.omitted_count;
        if (typeof res.data.total_count === 'number') out.total_count = res.data.total_count;
        return stripUndefined(out);
      }
      return { ok: true, initialized: true, count: 0, items: [], raw: res.raw };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async function memoryDetail(params = {}, options = {}) {
    try {
      const input = params && typeof params === 'object' ? params : {};
      const ws = resolveWorkspacePath(input.workspace, options.workspace || cfg.workspace);
      const missingWs = assertWorkspaceExists(ws);
      if (missingWs) return missingWs;

      const idList = [];
      if (Array.isArray(input.ids)) {
        for (let i = 0; i < input.ids.length; i += 1) {
          idList.push(sanitizePositiveInt(input.ids[i], `ids[${i}]`, { required: true }));
        }
      }
      if (input.id !== undefined && input.id !== null) {
        idList.push(sanitizePositiveInt(input.id, 'id', { required: true }));
      }
      const uniqueIds = [...new Set(idList)];
      if (uniqueIds.length === 0) {
        return { ok: false, error: "Provide 'ids' (array of positive integers) or 'id' (positive integer)" };
      }

      if (!hasColdDb(ws)) {
        return { ok: true, initialized: false, count: 0, items: [] };
      }

      const lineage = sanitizeBoolean(input.lineage ?? input.include_lineage, 'lineage') ?? false;
      const args = ['detail', `--workspace=${ws}`];
      if (cfg.dbPath) args.push(`--db=${resolveDbPath(ws)}`);
      if (lineage) args.push('--lineage');
      args.push('--json', '--', ...uniqueIds.map(String));

      const res = await run(args, { cwd: ws, signal: options.signal });
      if (!res.ok) return stripUndefined(res);

      const items = Array.isArray(res.data) ? res.data : [];
      return stripUndefined({ ok: true, initialized: true, count: items.length, items });
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async function memoryRecord(params = {}, options = {}) {
    try {
      const input = params && typeof params === 'object' ? params : {};
      const ws = resolveWorkspacePath(input.workspace, options.workspace || cfg.workspace);
      const missingWs = assertWorkspaceExists(ws);
      if (missingWs) return missingWs;

      const kind = sanitizeString(input.kind, 'kind', { required: true, allowEmpty: false });
      if (!VALID_KINDS.has(kind)) {
        return {
          ok: false,
          error: `Invalid 'kind' (${kind}); expected one of: ${[...VALID_KINDS].join(', ')}`,
        };
      }
      const title = sanitizeString(input.title, 'title', { required: true, allowEmpty: false });
      const body = sanitizeString(input.body, 'body', { required: true, allowEmpty: false });
      const scope = sanitizeString(input.scope, 'scope') || 'default';
      const topic = sanitizeString(input.topic ?? input.topic_key, 'topic');
      const importance = sanitizePositiveInt(input.importance, 'importance');
      if (importance !== undefined && importance > 5) {
        return { ok: false, error: "Parameter 'importance' must be an integer between 1 and 5" };
      }
      const halfLife = sanitizeNonNegativeNumber(input.half_life ?? input.half_life_days, 'half_life_days');
      if (halfLife !== undefined && halfLife <= 0) {
        return { ok: false, error: "Parameter 'half_life_days' must be > 0" };
      }
      const ttlSec = sanitizePositiveInt(input.ttl_sec, 'ttl_sec');
      const supersedesId = sanitizePositiveInt(input.supersedes_id ?? input.supersedes, 'supersedes_id');
      const receipts = sanitizeStringList(input.receipt_refs ?? input.receipts, 'receipt_refs');
      const approvedBy = sanitizeString(input.approved_by, 'approved_by');

      const args = [
        'record',
        `--workspace=${ws}`,
        `--kind=${kind}`,
        `--title=${title}`,
        `--body=${body}`,
        `--scope=${scope}`,
      ];
      if (cfg.dbPath) args.push(`--db=${resolveDbPath(ws)}`);
      if (topic) args.push(`--topic=${topic}`);
      if (importance !== undefined) args.push(`--importance=${importance}`);
      if (halfLife !== undefined) args.push(`--half-life=${halfLife}`);
      if (ttlSec !== undefined) args.push(`--ttl-sec=${ttlSec}`);
      if (supersedesId !== undefined) args.push(`--supersedes=${supersedesId}`);
      if (approvedBy) args.push(`--approved-by=${approvedBy}`);
      if (receipts) {
        for (const ref of receipts) {
          args.push(`--receipt=${ref}`);
        }
      }
      args.push('--json');

      const res = await run(args, { cwd: ws, signal: options.signal });
      if (!res.ok) return stripUndefined(res);
      const item = res.data && typeof res.data === 'object' ? res.data : {};
      return stripUndefined({ ok: true, ...item, item });
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async function receiptSearch(params = {}, options = {}) {
    try {
      const input = params && typeof params === 'object' ? params : {};
      const ws = resolveWorkspacePath(input.workspace, options.workspace || cfg.workspace);
      const missingWs = assertWorkspaceExists(ws);
      if (missingWs) return missingWs;

      const zoom = sanitizeString(input.zoom, 'zoom');
      const query = sanitizeString(input.query, 'query');
      if (!zoom && (!query || !query.trim())) {
        return { ok: false, error: "Provide non-empty 'query' or 'zoom' (<file_path>:<line_number>)" };
      }

      const paths = sanitizeStringList(input.paths ?? input.path, 'paths');
      const harness = sanitizeString(input.harness, 'harness');
      if (harness && !VALID_RECEIPT_HARNESSES.has(harness)) {
        return {
          ok: false,
          error: `Invalid 'harness' (${harness}); expected one of: ${[...VALID_RECEIPT_HARNESSES].join(', ')}`,
        };
      }
      const includeTools = sanitizeBoolean(input.include_tools, 'include_tools') ?? false;
      const includeInjected = sanitizeBoolean(input.include_injected, 'include_injected') ?? false;
      const limit = sanitizePositiveInt(input.limit, 'limit') ?? 10;
      const maxChars = sanitizePositiveInt(input.max_chars, 'max_chars') ?? 8000;
      const before = sanitizeNonNegativeInt(input.before, 'before');
      const after = sanitizeNonNegativeInt(input.after, 'after');

      const args = ['receipt', `--workspace=${ws}`, `--limit=${Math.min(limit, 100)}`, `--max-chars=${maxChars}`];
      if (harness) args.push(`--harness=${harness}`);
      if (includeTools) args.push('--include-tools');
      if (includeInjected) args.push('--include-injected');
      if (paths) {
        for (const p of paths) {
          args.push(`--path=${expandHome(p)}`);
        }
      }
      if (zoom) {
        args.push(`--zoom=${expandZoomSpec(zoom)}`);
        if (before !== undefined) args.push(`--before=${before}`);
        if (after !== undefined) args.push(`--after=${after}`);
        args.push('--json');
      } else {
        args.push('--json', '--', query);
      }

      const res = await run(args, { cwd: ws, signal: options.signal });
      if (!res.ok) return stripUndefined(res);

      if (zoom) {
        return stripUndefined({
          ok: true,
          ...(res.data && typeof res.data === 'object' ? res.data : { raw: res.raw }),
        });
      }
      const hits = Array.isArray(res.data) ? res.data : [];
      return stripUndefined({ ok: true, count: hits.length, hits });
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async function handoffCreate(params = {}, options = {}) {
    let tmpDir = null;
    try {
      const input = params && typeof params === 'object' ? params : {};
      const ws = resolveWorkspacePath(input.workspace, options.workspace || cfg.workspace);
      const missingWs = assertWorkspaceExists(ws);
      if (missingWs) return missingWs;

      const scope = assertSafeIdentifier(input.scope ?? 'default', 'scope');
      const taskId = assertSafeIdentifier(input.task_id, 'task_id');
      const role = resolveRoleName(input.role, ws, cfg.role);
      const sourceSession = sanitizeString(input.source_session, 'source_session') || 'dsh-session';
      const goal = sanitizeString(input.goal, 'goal', { required: true, allowEmpty: false });
      const nextStep = sanitizeString(input.next_step, 'next_step', { required: true, allowEmpty: false });
      const lockedDecisions = normalizeLockedDecisions(input.locked_decisions);
      const fileLocators = normalizeFileLocators(input.file_locators);
      const rejectedOptions = normalizeRejectedOptions(input.rejected_options);
      const externalOps = normalizeExternalOps(input.external_ops);
      const preferences = normalizePreferences(input.preferences);

      const payload = {
        scope,
        task_id: taskId,
        role,
        source_session: sourceSession,
        goal,
        next_step: nextStep,
        owner: sanitizeString(input.owner, 'owner') || 'agent',
        workspace: ws,
        authority_ref: sanitizeString(input.authority_ref, 'authority_ref') || 'SPEC.md',
        harness: sanitizeString(input.harness, 'harness') || 'dsh',
        live_facts: sanitizeStringList(input.live_facts, 'live_facts') || [],
        locked_decisions: lockedDecisions,
        rejected_options: rejectedOptions,
        prohibitions: sanitizeStringList(input.prohibitions, 'prohibitions') || [],
        completed: sanitizeStringList(input.completed, 'completed') || [],
        in_progress: sanitizeStringList(input.in_progress, 'in_progress') || [],
        blockers: sanitizeStringList(input.blockers, 'blockers') || [],
        file_locators: fileLocators,
        external_ops: externalOps,
        preferences,
        style_anchors: sanitizeStringList(input.style_anchors, 'style_anchors') || [],
        receipt_refs: sanitizeStringList(input.receipt_refs, 'receipt_refs') || [],
      };

      const revision = sanitizePositiveInt(input.revision, 'revision');
      if (revision !== undefined) payload.revision = revision;

      for (const optKey of [
        'deliverable',
        'current_phase',
        'out_of_scope',
        'next_step_prerequisite',
        'next_step_done_criteria',
      ]) {
        const val = sanitizeString(input[optKey], optKey);
        if (val) payload[optKey] = val;
      }

      const verifyPaths = sanitizeBoolean(input.verify_paths, 'verify_paths') ?? false;
      const persistDecisions = sanitizeBoolean(input.persist_decisions, 'persist_decisions') ?? false;
      const dryRun = sanitizeBoolean(input.dry_run, 'dry_run') ?? false;

      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-handoff-mem-'));
      const inputFile = path.join(tmpDir, 'handoff-input.json');
      fs.writeFileSync(inputFile, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600 });

      const args = ['handoff', `--workspace=${ws}`, `--input=${inputFile}`];
      if (cfg.dbPath) args.push(`--db=${resolveDbPath(ws)}`);
      if (verifyPaths) args.push('--verify-paths');
      if (persistDecisions) args.push('--persist-decisions');
      if (dryRun) args.push('--dry-run');
      args.push('--json');

      const res = await run(args, { cwd: ws, signal: options.signal });
      if (!res.ok) {
        if (res.data && typeof res.data === 'object' && res.data.passed === false) {
          return stripUndefined({
            ok: false,
            gate_failed: true,
            validation: res.data,
            error: res.error || 'Handoff blocked by G1-G5 integrity gates',
          });
        }
        return stripUndefined(res);
      }
      return stripUndefined({
        ok: true,
        ...(res.data && typeof res.data === 'object' ? res.data : { raw: res.raw }),
      });
    } catch (err) {
      return { ok: false, error: err.message };
    } finally {
      if (tmpDir) {
        try {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch {
          // 忽略临时文件清理异常
        }
      }
    }
  }

  /**
   * 同步拉取冷库 Top-5 active 决策与 [DEAD_END / 禁区] 红线（用于 System Prompt 唤醒）。
   * 性能优化与铁律：
   *   1. 冷库不存在时直接返回 ""，绝不偷偷建库；
   *   2. 按 memory.sqlite3 + memory.sqlite3-wal 的 mtimeMs + size 缓存，未变更时 0 次子进程；
   *   3. 未命中缓存时合并为单次 search --limit=20 调用，同步超时收紧至 <= 2000ms。
   */
  function buildWakeupBlock(workspace, maxChars = cfg.maxPromptChars) {
    if (!cfg.autoWakeup) return '';
    const ws = resolveWorkspacePath(workspace, cfg.workspace);
    if (!isExistingDirectory(ws)) return '';

    const dbPath = resolveDbPath(ws);
    const stamp = getColdDbStamp(dbPath);
    if (!stamp) return '';

    const cacheKey = `${dbPath}|${maxChars}`;
    const cached = wakeupCache.get(cacheKey);
    if (cached && cached.stamp === stamp) {
      stats.wakeupCacheHits += 1;
      return cached.text;
    }

    const args = ['search', `--workspace=${ws}`, '--limit=20', '--json', '--', ''];
    if (cfg.dbPath) args.splice(2, 0, `--db=${dbPath}`);
    const promptTimeout = Math.min(cfg.timeoutMs, SYNC_PROMPT_TIMEOUT_CAP_MS);
    const res = runSync(args, { cwd: ws, timeoutMs: promptTimeout, useNegativeCache: true });
    if (!res.ok) return '';

    const rawItems = Array.isArray(res.data)
      ? res.data
      : res.data && Array.isArray(res.data.items)
        ? res.data.items
        : [];

    const deadEnds = [];
    const decisions = [];
    const seen = new Set();
    for (const item of rawItems) {
      if (!item || typeof item.id !== 'number' || seen.has(item.id)) continue;
      if (item.status && item.status !== 'active') continue;
      if (item.kind === 'dead_end') {
        seen.add(item.id);
        deadEnds.push(item);
      } else if (item.kind === 'decision') {
        seen.add(item.id);
        decisions.push(item);
      }
    }

    const merged = [...deadEnds, ...decisions].slice(0, 5);
    let rendered = '';
    if (merged.length > 0) {
      const header = '[handoff-mem] Active Cold Memory (locked decisions & dead-end red lines):';
      const footer =
        'Use `handoff_memory_detail` or `handoff_memory_search` to expand full context on demand.';
      const lines = [header];
      for (const it of merged) {
        const title = String(it.title || '').replace(/\s+/g, ' ').trim();
        const scopeTag = it.scope && it.scope !== 'default' ? ` (${it.scope})` : '';
        const line = `- #${it.id} [${it.kind}]${scopeTag} ${title}`;
        const candidate = [...lines, line, footer].join('\n');
        if (candidate.length > maxChars) {
          if (lines.length === 1) {
            lines.push(truncateText(line, Math.max(40, maxChars - header.length - footer.length - 4)));
          }
          break;
        }
        lines.push(line);
      }
      lines.push(footer);
      rendered = truncateText(lines.join('\n'), maxChars);
    }

    wakeupCache.set(cacheKey, { stamp, text: rendered });
    if (wakeupCache.size > MAX_WAKEUP_CACHE_ENTRIES) {
      const oldestKey = wakeupCache.keys().next().value;
      if (oldestKey !== undefined) wakeupCache.delete(oldestKey);
    }
    return rendered;
  }

  /**
   * 同步评估四维换窗哨兵：
   *   - 绿灯 / 热缓存 / 冻结区 YELLOW 严格静默（返回 ""）
   *   - 严格信任上游 4D 引擎决策，不在客户端二次覆盖冻结区保护
   *   - 当 wait_for_safe_checkpoint === true 时，提醒先完成当前原子步到达安全检查点后再换窗
   *   - 同步超时收紧至 <= 2000ms，并复用 30s unavailable 负缓存
   */
  function evaluateSentinelLine(assembleContext, workspace, sentinelState) {
    if (!cfg.autoSentinel) return '';
    const extracted = extractTelemetryFromContext(assembleContext, cfg.telemetry, nowFn);
    if (!extracted.hasSignal) return '';

    const ws = resolveWorkspacePath(workspace || extracted.workspace, cfg.workspace);
    if (!isExistingDirectory(ws)) return '';

    if (
      extracted.telemetry.scan_path &&
      extracted.telemetry.context_pct === undefined &&
      extracted.telemetry.context_tokens === undefined &&
      extracted.telemetry.effective_turns === undefined &&
      extracted.telemetry.idle_sec === undefined &&
      extracted.telemetry.compact_count === undefined &&
      !fs.existsSync(expandHome(extracted.telemetry.scan_path))
    ) {
      return '';
    }

    let cliArgs;
    try {
      const dbOverride = cfg.dbPath ? resolveDbPath(ws) : undefined;
      cliArgs = buildStatusCliArgs(extracted.telemetry, ws, cfg.role, dbOverride);
    } catch {
      return '';
    }

    const promptTimeout = Math.min(cfg.timeoutMs, SYNC_PROMPT_TIMEOUT_CAP_MS);
    const res = runSync(cliArgs, { cwd: ws, timeoutMs: promptTimeout, useNegativeCache: true });
    if (!res.ok || !res.data || typeof res.data !== 'object') return '';

    const decision = res.data;
    const zone = String(decision.zone || 'GREEN').toUpperCase();
    const action = String(decision.action || 'KEEP').toUpperCase();
    const handoffDue = Boolean(decision.handoff_due);
    const waitSafe = Boolean(decision.wait_for_safe_checkpoint);

    // 严格遵守冻结区静默铁律：冻结区 YELLOW 不提醒，仅信任上游 4D 引擎红线/换窗决策
    const isFrozenYellow = Boolean(extracted.telemetry.freeze) && zone === 'YELLOW';
    const shouldAlert = !isFrozenYellow && (zone === 'RED' || action === 'HANDOFF' || handoffDue);
    if (!shouldAlert) return '';

    const nowSec = (extracted.nowMs !== undefined ? extracted.nowMs : nowFn()) / 1000;
    const compactCount = Number(extracted.telemetry.compact_count || 0);
    const key = `${ws}::${extracted.sessionKey}`;
    const prev = sentinelState?.get(key);

    if (prev && cfg.cooldownSec > 0) {
      const curRank = ZONE_RANK[zone] ?? 0;
      const prevRank = ZONE_RANK[prev.zone] ?? 0;
      const upgraded = curRank > prevRank;
      const compactIncreased = compactCount > prev.compactCount;
      const elapsed = nowSec - prev.ts;
      if (!upgraded && !compactIncreased && elapsed < cfg.cooldownSec) {
        return '';
      }
    }

    if (sentinelState) {
      sentinelState.set(key, {
        ts: nowSec,
        zone,
        action,
        compactCount,
      });
      if (sentinelState.size > MAX_SENTINEL_SESSIONS) {
        const oldestKey = sentinelState.keys().next().value;
        if (oldestKey !== undefined) sentinelState.delete(oldestKey);
      }
    }

    const statusLine = String(decision.status_line || `[${zone}] ${action}`);
    const topReason =
      Array.isArray(decision.reasons) && decision.reasons.length > 0
        ? String(decision.reasons[0]).replace(/\s+/g, ' ').trim()
        : 'Session crossed handoff threshold.';

    if (waitSafe) {
      return `[handoff-mem] ${statusLine} — ${topReason} Freeze Zone active: finish the current atomic step to reach a safe checkpoint, then call \`handoff_create\` before opening a fresh window.`;
    }
    return `[handoff-mem] ${statusLine} — ${topReason} Consider calling \`handoff_create\` before opening a fresh window.`;
  }

  return {
    config: cfg,
    stats,
    clearCaches,
    resolveBinary,
    resolveRole: (role, ws) => resolveRoleName(role, ws, cfg.role),
    resolveDbPath,
    hasColdDb,
    run,
    runSync,
    sessionStatus,
    memorySearch,
    memoryDetail,
    memoryRecord,
    receiptSearch,
    handoffCreate,
    buildWakeupBlock,
    evaluateSentinelLine,
  };
}

function buildToolOutputSpec() {
  return {
    schema: {
      type: 'object',
      additionalProperties: true,
      properties: {
        ok: { type: 'boolean' },
      },
      required: ['ok'],
    },
    render: (_args, value) => [
      {
        type: 'text',
        text: typeof value === 'string' ? value : JSON.stringify(value, null, 2),
      },
    ],
  };
}

function buildToolDefinitions(bridge) {
  const statusSchema = {
    type: 'object',
    additionalProperties: false,
    properties: {
      role: {
        type: 'string',
        enum: ['auto', 'orchestrator', 'coding', 'visual', 'writing', 'ops', 'critic'],
        description: 'Role profile (auto resolves from .handoff-mem/config.json or defaults to coding).',
      },
      harness: {
        type: 'string',
        enum: ['dsh', 'antigravity', 'claude-code', 'codex', 'cursor', 'cline', 'opencode'],
        description: 'Harness preset for capability adjustments.',
      },
      effective_turns: { type: 'integer', minimum: 0, description: 'Effective conversation turns.' },
      turns: { type: 'integer', minimum: 0, description: 'Alias of effective_turns.' },
      context_pct: { type: 'number', minimum: 0, maximum: 100, description: 'Context usage percentage.' },
      context_tokens: { type: 'integer', minimum: 0, description: 'Current context token count.' },
      context_limit: { type: 'integer', minimum: 1, description: 'Model context token limit.' },
      b10_mib: { type: 'number', minimum: 0, description: 'Recent 10-turn media payload in MiB.' },
      media_count: { type: 'integer', minimum: 0, description: 'Count of attached media items.' },
      media_equiv: { type: 'number', minimum: 0, description: 'Media equivalent load.' },
      w5_mib: { type: 'number', minimum: 0, description: 'Projected 5-step inline media replay wire MiB.' },
      drift_count: { type: 'integer', minimum: 0, description: 'Observed drift count.' },
      compact_count: { type: 'integer', minimum: 0, description: 'Number of prior compactions.' },
      freeze: { type: 'boolean', description: 'Whether the session is currently in a freeze zone.' },
      freeze_reason: { type: 'string', description: 'Optional reason for active freeze zone.' },
      idle_sec: { type: 'number', minimum: 0, description: 'Seconds elapsed since the previous turn.' },
      cache_ttl_sec: { type: 'integer', minimum: 0, description: 'Prompt Cache TTL window in seconds.' },
      cache_hit_ratio: { type: 'number', minimum: 0, maximum: 1, description: 'Observed Prompt Cache hit ratio.' },
      dynamic_state: { type: 'boolean', description: 'Whether decisions depend on mutable live state.' },
      state_age_sec: { type: 'integer', minimum: 0, description: 'Age of last verified live state in seconds.' },
      authority_changed: { type: 'boolean' },
      fact_conflict: { type: 'boolean' },
      version_pollution: { type: 'boolean' },
      file_ref: { type: 'boolean' },
      facts_externalized: { type: 'boolean' },
      params_externalized: { type: 'boolean' },
      checkpoint_ready: { type: 'boolean' },
      unconfirmed_ops: { type: 'boolean' },
      review_contaminated: { type: 'boolean' },
      next_step_exceeds_capacity: { type: 'boolean' },
      unknown_telemetry: { type: 'boolean' },
      scan_path: { type: 'string', description: 'Optional local session directory or JSONL transcript path to scan.' },
      auto_scan: { type: 'boolean', description: 'Auto-scan the latest local harness session when available.' },
      workspace: { type: 'string', description: 'Optional workspace directory override.' },
    },
  };

  const searchSchema = {
    type: 'object',
    additionalProperties: false,
    properties: {
      query: { type: 'string', description: 'Search query (empty lists top active records).' },
      scope: { type: 'string', description: 'Optional scope filter.' },
      kind: {
        type: 'string',
        enum: ['decision', 'dead_end', 'preference', 'fact', 'handoff'],
        description: 'Optional record kind filter.',
      },
      topic: { type: 'string', description: 'Optional topic key filter.' },
      topic_key: { type: 'string', description: 'Alias of topic.' },
      include_history: {
        type: 'boolean',
        description: 'Include superseded/retracted/expired records (default false).',
      },
      limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Maximum items to return (default 10).' },
      max_chars: { type: 'integer', minimum: 0, description: 'Optional JSON character budget.' },
      workspace: { type: 'string', description: 'Optional workspace directory override.' },
    },
  };

  const detailSchema = {
    type: 'object',
    additionalProperties: false,
    properties: {
      ids: {
        type: 'array',
        items: { type: 'integer', minimum: 1 },
        description: 'List of cold vault item IDs to expand.',
      },
      id: { type: 'integer', minimum: 1, description: 'Single cold vault item ID (shorthand).' },
      lineage: { type: 'boolean', description: 'Include supersession lineage chain.' },
      include_lineage: { type: 'boolean', description: 'Alias of lineage.' },
      workspace: { type: 'string', description: 'Optional workspace directory override.' },
    },
  };

  const recordSchema = {
    type: 'object',
    additionalProperties: false,
    required: ['kind', 'title', 'body'],
    properties: {
      kind: {
        type: 'string',
        enum: ['decision', 'dead_end', 'preference', 'fact', 'handoff'],
        description: 'Record kind (use dead_end for failed approaches to prevent revival).',
      },
      title: { type: 'string', description: 'Short summary title.' },
      body: { type: 'string', description: 'Full rationale, evidence, or constraints.' },
      scope: { type: 'string', description: 'Scope namespace (default "default").' },
      topic: { type: 'string', description: 'Optional topic key.' },
      topic_key: { type: 'string', description: 'Alias of topic.' },
      importance: { type: 'integer', minimum: 1, maximum: 5, description: 'Importance 1..5 (default 3).' },
      half_life_days: { type: 'number', description: 'Optional decay half-life in days.' },
      ttl_sec: { type: 'integer', minimum: 1, description: 'Optional hard expiration TTL in seconds.' },
      supersedes_id: {
        type: 'integer',
        minimum: 1,
        description: 'Atomically mark an older decision ID as superseded in the same transaction.',
      },
      receipt_refs: {
        type: 'array',
        items: { type: 'string' },
        description: 'Optional @receipt citations.',
      },
      approved_by: { type: 'string', description: 'Optional approver tag.' },
      workspace: { type: 'string', description: 'Optional workspace directory override.' },
    },
  };

  const receiptSchema = {
    type: 'object',
    additionalProperties: false,
    properties: {
      query: { type: 'string', description: 'Verbatim search query across local JSONL transcripts.' },
      paths: {
        type: 'array',
        items: { type: 'string' },
        description: 'Optional JSONL file or directory paths to search.',
      },
      harness: {
        type: 'string',
        enum: ['antigravity', 'claude-code', 'codex', 'generic'],
        description: 'Optional transcript format hint.',
      },
      include_tools: { type: 'boolean', description: 'Include tool call/result records.' },
      include_injected: { type: 'boolean', description: 'Include system-injected records.' },
      limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Maximum hits (default 10).' },
      max_chars: { type: 'integer', minimum: 1, description: 'Maximum total excerpt characters (default 8000).' },
      zoom: { type: 'string', description: 'Zoom verbatim context as <file_path>:<line_number>.' },
      before: { type: 'integer', minimum: 0, description: 'Lines before zoom target (default 2).' },
      after: { type: 'integer', minimum: 0, description: 'Lines after zoom target (default 2).' },
      workspace: { type: 'string', description: 'Optional workspace directory override.' },
    },
  };

  const handoffSchema = {
    type: 'object',
    additionalProperties: false,
    required: ['task_id', 'goal', 'next_step', 'locked_decisions', 'file_locators'],
    properties: {
      scope: { type: 'string', description: 'Safe identifier ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ (default "default").' },
      task_id: { type: 'string', description: 'Safe task identifier ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.' },
      role: {
        type: 'string',
        enum: ['auto', 'orchestrator', 'coding', 'visual', 'writing', 'ops', 'critic'],
      },
      source_session: { type: 'string', description: 'Source session ID (default "dsh-session").' },
      goal: { type: 'string', description: 'Concise overall task goal.' },
      next_step: { type: 'string', description: 'Single, concrete next step for the fresh window.' },
      owner: { type: 'string' },
      revision: { type: 'integer', minimum: 1, description: 'Optional revision (auto-increments if omitted).' },
      authority_ref: { type: 'string' },
      harness: { type: 'string', description: 'Harness label (default "dsh").' },
      deliverable: { type: 'string', description: 'Optional concrete deliverable description.' },
      current_phase: { type: 'string', description: 'Optional current workflow phase label.' },
      out_of_scope: { type: 'string', description: 'Optional explicit non-goals.' },
      next_step_prerequisite: { type: 'string', description: 'Optional precondition for Next Step.' },
      next_step_done_criteria: { type: 'string', description: 'Optional acceptance criteria for Next Step.' },
      live_facts: { type: 'array', items: { type: 'string' } },
      locked_decisions: {
        type: 'array',
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['decision'],
          properties: {
            id: { type: 'string' },
            decision: { type: 'string' },
            approved_by: { type: 'string' },
            source_ref: { type: 'string' },
          },
        },
        description: 'Locked decisions (at least one required by G2).',
      },
      rejected_options: {
        type: 'array',
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['option'],
          properties: {
            id: { type: 'string' },
            option: { type: 'string' },
            reason: { type: 'string' },
            reopen_condition: { type: 'string' },
          },
        },
      },
      prohibitions: { type: 'array', items: { type: 'string' } },
      completed: { type: 'array', items: { type: 'string' } },
      in_progress: { type: 'array', items: { type: 'string' } },
      blockers: { type: 'array', items: { type: 'string' } },
      file_locators: {
        type: 'array',
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['path'],
          properties: {
            path: { type: 'string' },
            symbol: { type: 'string' },
            version: { type: 'string' },
            purpose: { type: 'string' },
          },
        },
        description: 'Key file locators (at least one required by G4).',
      },
      external_ops: {
        type: 'array',
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['action'],
          properties: {
            op_id: { type: 'string' },
            action: { type: 'string' },
            status: { type: 'string', enum: ['SUCCESS', 'FAILED', 'UNKNOWN', 'PENDING'] },
            receipt: { type: 'string' },
            retryable: { type: 'boolean' },
          },
        },
        description: 'External operations and receipts (UNKNOWN ops must set retryable=false per G3).',
      },
      preferences: {
        type: 'array',
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['text'],
          properties: {
            id: { type: 'string' },
            text: { type: 'string' },
            scope: { type: 'string' },
            confirmed: { type: 'boolean' },
            verbatim_quote: { type: 'string' },
          },
        },
      },
      style_anchors: { type: 'array', items: { type: 'string' } },
      receipt_refs: { type: 'array', items: { type: 'string' } },
      verify_paths: { type: 'boolean' },
      persist_decisions: { type: 'boolean' },
      dry_run: { type: 'boolean' },
      workspace: { type: 'string', description: 'Optional workspace directory override.' },
    },
  };

  const makeExecOptions = (runtime) => ({
    signal: runtime?.signal,
    workspace: runtime?.workspace || runtime?.cwd,
  });

  const wrapHandler = (fn) => async (args = {}, runtime = {}) => {
    if (runtime?.signal?.aborted) {
      return { ok: false, aborted: true, error: 'Tool execution aborted' };
    }
    const result = await fn(args, makeExecOptions(runtime));
    return stripUndefined(result);
  };

  return [
    {
      name: 'handoff_session_status',
      description:
        'Evaluate 4D session health (Accuracy x Freeze Zone x Media Wire W5 x Prompt Cache TTL) via handoff-mem status and recommend KEEP, TRIM, COMPACT, or HANDOFF.',
      inputSchema: statusSchema,
      parameters: statusSchema,
      output: buildToolOutputSpec(),
      execute: wrapHandler((args, opts) => bridge.sessionStatus(args, opts)),
    },
    {
      name: 'handoff_memory_search',
      description:
        'L1 progressive-disclosure search over the local SQLite state-machine cold vault. Filters active, non-superseded records by default.',
      inputSchema: searchSchema,
      parameters: searchSchema,
      output: buildToolOutputSpec(),
      execute: wrapHandler((args, opts) => bridge.memorySearch(args, opts)),
    },
    {
      name: 'handoff_memory_detail',
      description:
        'L2 full-body expansion for one or more cold vault IDs, including [DEAD_END / 禁区] markers, receipt citations, and optional supersession lineage.',
      inputSchema: detailSchema,
      parameters: detailSchema,
      output: buildToolOutputSpec(),
      execute: wrapHandler((args, opts) => bridge.memoryDetail(args, opts)),
    },
    {
      name: 'handoff_memory_record',
      description:
        'Atomically record a decision, dead_end, preference, fact, or handoff into the cold vault. Pass supersedes_id to supersede an older record in one transaction.',
      inputSchema: recordSchema,
      parameters: recordSchema,
      output: buildToolOutputSpec(),
      execute: wrapHandler((args, opts) => bridge.memoryRecord(args, opts)),
    },
    {
      name: 'handoff_receipt_search',
      description:
        'Zero-LLM verbatim JSONL transcript search and zoom returning @receipt:<harness>:<session>:L<line> citations.',
      inputSchema: receiptSchema,
      parameters: receiptSchema,
      output: buildToolOutputSpec(),
      execute: wrapHandler((args, opts) => bridge.receiptSearch(args, opts)),
    },
    {
      name: 'handoff_create',
      description:
        'Validate G1-G5 integrity gates (<=150 lines, locked decisions, file locators, unique next step, zero secrets), publish an atomic hot handoff snapshot, and return the Single-Line Pointer Seed.',
      inputSchema: handoffSchema,
      parameters: handoffSchema,
      output: buildToolOutputSpec(),
      execute: wrapHandler((args, opts) => bridge.handoffCreate(args, opts)),
    },
  ];
}

function attachCleanup(targetCtx, cleanupFn) {
  if (typeof targetCtx?.effect === 'function') {
    targetCtx.effect(() => cleanupFn);
  } else if (typeof targetCtx?.on === 'function') {
    targetCtx.on('dispose', cleanupFn);
  }
}

function mountToolsService(targetCtx, bridge) {
  if (!targetCtx?.tools || typeof targetCtx.tools.register !== 'function') return;
  const disposers = [];
  let disposed = false;

  const cleanup = () => {
    if (disposed) return;
    disposed = true;
    while (disposers.length > 0) {
      const dispose = disposers.pop();
      try {
        if (typeof dispose === 'function') dispose();
      } catch {
        // fail-open on unload
      }
    }
  };

  for (const def of buildToolDefinitions(bridge)) {
    try {
      const dispose = targetCtx.tools.register(def);
      if (typeof dispose === 'function') disposers.push(dispose);
    } catch (err) {
      targetCtx?.logger?.warn?.(
        `[handoff-mem] Failed to register tool '${def.name}': ${err?.message || err}`,
      );
    }
  }

  attachCleanup(targetCtx, cleanup);
}

function mountSystemPromptService(targetCtx, bridge, sentinelState) {
  if (!targetCtx?.systemPrompt || typeof targetCtx.systemPrompt.section !== 'function') return;
  const disposers = [];
  let disposed = false;

  const cleanup = () => {
    if (disposed) return;
    disposed = true;
    sentinelState.clear();
    bridge.clearCaches();
    while (disposers.length > 0) {
      const dispose = disposers.pop();
      try {
        if (typeof dispose === 'function') dispose();
      } catch {
        // fail-open on unload
      }
    }
  };

  try {
    const disposeSection = targetCtx.systemPrompt.section({
      name: 'plugin:handoff-mem',
      order: 120,
      interpolate: false,
      text: (assembleContext = {}) => {
        if (disposed) return '';
        try {
          const extracted = extractTelemetryFromContext(assembleContext, bridge.config.telemetry);
          const ws = resolveWorkspacePath(extracted.workspace, bridge.config.workspace);
          const parts = [];
          const wakeup = bridge.buildWakeupBlock(ws, bridge.config.maxPromptChars);
          if (wakeup) parts.push(wakeup);

          const sentinel = bridge.evaluateSentinelLine(assembleContext, ws, sentinelState);
          if (sentinel) parts.push(sentinel);

          if (parts.length === 0) return '';
          return truncateText(parts.join('\n\n'), bridge.config.maxPromptChars);
        } catch (err) {
          targetCtx?.logger?.warn?.(`[handoff-mem] System prompt hook fail-open: ${err?.message || err}`);
          return '';
        }
      },
    });
    if (typeof disposeSection === 'function') disposers.push(disposeSection);
  } catch (err) {
    targetCtx?.logger?.warn?.(
      `[handoff-mem] Failed to register systemPrompt section: ${err?.message || err}`,
    );
  }

  attachCleanup(targetCtx, cleanup);
}

/**
 * Cordis v4 插件主入口：
 *   - 在真实 Cordis 运行时（存在 ctx.plugin）通过两个独立子插件分别声明 inject: ['tools']
 *     与 inject: ['systemPrompt']，避免可选依赖语法导致永久 PENDING，且任一服务缺失绝不阻塞另一项；
 *   - 在无 ctx.plugin 的轻量测试上下文中优雅回退直连 ctx.tools / ctx.systemPrompt。
 */
export function apply(ctx, config = {}) {
  const bridge = createBridge(config);
  const sentinelState = new Map();

  if (typeof ctx?.plugin === 'function') {
    ctx.plugin({
      name: 'handoff-mem:tools',
      inject: ['tools'],
      apply(subCtx) {
        mountToolsService(subCtx, bridge);
      },
    });
    ctx.plugin({
      name: 'handoff-mem:prompt',
      inject: ['systemPrompt'],
      apply(subCtx) {
        mountSystemPromptService(subCtx, bridge, sentinelState);
      },
    });
    attachCleanup(ctx, () => {
      sentinelState.clear();
      bridge.clearCaches();
    });
  } else {
    mountToolsService(ctx, bridge);
    mountSystemPromptService(ctx, bridge, sentinelState);
  }

  ctx?.logger?.debug?.(`[handoff-mem] Plugin mounted (cli=${bridge.resolveBinary()})`);
}

export default {
  name,
  DEFAULT_CONFIG,
  INSTALL_COMMANDS,
  unwrapWindowsCmdShim,
  extractTelemetryFromContext,
  resolveCliBinary,
  createBridge,
  apply,
};
