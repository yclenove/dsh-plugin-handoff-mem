import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import plugin, {
  INSTALL_COMMANDS,
  apply,
  createBridge,
  extractTelemetryFromContext,
  name,
  resolveCliBinary,
  unwrapWindowsCmdShim,
} from '../index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const PLUGIN_ENTRY = path.join(REPO_ROOT, 'index.js');
const PACKAGE_JSON_PATH = path.join(REPO_ROOT, 'package.json');
const CORDIS_PATCH_PATH = path.join(REPO_ROOT, 'cordis.patch.yml');

const EXPECTED_TOOLS = [
  'handoff_session_status',
  'handoff_memory_search',
  'handoff_memory_detail',
  'handoff_memory_record',
  'handoff_receipt_search',
  'handoff_create',
];

function assertNoUndefinedKeys(value, label = 'result') {
  assert.deepEqual(
    value,
    JSON.parse(JSON.stringify(value)),
    `${label} must not contain undefined keys or non-JSON-isomorphic values`,
  );
}

function assertValidToolContract(def) {
  assert.equal(typeof def.name, 'string');
  assert.equal(typeof def.description, 'string');
  assert.ok(def.description.length > 10);
  assert.equal(def.inputSchema.type, 'object');
  assert.deepEqual(def.parameters, def.inputSchema);
  assert.equal(typeof def.execute, 'function');

  // S0-3: @deepseek-ai/dsh-tools 强制 output: { schema, render } 契约
  assert.ok(def.output && typeof def.output === 'object', `${def.name} must define output`);
  assert.equal(def.output.schema?.type, 'object', `${def.name} output.schema.type must be object`);
  assert.equal(
    def.output.schema?.properties?.ok?.type,
    'boolean',
    `${def.name} output.schema.properties.ok must be boolean`,
  );
  assert.ok(
    Array.isArray(def.output.schema?.required) && def.output.schema.required.includes('ok'),
    `${def.name} output.schema.required must include 'ok'`,
  );
  assert.equal(typeof def.output.render, 'function', `${def.name} must define output.render`);

  const rendered = def.output.render({}, { ok: true, sample: 1 });
  assert.ok(Array.isArray(rendered) && rendered.length === 1);
  assert.equal(rendered[0].type, 'text');
  assert.equal(typeof rendered[0].text, 'string');
  assert.deepEqual(JSON.parse(rendered[0].text), { ok: true, sample: 1 });

  const schemaStr = JSON.stringify(def.inputSchema);
  assert.ok(!schemaStr.includes('"oneOf"'), `${def.name} schema should not use oneOf`);
  assert.ok(!schemaStr.includes('"anyOf"'), `${def.name} schema should not use anyOf`);
  assert.ok(!schemaStr.includes('"allOf"'), `${def.name} schema should not use allOf`);
}

/**
 * 轻量 Cordis v4 模拟上下文：支持 ctx.plugin({ name, inject, apply }) 按服务就绪条件独立挂载子插件。
 */
function createCordisV4MockContext({ hasTools = true, hasSystemPrompt = true } = {}) {
  const registeredTools = new Map();
  const registeredSections = new Map();
  const mountedSubPlugins = [];
  const skippedSubPlugins = [];
  const disposedTools = [];
  const disposedSections = [];
  const effectCleanups = [];
  const logs = [];

  const logger = {
    debug: (msg) => logs.push({ level: 'debug', msg }),
    info: (msg) => logs.push({ level: 'info', msg }),
    warn: (msg) => logs.push({ level: 'warn', msg }),
    error: (msg) => logs.push({ level: 'error', msg }),
  };

  const tools = hasTools
    ? {
        register(def) {
          assertValidToolContract(def);
          registeredTools.set(def.name, def);
          return () => {
            disposedTools.push(def.name);
            registeredTools.delete(def.name);
          };
        },
      }
    : undefined;

  const systemPrompt = hasSystemPrompt
    ? {
        section(sec) {
          registeredSections.set(sec.name, sec);
          return () => {
            disposedSections.push(sec.name);
            registeredSections.delete(sec.name);
          };
        },
      }
    : undefined;

  const makeScopeCtx = () => {
    const scopeCleanups = [];
    const scope = {
      logger,
      tools,
      systemPrompt,
      effect(fn) {
        const cleanup = fn();
        if (typeof cleanup === 'function') {
          scopeCleanups.push(cleanup);
          effectCleanups.push(cleanup);
        }
        return cleanup;
      },
      plugin(subPlugin) {
        // 严格验证 Cordis v4 inject 必须为数组（绝不能是 { optional: [...] } 对象）
        if (subPlugin.inject !== undefined) {
          assert.ok(
            Array.isArray(subPlugin.inject),
            `Sub-plugin '${subPlugin.name}' inject must be string[] in Cordis v4`,
          );
        }
        const deps = subPlugin.inject || [];
        const ready = deps.every((dep) => {
          if (dep === 'tools') return Boolean(tools);
          if (dep === 'systemPrompt') return Boolean(systemPrompt);
          return true;
        });
        if (!ready) {
          skippedSubPlugins.push(subPlugin.name);
          return { disposed: false };
        }
        mountedSubPlugins.push({ name: subPlugin.name, inject: [...deps] });
        const child = makeScopeCtx();
        subPlugin.apply(child);
        return child;
      },
    };
    return scope;
  };

  const ctx = makeScopeCtx();

  return {
    ctx,
    registeredTools,
    registeredSections,
    mountedSubPlugins,
    skippedSubPlugins,
    disposedTools,
    disposedSections,
    logs,
    disposeAll() {
      for (const cleanup of effectCleanups.splice(0).reverse()) {
        cleanup();
      }
    },
  };
}

function createDirectMockContext() {
  const base = createCordisV4MockContext();
  delete base.ctx.plugin;
  return base;
}

function detectRealCliBinary() {
  const resolved = resolveCliBinary();
  const probe = createBridge({ cliPath: resolved }).runSync(['--version'], { timeoutMs: 4000 });
  return probe.ok ? resolved : null;
}

function withTempWorkspace(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-hm-test-'));
  const cleanup = () => {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore cleanup error on Windows handle race
    }
  };
  try {
    const result = fn(dir);
    if (result && typeof result.then === 'function') {
      return result.finally(cleanup);
    }
    cleanup();
    return result;
  } catch (err) {
    cleanup();
    throw err;
  }
}

describe('dsh-plugin-handoff-mem: bundle manifest & Cordis v4 contract', () => {
  it('ships valid DSH package.json and cordis.patch.yml bundle schema (S0-1 & S2-5)', () => {
    const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, 'utf8'));
    assert.equal(pkg.name, 'dsh-plugin-handoff-mem');
    assert.deepEqual(pkg.dependencies, {});
    assert.equal(pkg.engines.node, '>=20.0.0');
    assert.equal(pkg.dsh?.bundle?.patch, './cordis.patch.yml');

    const patchRaw = fs.readFileSync(CORDIS_PATCH_PATH, 'utf8');
    assert.match(patchRaw, /-\s+insert:/);
    assert.match(patchRaw, /id:\s*plugin-handoff-mem/);
    assert.match(patchRaw, /name:\s*dsh-plugin-handoff-mem/);
    assert.ok(!/^\s*enabled\s*:/m.test(patchRaw), 'cordis.patch.yml must not include non-standard enabled key');
    assert.ok(!/^\s*path\s*:/m.test(patchRaw), 'cordis.patch.yml must not include non-standard path key');
    assert.match(patchRaw, /role:\s*"auto"/);
    assert.match(patchRaw, /cooldownSec:\s*900/);
    assert.match(patchRaw, /maxPromptChars:\s*1500/);
    assert.match(patchRaw, /autoWakeup:\s*true/);
    assert.match(patchRaw, /autoSentinel:\s*true/);
  });

  it('does NOT export invalid Cordis v4 top-level inject object and mounts independent sub-plugins (S0-2)', () => {
    assert.equal(name, 'handoff-mem');
    assert.equal('inject' in plugin, false, 'Top-level plugin must not export invalid inject object');
    assert.equal(typeof resolveCliBinary, 'function');
    assert.equal(typeof createBridge, 'function');
    assert.equal(typeof apply, 'function');

    // 1. 双服务就绪：两个独立子插件分别挂载
    const fullMock = createCordisV4MockContext({ hasTools: true, hasSystemPrompt: true });
    apply(fullMock.ctx, { cliPath: '/nonexistent/handoff-mem' });
    assert.deepEqual(fullMock.mountedSubPlugins, [
      { name: 'handoff-mem:tools', inject: ['tools'] },
      { name: 'handoff-mem:prompt', inject: ['systemPrompt'] },
    ]);
    assert.deepEqual([...fullMock.registeredTools.keys()], EXPECTED_TOOLS);
    const section = fullMock.registeredSections.get('plugin:handoff-mem');
    assert.ok(section);
    assert.equal(section.order, 120);
    assert.equal(section.interpolate, false);

    fullMock.disposeAll();
    assert.equal(fullMock.registeredTools.size, 0);
    assert.equal(fullMock.registeredSections.size, 0);
    assert.equal(fullMock.disposedTools.length, 6);
    assert.deepEqual(fullMock.disposedSections, ['plugin:handoff-mem']);
    assert.equal(section.text({}), '');

    // 2. 缺失 systemPrompt 时，tools 子插件不受阻塞正常挂载
    const toolsOnlyMock = createCordisV4MockContext({ hasTools: true, hasSystemPrompt: false });
    apply(toolsOnlyMock.ctx, { cliPath: '/nonexistent/handoff-mem' });
    assert.deepEqual(toolsOnlyMock.mountedSubPlugins, [
      { name: 'handoff-mem:tools', inject: ['tools'] },
    ]);
    assert.deepEqual(toolsOnlyMock.skippedSubPlugins, ['handoff-mem:prompt']);
    assert.deepEqual([...toolsOnlyMock.registeredTools.keys()], EXPECTED_TOOLS);
    toolsOnlyMock.disposeAll();

    // 3. 无 ctx.plugin 的极简上下文优雅回退直连
    const directMock = createDirectMockContext();
    apply(directMock.ctx, { cliPath: '/nonexistent/handoff-mem' });
    assert.deepEqual([...directMock.registeredTools.keys()], EXPECTED_TOOLS);
    assert.ok(directMock.registeredSections.has('plugin:handoff-mem'));
    directMock.disposeAll();
    assert.equal(directMock.registeredTools.size, 0);
    assert.equal(directMock.registeredSections.size, 0);
  });

  it('aligns handoff_create schema with handoff.py (S1-2 & S2-1)', () => {
    const mock = createCordisV4MockContext();
    apply(mock.ctx, { cliPath: '/nonexistent/handoff-mem' });
    const hoDef = mock.registeredTools.get('handoff_create');
    const props = hoDef.inputSchema.properties;

    // external_ops 字段严格对齐 handoff.py
    const opProps = props.external_ops.items.properties;
    assert.deepEqual(Object.keys(opProps).sort(), ['action', 'op_id', 'receipt', 'retryable', 'status']);
    assert.equal(opProps.target, undefined);
    assert.equal(opProps.note, undefined);

    // S2-1 可选字段全部存在
    for (const key of [
      'deliverable',
      'current_phase',
      'out_of_scope',
      'next_step_prerequisite',
      'next_step_done_criteria',
    ]) {
      assert.equal(props[key]?.type, 'string', `handoffSchema missing optional string field '${key}'`);
    }
    assert.equal(props.preferences.items.properties.verbatim_quote?.type, 'string');
    mock.disposeAll();
  });

  it('resolves CLI binary in priority order including HANDOFF_MEM_VENV and hardened Windows shim unwrap (S1-1 & S2-2)', () => {
    const makeFakeFs = (files) => ({
      statSync(p) {
        if (Object.prototype.hasOwnProperty.call(files, p)) {
          return { isFile: () => true };
        }
        const err = new Error('ENOENT');
        err.code = 'ENOENT';
        throw err;
      },
      readFileSync(p) {
        return files[p] ?? '';
      },
    });

    // 1. 显式 config.cliPath
    assert.equal(
      resolveCliBinary({
        cliPath: '/custom/bin/handoff-mem',
        _platform: 'linux',
        _env: { HANDOFF_MEM_BIN: '/env/bin/handoff-mem', HANDOFF_MEM_VENV: '/venv', PATH: '/usr/bin' },
        _homeDir: '/home/dev',
        _fs: makeFakeFs({}),
      }),
      '/custom/bin/handoff-mem',
    );

    // 2. HANDOFF_MEM_BIN
    assert.equal(
      resolveCliBinary({
        _platform: 'linux',
        _env: { HANDOFF_MEM_BIN: '~/custom/handoff-mem', HANDOFF_MEM_VENV: '/venv' },
        _homeDir: '/home/dev',
        _fs: makeFakeFs({}),
      }),
      '/home/dev/custom/handoff-mem',
    );

    // 3. HANDOFF_MEM_VENV (S2-2)
    const customVenvBin = '/opt/custom-hm-venv/bin/handoff-mem';
    assert.equal(
      resolveCliBinary({
        _platform: 'linux',
        _env: { HANDOFF_MEM_VENV: '/opt/custom-hm-venv', PATH: '/usr/bin' },
        _homeDir: '/home/dev',
        _fs: makeFakeFs({ [customVenvBin]: '' }),
      }),
      customVenvBin,
    );

    // 4. Windows %~dp0 shim 展开且跳过 REM / @echo / set 控制行
    const dp0Shim = 'C:\\Users\\Dev\\bin\\handoff-mem.cmd';
    const dp0Exe = 'C:\\Users\\Dev\\venv\\Scripts\\handoff-mem.exe';
    assert.equal(
      unwrapWindowsCmdShim(
        dp0Shim,
        makeFakeFs({
          [dp0Shim]: [
            '@echo off',
            'REM "C:\\evil\\handoff-mem.exe"',
            ':: "C:\\evil2\\handoff-mem.exe"',
            'setlocal',
            'set FOO=bar',
            '"%~dp0..\\venv\\Scripts\\handoff-mem.exe" %*',
          ].join('\r\n'),
          [dp0Exe]: 'MZ',
        }),
      ),
      dp0Exe,
    );

    // 5. 严防 UNC 路径劫持
    const uncShim = 'C:\\shims\\handoff-mem.cmd';
    assert.equal(
      unwrapWindowsCmdShim(
        uncShim,
        makeFakeFs({
          [uncShim]: '@echo off\r\n"\\\\attacker\\share\\handoff-mem.exe" %*\r\n',
          '\\\\attacker\\share\\handoff-mem.exe': 'MZ',
        }),
      ),
      uncShim,
    );

    // 6. 严防非本程序（evil.exe）或其他 %VAR% 劫持
    const evilShim = 'C:\\shims\\handoff-mem.cmd';
    assert.equal(
      unwrapWindowsCmdShim(
        evilShim,
        makeFakeFs({
          [evilShim]: '@echo off\r\n"C:\\Windows\\System32\\cmd.exe" /c echo pwn\r\n',
          'C:\\Windows\\System32\\cmd.exe': 'MZ',
        }),
      ),
      evilShim,
    );
    assert.equal(
      unwrapWindowsCmdShim(
        evilShim,
        makeFakeFs({
          [evilShim]: '@echo off\r\n"%USERPROFILE%\\handoff-mem.exe" %*\r\n',
        }),
      ),
      evilShim,
    );

    // 7. PATH 中有恶意 shim 时自动跳过并选用后续有效 exe
    const goodExe = 'D:\\ok\\handoff-mem.exe';
    assert.equal(
      resolveCliBinary({
        _platform: 'win32',
        _env: { LOCALAPPDATA: 'C:\\empty', PATH: 'C:\\shims;D:\\ok' },
        _homeDir: 'C:\\Users\\Dev',
        _fs: makeFakeFs({
          'C:\\shims\\handoff-mem.cmd': '@echo off\r\n"\\\\evil\\share\\handoff-mem.exe" %*\r\n',
          [goodExe]: 'MZ',
        }),
      }),
      goodExe,
    );
  });

  it('extracts telemetry and workspace from DSH AssembleContext.session (S1-3)', () => {
    const refNow = 1_750_000_000_000;
    const extracted = extractTelemetryFromContext(
      {
        session: {
          id: 'dsh-session-42',
          cwd: '/repo/demo',
          messages: [
            { role: 'user', content: 'hi' },
            { role: 'assistant', content: 'hello' },
            { role: 'user', content: 'check status' },
          ],
          usage: {
            promptTokens: 165_000,
            contextLimit: 200_000,
          },
          lastActivityAt: refNow - 420_000,
        },
      },
      undefined,
      () => refNow,
    );

    assert.equal(extracted.hasSignal, true);
    assert.equal(extracted.sessionKey, 'dsh-session-42');
    assert.equal(extracted.workspace, '/repo/demo');
    assert.equal(extracted.telemetry.effective_turns, 2);
    assert.equal(extracted.telemetry.context_tokens, 165_000);
    assert.equal(extracted.telemetry.context_limit, 200_000);
    assert.equal(extracted.telemetry.idle_sec, 420);

    // 10 位 Unix 秒与 ISO 字符串时间戳兼容
    const fromSec = extractTelemetryFromContext(
      { session: { id: 'sec-1', updatedAt: Math.floor((refNow - 300_000) / 1000) } },
      undefined,
      () => refNow,
    );
    assert.equal(fromSec.telemetry.idle_sec, 300);

    const fromIso = extractTelemetryFromContext(
      { session: { id: 'iso-1', updatedAt: new Date(refNow - 600_000).toISOString() } },
      undefined,
      () => refNow,
    );
    assert.equal(fromIso.telemetry.idle_sec, 600);

    // 空 AssembleContext 时静默无信号
    const empty = extractTelemetryFromContext({}, undefined, () => refNow);
    assert.equal(empty.hasSignal, false);
  });
});

describe('dsh-plugin-handoff-mem: fail-open degradation, negative cache & workspace checks', () => {
  it('returns friendly install guidance without throwing or undefined keys when CLI is absent (S0-3 & S1-5)', async () => {
    await withTempWorkspace(async (tmpDir) => {
      let fakeNow = 1_000_000;
      const missingBin = path.join(tmpDir, 'does-not-exist-handoff-mem');
      const mock = createCordisV4MockContext();
      apply(mock.ctx, {
        cliPath: missingBin,
        workspace: tmpDir,
        timeoutMs: 3000,
        now: () => fakeNow,
      });

      const st = await mock.registeredTools.get('handoff_session_status').execute({
        turns: 10,
        context_pct: 40,
      });
      assert.equal(st.ok, false);
      assert.equal(st.unavailable, true);
      assert.ok(st.hint.includes(INSTALL_COMMANDS.posix));
      assert.ok(st.hint.includes(INSTALL_COMMANDS.windows));
      assertNoUndefinedKeys(st, 'handoff_session_status unavailable');

      const rec = await mock.registeredTools.get('handoff_memory_record').execute({
        kind: 'decision',
        title: 'Test',
        body: 'Body',
      });
      assert.equal(rec.ok, false);
      assert.equal(rec.unavailable, true);
      assertNoUndefinedKeys(rec, 'handoff_memory_record unavailable');

      const ho = await mock.registeredTools.get('handoff_create').execute({
        task_id: 'task-1',
        goal: 'Goal',
        next_step: 'Next step',
        live_facts: ['Fact 1'],
        locked_decisions: [{ decision: 'Decision 1' }],
        file_locators: [{ path: 'index.js' }],
      });
      assert.equal(ho.ok, false);
      assert.equal(ho.unavailable, true);
      assertNoUndefinedKeys(ho, 'handoff_create unavailable');

      // 30 秒负缓存验证：sync 路径连续调用只实际尝试 1 次子进程
      const bridge = createBridge({
        cliPath: missingBin,
        workspace: tmpDir,
        now: () => fakeNow,
      });
      const r1 = bridge.runSync(['--version'], { cwd: tmpDir, useNegativeCache: true });
      assert.equal(r1.unavailable, true);
      assert.equal(bridge.stats.syncSpawns, 1);

      fakeNow += 10_000;
      const r2 = bridge.runSync(['--version'], { cwd: tmpDir, useNegativeCache: true });
      assert.equal(r2.unavailable, true);
      assert.equal(bridge.stats.syncSpawns, 1, 'Negative cache must suppress repeated sync spawn within 30s');
      assert.equal(bridge.stats.negativeCacheHits, 1);

      fakeNow += 25_000;
      bridge.runSync(['--version'], { cwd: tmpDir, useNegativeCache: true });
      assert.equal(bridge.stats.syncSpawns, 2, 'Expired negative cache should allow fresh probe');

      // systemPrompt.section 严格 fail-open 返回空串，不建库
      const section = mock.registeredSections.get('plugin:handoff-mem');
      assert.equal(section.text({ workspace: tmpDir, contextPct: 90, turns: 80 }), '');
      assert.equal(fs.existsSync(path.join(tmpDir, '.handoff-mem')), false);

      mock.disposeAll();
    });
  });

  it('reports explicit error when workspace directory does not exist instead of misdiagnosing CLI missing (S1-6)', async () => {
    await withTempWorkspace(async (tmpDir) => {
      const missingWs = path.join(tmpDir, 'nonexistent-workspace-dir');
      const bridge = createBridge({ cliPath: '/nonexistent/handoff-mem', workspace: tmpDir });

      const st = await bridge.sessionStatus({ workspace: missingWs, turns: 5 });
      assert.equal(st.ok, false);
      assert.notEqual(st.unavailable, true, 'Missing workspace must not be misdiagnosed as CLI unavailable');
      assert.match(st.error, /Workspace directory does not exist/);
      assertNoUndefinedKeys(st, 'missing workspace error');

      const sr = await bridge.memorySearch({ workspace: missingWs, query: 'test' });
      assert.equal(sr.ok, false);
      assert.notEqual(sr.unavailable, true);
      assert.match(sr.error, /Workspace directory does not exist/);
      assertNoUndefinedKeys(sr, 'missing workspace search error');
    });
  });

  it('handles AbortSignal cleanly without undefined keys (S2-4)', async () => {
    await withTempWorkspace(async (tmpDir) => {
      const controller = new AbortController();
      controller.abort();
      const mock = createCordisV4MockContext();
      apply(mock.ctx, { cliPath: '/nonexistent/handoff-mem', workspace: tmpDir });

      const res = await mock.registeredTools
        .get('handoff_session_status')
        .execute({ turns: 1 }, { signal: controller.signal });
      assert.equal(res.ok, false);
      assert.equal(res.aborted, true);
      assertNoUndefinedKeys(res, 'aborted tool result');
      mock.disposeAll();
    });
  });
});

describe('dsh-plugin-handoff-mem: security hardening & role aliases', () => {
  it('never uses child_process.exec / execSync or shell: true in plugin source', () => {
    const src = fs.readFileSync(PLUGIN_ENTRY, 'utf8');
    assert.ok(!/\bexec\s*\(/.test(src), 'index.js must never call exec()');
    assert.ok(!/\bexecSync\s*\(/.test(src), 'index.js must never call execSync()');
    assert.ok(!/shell\s*:\s*true/.test(src), 'index.js must never pass shell: true');
  });

  it('rejects path traversal, NUL bytes, and malformed external_ops before spawning CLI (S1-2)', async () => {
    await withTempWorkspace(async (tmpDir) => {
      const bridge = createBridge({ cliPath: '/nonexistent/handoff-mem', workspace: tmpDir });

      const badTask = await bridge.handoffCreate({
        scope: 'default',
        task_id: '../escape',
        goal: 'Goal',
        next_step: 'Next',
        live_facts: ['Fact'],
        locked_decisions: ['D1'],
        file_locators: ['index.js'],
      });
      assert.equal(badTask.ok, false);
      assert.match(badTask.error, /Invalid 'task_id'/);

      const badOp = await bridge.handoffCreate({
        scope: 'default',
        task_id: 'valid-task',
        goal: 'Goal',
        next_step: 'Next',
        live_facts: ['Fact'],
        locked_decisions: [{ decision: 'D1' }],
        file_locators: [{ path: 'index.js' }],
        external_ops: ['not-an-object'],
      });
      assert.equal(badOp.ok, false);
      assert.match(badOp.error, /external_ops\[0\] must be a plain object/);

      const badNul = await bridge.memoryRecord({
        kind: 'decision',
        title: 'bad\0title',
        body: 'body',
      });
      assert.equal(badNul.ok, false);
      assert.match(badNul.error, /NUL byte/);

      // S2-6 role aliases
      assert.equal(bridge.resolveRole('multimodal-av', tmpDir), 'visual');
      assert.equal(bridge.resolveRole('creative-prose', tmpDir), 'writing');
      assert.equal(bridge.resolveRole('blind-audit', tmpDir), 'critic');
    });
  });
});

const REAL_CLI = detectRealCliBinary();

describe(
  'dsh-plugin-handoff-mem: end-to-end integration against real handoff-mem CLI',
  { skip: !REAL_CLI ? 'Local handoff-mem CLI not installed in this environment' : false },
  () => {
    it('runs full lifecycle, Freeze Zone protection, DSH session telemetry, and SQLite mtime wakeup cache', async () => {
      await withTempWorkspace(async (tmpDir) => {
        const mock = createCordisV4MockContext();
        apply(mock.ctx, {
          cliPath: REAL_CLI,
          workspace: tmpDir,
          role: 'auto',
          cooldownSec: 900,
          maxPromptChars: 1500,
          autoWakeup: true,
          autoSentinel: true,
        });

        const tool = (toolName) => mock.registeredTools.get(toolName);
        const section = mock.registeredSections.get('plugin:handoff-mem');

        // 1. 空目录绝不偷偷建库，System Prompt 返回空串，search 返回未初始化空列表
        assert.equal(section.text({ workspace: tmpDir }), '');
        assert.equal(fs.existsSync(path.join(tmpDir, '.handoff-mem')), false);

        const emptySearch = await tool('handoff_memory_search').execute({ query: '' });
        assert.equal(emptySearch.ok, true);
        assert.equal(emptySearch.initialized, false);
        assert.equal(emptySearch.count, 0);
        assertNoUndefinedKeys(emptySearch, 'emptySearch');
        assert.equal(fs.existsSync(path.join(tmpDir, '.handoff-mem')), false);

        // 2. 写入旧决策 + 死胡同 + 原子替代新决策
        const oldDec = await tool('handoff_memory_record').execute({
          kind: 'decision',
          title: 'Use flat JSON ledger',
          body: 'Initial storage prototype before concurrency benchmarks.',
          scope: 'arch',
          topic: 'storage',
          importance: 4,
        });
        assert.equal(oldDec.ok, true);
        assertNoUndefinedKeys(oldDec, 'oldDec');
        const oldId = oldDec.id;

        const deadEnd = await tool('handoff_memory_record').execute({
          kind: 'dead_end',
          title: 'Background HTTP daemon sidecar',
          body: 'Rejected because port conflicts and orphan processes broke CI.',
          scope: 'arch',
          topic: 'runtime',
          importance: 5,
        });
        assert.equal(deadEnd.ok, true);
        assert.match(deadEnd.display_title, /\[DEAD_END \/ 禁区\]/);

        const newDec = await tool('handoff_memory_record').execute({
          kind: 'decision',
          title: 'Use single-file SQLite WAL + FTS5',
          body: 'Zero-daemon atomic state machine superseding flat JSON ledger.',
          scope: 'arch',
          topic: 'storage',
          importance: 5,
          supersedes_id: oldId,
          approved_by: 'architect',
        });
        assert.equal(newDec.ok, true);
        assert.equal(newDec.supersedes_id, oldId);

        // 3. 默认 search 过滤旧决策不诈尸 + 无 undefined 键
        const activeSearch = await tool('handoff_memory_search').execute({
          query: 'ledger',
          scope: 'arch',
        });
        assert.equal(activeSearch.ok, true);
        assertNoUndefinedKeys(activeSearch, 'activeSearch');
        const activeIds = activeSearch.items.map((it) => it.id);
        assert.ok(activeIds.includes(newDec.id));
        assert.ok(!activeIds.includes(oldId));

        // 4. detail + lineage 验证替代链
        const detail = await tool('handoff_memory_detail').execute({
          ids: [newDec.id],
          lineage: true,
        });
        assert.equal(detail.ok, true);
        assertNoUndefinedKeys(detail, 'detail');
        assert.deepEqual(
          detail.items[0].lineage.map((n) => n.id),
          [oldId, newDec.id],
        );

        // 5. receipt_search 原文检索与 zoom
        const transcriptPath = path.join(tmpDir, 'session-demo.jsonl');
        fs.writeFileSync(
          transcriptPath,
          [
            JSON.stringify({ role: 'user', content: 'Let us inspect cache warmup latency.' }),
            JSON.stringify({
              role: 'assistant',
              content: 'Confirmed error code E_SQLITE_BUSY_RETRY on step 42.',
            }),
            JSON.stringify({ role: 'user', content: 'Got it, record that constraint.' }),
          ].join('\n') + '\n',
          'utf8',
        );
        const receipt = await tool('handoff_receipt_search').execute({
          query: 'E_SQLITE_BUSY_RETRY',
          paths: [transcriptPath],
          harness: 'generic',
        });
        assert.equal(receipt.ok, true);
        assert.equal(receipt.count, 1);
        assert.match(receipt.hits[0].receipt_ref, /^@receipt:generic:/);
        assertNoUndefinedKeys(receipt, 'receipt');

        const zoomed = await tool('handoff_receipt_search').execute({
          zoom: `${transcriptPath}:2`,
          before: 1,
          after: 1,
          harness: 'generic',
        });
        assert.equal(zoomed.ok, true);
        assert.equal(zoomed.records.length, 3);
        assertNoUndefinedKeys(zoomed, 'zoomed');

        // 6. handoff_create 验证 G3 external_ops UNKNOWN+retryable 门禁拦截 & 合法过关
        const badUnknownOp = await tool('handoff_create').execute({
          scope: 'default',
          task_id: 'dsh-e2e-1',
          goal: 'Verify G3 rejects UNKNOWN retryable op',
          next_step: 'Wait for receipt verification',
          live_facts: ['DB migration status unconfirmed'],
          locked_decisions: [{ decision: 'Never auto-retry UNKNOWN external ops' }],
          file_locators: [{ path: 'index.js', purpose: 'plugin entrypoint' }],
          external_ops: [
            { op_id: 'OP-1', action: 'deploy_prod', status: 'UNKNOWN', retryable: true },
          ],
        });
        assert.equal(badUnknownOp.ok, false);
        assert.equal(badUnknownOp.gate_failed, true);
        assertNoUndefinedKeys(badUnknownOp, 'badUnknownOp');

        const passedHandoff = await tool('handoff_create').execute({
          scope: 'default',
          task_id: 'dsh-e2e-1',
          role: 'coding',
          source_session: 'dsh-sess-e2e',
          deliverable: 'Zero-dependency Cordis v4 plugin tarball',
          current_phase: 'verification',
          goal: 'Ship dsh-plugin-handoff-mem with zero runtime dependencies',
          next_step: 'Run npm pack --dry-run and review tarball manifest',
          live_facts: ['All unit tests pass on Node 24'],
          locked_decisions: [{ decision: 'Use pure execFile array arguments only' }],
          rejected_options: [{ option: 'shell exec', reason: 'Command injection risk' }],
          external_ops: [
            { op_id: 'OP-1', action: 'verify_pack', status: 'SUCCESS', receipt: 'pack-ok', retryable: false },
          ],
          preferences: [{ text: 'Keep zero runtime dependencies', scope: 'global', confirmed: true, verbatim_quote: 'dependencies = {}' }],
          file_locators: [{ path: 'index.js', purpose: 'Cordis plugin entrypoint' }],
        });
        assert.equal(passedHandoff.ok, true);
        assert.equal(passedHandoff.validation.passed, true);
        assert.ok(passedHandoff.pointer_seed.includes('[handoff-mem] Resume task=dsh-e2e-1'));
        assert.ok(fs.existsSync(passedHandoff.snapshot_path));
        assertNoUndefinedKeys(passedHandoff, 'passedHandoff');

        // 验证 output.render 对真实结果可用
        const hoRendered = tool('handoff_create').output.render({}, passedHandoff);
        assert.equal(hoRendered[0].type, 'text');
        assert.equal(JSON.parse(hoRendered[0].text).handoff_id, passedHandoff.handoff_id);

        // 7. S1-5 SQLite + WAL mtime/size 唤醒缓存：单次 CLI 查询 + 后续 0 子进程命中缓存
        const cachedBridge = createBridge({ cliPath: REAL_CLI, workspace: tmpDir });
        const w1 = cachedBridge.buildWakeupBlock(tmpDir, 1500);
        assert.ok(w1.includes('[DEAD_END / 禁区]'));
        assert.ok(w1.includes('Use single-file SQLite WAL + FTS5'));
        assert.ok(!w1.includes('Use flat JSON ledger'));
        assert.equal(cachedBridge.stats.syncSpawns, 1, 'Wakeup must use a single CLI call instead of 2');

        const w2 = cachedBridge.buildWakeupBlock(tmpDir, 1500);
        assert.equal(w2, w1);
        assert.equal(cachedBridge.stats.syncSpawns, 1, 'Unchanged cold DB must spawn 0 subprocesses');
        assert.equal(cachedBridge.stats.wakeupCacheHits, 1);

        // 写入新记录使 SQLite/WAL mtime/size 变更，缓存应自动失效并刷新
        const extraDec = await tool('handoff_memory_record').execute({
          kind: 'decision',
          title: 'Cache invalidation canary decision',
          body: 'Verifies SQLite + WAL stamp refreshes wakeup cache automatically.',
          scope: 'arch',
          importance: 5,
        });
        assert.equal(extraDec.ok, true);
        const w3 = cachedBridge.buildWakeupBlock(tmpDir, 1500);
        assert.ok(w3.includes('Cache invalidation canary decision'));
        assert.equal(cachedBridge.stats.syncSpawns, 2, 'Mutated cold DB must invalidate wakeup cache');

        // 8. S1-4 冻结区（Freeze Zone）保护：
        //    8a. YELLOW + COLD + freeze=true 必须严格静默不破冻结区
        const frozenYellow = section.text({
          workspace: tmpDir,
          contextPct: 60,
          turns: 35,
          idleSec: 600,
          freeze: true,
          sessionId: 'sess-freeze',
          nowMs: 1_000_000,
        });
        assert.ok(frozenYellow.includes('Active Cold Memory'));
        assert.ok(
          !frozenYellow.includes('Consider calling `handoff_create`'),
          'Frozen YELLOW+COLD must stay silent to protect atomic operation',
        );
        assert.ok(!frozenYellow.includes('Freeze Zone active'));

        //    8b. RED + freeze=true -> wait_for_safe_checkpoint 文案（先完成当前原子步再换窗）
        const frozenRed = section.text({
          workspace: tmpDir,
          contextPct: 86,
          turns: 80,
          idleSec: 600,
          freeze: true,
          sessionId: 'sess-freeze',
          nowMs: 1_010_000,
        });
        assert.ok(frozenRed.includes('[RED]'));
        assert.ok(
          frozenRed.includes('Freeze Zone active: finish the current atomic step to reach a safe checkpoint'),
          'Frozen RED must instruct completing atomic step before handoff',
        );

        // 9. S1-3 真实 DSH AssembleContext.session 驱动冷窗换窗、冷却抑制与 RED 升级穿透
        const baseNow = 2_000_000;
        const dshColdPrompt = section.text({
          session: {
            id: 'dsh-live-1',
            cwd: tmpDir,
            messages: Array.from({ length: 70 }, (_, i) => ({ role: i % 2 === 0 ? 'user' : 'assistant' })),
            usage: { promptTokens: 120_000, contextLimit: 200_000 },
            lastActivityAt: baseNow - 600_000,
          },
          nowMs: baseNow,
        });
        assert.ok(dshColdPrompt.includes('Consider calling `handoff_create`'));

        // 冷却期内（60s < 900s）静默
        const dshCooled = section.text({
          session: {
            id: 'dsh-live-1',
            cwd: tmpDir,
            messages: Array.from({ length: 72 }, (_, i) => ({ role: i % 2 === 0 ? 'user' : 'assistant' })),
            usage: { promptTokens: 122_000, contextLimit: 200_000 },
            lastActivityAt: baseNow - 600_000,
          },
          nowMs: baseNow + 60_000,
        });
        assert.ok(!dshCooled.includes('Consider calling `handoff_create`'));

        // 升级到 RED 穿透冷却
        const dshEscalated = section.text({
          session: {
            id: 'dsh-live-1',
            cwd: tmpDir,
            messages: Array.from({ length: 160 }, (_, i) => ({ role: i % 2 === 0 ? 'user' : 'assistant' })),
            usage: { promptTokens: 176_000, contextLimit: 200_000 },
            lastActivityAt: baseNow - 600_000,
          },
          nowMs: baseNow + 70_000,
        });
        assert.ok(dshEscalated.includes('[RED]'));
        assert.ok(dshEscalated.includes('Consider calling `handoff_create`'));

        // 10. 安全实测：恶意 shell 注入字符串与前导 '-' 参数走 execFile 绝不触发 shell 执行
        const pwnFile = path.join(tmpDir, 'pwned.txt');
        const evilTitle = `-flag; rm -rf /; touch "${pwnFile}"`;
        const evilBody = '$(id) `uname -a` & echo injected';
        const evilRec = await tool('handoff_memory_record').execute({
          kind: 'fact',
          title: evilTitle,
          body: evilBody,
          scope: 'security',
        });
        assert.equal(evilRec.ok, true);
        assert.equal(evilRec.title, evilTitle);
        assert.equal(evilRec.body, evilBody);
        assert.equal(fs.existsSync(pwnFile), false, 'shell injection must never execute');

        const evilSearch = await tool('handoff_memory_search').execute({
          query: '-flag; rm -rf /',
          scope: 'security',
        });
        assert.equal(evilSearch.ok, true);
        assert.ok(evilSearch.items.some((it) => it.id === evilRec.id));

        mock.disposeAll();
      });
    });
  },
);
