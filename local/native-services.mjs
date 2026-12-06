// SPDX-License-Identifier: AGPL-3.0-only
// Fixed local operations for the native backend, executed with the connector's OS identity.
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const PROCESS_LIMIT = 128;
const OUTPUT_LIMIT = 512 * 1024;
const WINDOWS_LIST = `[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$ErrorActionPreference='Stop'
Get-Process | ForEach-Object { [Console]::WriteLine(('{0} {1}' -f $_.Id,$_.ProcessName)) }`;
const WINDOWS_STATUS = "$ErrorActionPreference='Stop'; [Console]::WriteLine((Get-Service -Name $env:LOOMWARD_SERVICE_NAME -ErrorAction Stop).Status.ToString())";

export function normalizeNativeServices(services = []) {
  if (!Array.isArray(services) || services.length > 64) throw new Error('Expected at most 64 registered native services.');
  const unique = new Set();
  for (const name of services) {
    if (typeof name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$/.test(name) || name.endsWith('.')) {
      throw new Error('Invalid native service name.');
    }
    unique.add(name);
  }
  return [...unique];
}

export function nativeServiceTools(services = []) {
  const names = normalizeNativeServices(services);
  const entries = [['list_processes', 'List up to 128 local process IDs and executable names.', true]];
  if (names.length) {
    entries.push(['service_status', 'Read the current state of a registered local service.', true],
      ['start_service', 'Ask the operating system to start a registered local service.', false],
      ['stop_service', 'Ask the operating system to stop a registered local service. Its restart policy still applies.', false]);
  }
  return entries.map(([name, description, readOnlyHint]) => ({
    name, description,
    inputSchema: { type: 'object', properties: name === 'list_processes' ? {
      name: { type: 'string', minLength: 1, maxLength: 128, description: 'Literal substring of the executable name.' },
      after_pid: { type: 'integer', minimum: 0, description: 'Return PIDs after the last page.' },
    } : { name: { type: 'string', enum: [...names] } },
      required: name === 'list_processes' ? [] : ['name'], additionalProperties: false },
    annotations: { readOnlyHint, destructiveHint: !readOnlyHint, openWorldHint: false },
  }));
}

async function runSystemTool(file, args, options) {
  // System directories on Windows may use servicing hard links. Resolve the canonical
  // system path and accept only that exact file, never a junction to a project executable.
  if (process.platform === 'win32') {
    if ((await fs.realpath(file)).toLowerCase() !== file.toLowerCase() || !(await fs.stat(file)).isFile()) {
      throw new Error('Cannot verify the Windows system executable.');
    }
  }
  return (await execFileAsync(file, args, options)).stdout;
}

function processSummary(raw, filter, after) {
  const processes = [];
  for (const line of raw.split(/\r?\n/)) {
    const match = /^\s*(\d+)\s+(.+?)\s*$/.exec(line);
    if (!match) continue;
    const pid = Number(match[1]);
    // Some ps implementations return a full executable path, whereas Linux kernel threads use slash-delimited names like kworker/u16:2.
    const rawName = match[2];
    const baseName = process.platform === 'win32' || rawName.startsWith('/') || /^[A-Za-z]:\\/.test(rawName)
      ? rawName.split(/[\\/]/).pop()
      : rawName;
    const name = baseName.replace(/[\p{Cc}\p{Cf}]/gu, '').slice(0, 128);
    if (!Number.isSafeInteger(pid) || pid <= after || !name || !name.toLowerCase().includes(filter)) continue;
    processes.push({ pid, name });
  }
  processes.sort((left, right) => left.pid - right.pid);
  const truncated = processes.length > PROCESS_LIMIT;
  return { processes: processes.slice(0, PROCESS_LIMIT), truncated,
    ...(truncated && { next_after_pid: processes[PROCESS_LIMIT - 1].pid }) };
}

export function createNativeServiceHandler({
  services = [], platform = process.platform, uid = process.getuid?.(), runner = runSystemTool,
} = {}) {
  const registered = new Set(normalizeNativeServices(services));
  const windows = platform === 'win32', mac = platform === 'darwin';
  if (!windows && !mac && platform !== 'linux') throw new Error('Unsupported native service platform.');
  if (!windows && (!Number.isSafeInteger(uid) || uid < 0)) throw new Error('A local OS user is required.');
  const root = windows ? process.env.SystemRoot || 'C:\\Windows' : '/';
  if (windows && !/^[A-Za-z]:\\Windows$/i.test(root)) throw new Error('Cannot locate the trusted Windows system directory.');
  const system32 = path.win32.join(root, 'System32');
  const psHome = path.win32.join(system32, 'WindowsPowerShell', 'v1.0');
  const powershell = path.win32.join(psHome, 'powershell.exe');
  const env = windows ? { SystemRoot: root, WINDIR: root, PATH: system32, PSModulePath: path.win32.join(psHome, 'Modules') }
    : { PATH: '/usr/bin:/bin', LC_ALL: 'C' };
  if (platform === 'linux') {
    env.XDG_RUNTIME_DIR = '/run/user/' + uid;
    env.DBUS_SESSION_BUS_ADDRESS = 'unix:path=' + env.XDG_RUNTIME_DIR + '/bus';
  }

  async function run(file, args, signal, serviceName) {
    signal?.throwIfAborted();
    try {
      const stdout = await runner(file, args, {
        env: serviceName ? { ...env, LOOMWARD_SERVICE_NAME: serviceName } : { ...env },
        cwd: windows ? system32 : '/', shell: false, windowsHide: true, encoding: 'utf8',
        // A cold Windows PowerShell process can spend several seconds loading OS modules.
        timeout: windows && file === powershell ? 30000 : 10000, killSignal: 'SIGKILL', maxBuffer: OUTPUT_LIMIT, signal,
      });
      signal?.throwIfAborted();
      if (typeof stdout !== 'string' || Buffer.byteLength(stdout) > OUTPUT_LIMIT) throw new Error();
      return stdout;
    } catch {
      signal?.throwIfAborted();
      // execFile errors may contain stderr, arguments and service environment from launchctl print.
      throw new Error('The local OS operation could not be confirmed. Check service_status before retrying a change.');
    }
  }

  return async (tool, args = {}, { signal } = {}) => {
    if (!args || Array.isArray(args) || typeof args !== 'object') throw new Error('Invalid native operation arguments.');
    if (tool === 'list_processes') {
      const filter = args.name ?? '';
      const after = args.after_pid ?? -1;
      if (Object.keys(args).some(k => k !== 'name' && k !== 'after_pid') ||
          ('name' in args && (typeof args.name !== 'string' || !filter.length || filter.length > 128 || !filter.isWellFormed())) ||
          ('after_pid' in args && (!Number.isSafeInteger(args.after_pid) || after < 0))) {
        throw new Error('Invalid process list arguments.');
      }
      const output = windows
        ? await run(powershell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', WINDOWS_LIST], signal)
        : await run(mac ? '/bin/ps' : '/usr/bin/ps', ['-A', '-o', 'pid=', '-o', mac ? 'ucomm=' : 'comm='], signal);
      return processSummary(output, filter.toLowerCase(), after);
    }
    if (!['service_status', 'start_service', 'stop_service'].includes(tool)) throw new Error('Unknown native operation.');
    if (Object.keys(args).length !== 1 || !Object.hasOwn(args, 'name') || !registered.has(args.name)) {
      throw new Error('The operation requires one registered native service name.');
    }
    const { name } = args;
    const status = tool === 'service_status';
    const action = tool === 'start_service' ? 'start' : 'stop';
    let state;
    if (windows) {
      if (status) {
        const raw = await run(powershell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', WINDOWS_STATUS], signal, name);
        const value = raw.trim().toLowerCase();
        if (['running', 'stopped', 'paused', 'startpending', 'stoppending', 'continuepending', 'pausepending'].includes(value)) state = value;
      } else {
        await run(path.win32.join(system32, 'sc.exe'), [action, name], signal);
      }
    } else if (mac) {
      const target = 'gui/' + uid + '/' + name;
      if (status) {
        const raw = await run('/bin/launchctl', ['print', target], signal);
        state = /^\tstate = (running|not running|waiting|spawn scheduled|exited|stopped)\s*$/m.exec(raw)?.[1];
      } else {
        await run('/bin/launchctl', action === 'start' ? ['kickstart', target] : ['kill', 'SIGTERM', target], signal);
      }
    } else {
      const unit = name.endsWith('.service') ? name : name + '.service';
      const options = ['--user', '--no-pager', '--no-ask-password'];
      if (status) {
        const raw = await run('/usr/bin/systemctl', [...options, 'show', '--property=LoadState,ActiveState', '--', unit], signal);
        state = /^LoadState=not-found$/m.test(raw) ? 'not-found'
          : /^ActiveState=(active|reloading|inactive|failed|activating|deactivating|maintenance|refreshing)$/m.exec(raw)?.[1];
      } else {
        await run('/usr/bin/systemctl', [...options, action, '--', unit], signal);
      }
    }
    return status ? { name, state: state || 'unknown' } : { name, action, requested: true };
  };
}
