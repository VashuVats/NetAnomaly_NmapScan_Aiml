/**
 * Multi-tool scan pipeline used by POST /api/scan with scanType "multi".
 *
 *   1. Discovery (in parallel): naabu, RustScan, masscan  -> which ports are open
 *   2. Fingerprint:             nmap -sV only on the ports found in step 1 (fast, accurate)
 *   3. Web:                     httpx on every open port (title, status, server, tech stack)
 *   4. Vulnerabilities (opt-in): nuclei on the web URLs found in step 3
 *   5. Passive intel:           Shodan host API (needs SHODAN_API_KEY), optional Shodan search query
 *   6. Aggregate:               merge everything, remove duplicates (see aggregate.js)
 *
 * Tools that are not installed are skipped and reported, so the scan still works with only nmap.
 * Every tool is started with an argument array (never through a shell).
 */
const { spawn } = require('child_process');
const fs = require('fs/promises');
const fss = require('fs');
const os = require('os');
const path = require('path');
const dns = require('dns').promises;
const { PARSERS, isIp } = require('./parsers');
const { aggregate, toText } = require('./aggregate');

// Common TCP ports for masscan in "top" mode (masscan has no top-ports list of its own).
const COMMON_PORTS = '21-23,25,53,80,81,88,110,111,135,139,143,389,443,445,465,500,514,587,593,631,636,873,993,995,'
  + '1080,1194,1433,1521,1723,1883,2049,2082,2083,2181,2375,2376,3000,3128,3306,3389,4443,4848,5000,5432,5601,5672,'
  + '5900,5985,5986,6379,6443,7001,7443,8000,8008,8080-8091,8161,8443,8500,8888,9000,9090,9092,9200,9300,9443,'
  + '10000,10250,11211,15672,27017,50000';

const BIN = {
  nmap: process.env.NMAP_BIN || 'nmap',
  naabu: process.env.NAABU_BIN || 'naabu',
  rustscan: process.env.RUSTSCAN_BIN || 'rustscan',
  masscan: process.env.MASSCAN_BIN || 'masscan',
  // Kali ships a Python "httpx" too; point HTTPX_BIN at ProjectDiscovery's binary if needed.
  httpx: process.env.HTTPX_BIN || 'httpx',
  nuclei: process.env.NUCLEI_BIN || 'nuclei',
};

const MAX_OUTPUT = 20 * 1024 * 1024;
const SHODAN_MAX_HOSTS = Number(process.env.SHODAN_MAX_HOSTS || 16);

/** Find a binary on PATH (handles Windows PATHEXT). */
function which(bin) {
  if (bin.includes('/') || bin.includes('\\')) return fss.existsSync(bin) ? bin : null;
  const exts = process.platform === 'win32' ? (process.env.PATHEXT || '.EXE;.CMD;.BAT').split(';') : [''];
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    for (const ext of exts) {
      const full = path.join(dir, bin + ext);
      try { fss.accessSync(full, fss.constants.X_OK); return full; } catch { /* keep looking */ }
    }
  }
  return null;
}

function availableTools() {
  const tools = Object.fromEntries(Object.entries(BIN).map(([name, bin]) => [name, Boolean(which(bin))]));
  tools.shodan = Boolean(process.env.SHODAN_API_KEY); // an API, not a binary
  return tools;
}

/** Run a command, collect stdout. Never rejects: returns a status instead. */
function run(name, args, { timeoutMs = 300000, input } = {}) {
  const started = Date.now();
  return new Promise((resolve) => {
    let out = '';
    let err = '';
    let done = false;
    const finish = (status, extra = {}) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ name, status, stdout: out, stderr: err.slice(-2000), durationMs: Date.now() - started,
        command: [BIN[name] || name, ...args].join(' '), ...extra });
    };
    let p;
    try {
      p = spawn(BIN[name] || name, args, { windowsHide: true });
    } catch (e) {
      resolve({ name, status: 'error', error: e.message, stdout: '', stderr: '', durationMs: 0, command: name });
      return;
    }
    const timer = setTimeout(() => { p.kill('SIGKILL'); finish('timeout'); }, timeoutMs);
    p.stdout.on('data', (d) => { if (out.length < MAX_OUTPUT) out += d.toString(); });
    p.stderr.on('data', (d) => { err += d.toString(); if (err.length > 8000) err = err.slice(-4000); });
    p.on('error', (e) => finish(e.code === 'ENOENT' ? 'not installed' : 'error', { error: e.message }));
    p.on('close', (code) => finish(code === 0 || out.trim() ? 'ok' : 'error', { exitCode: code }));
    if (input != null) { p.stdin.on('error', () => {}); p.stdin.end(input); }
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function resolveTarget(target) {
  if (isIp(target) || target.includes('/')) return { ips: isIp(target) ? [target] : [], hostname: null, cidr: target.includes('/') ? target : null };
  try {
    const recs = await dns.lookup(target, { all: true });
    return { ips: [...new Set(recs.map((r) => r.address))], hostname: target, cidr: null };
  } catch {
    return { ips: [], hostname: target, cidr: null };
  }
}

/**
 * @param {string} target       validated IP, hostname or CIDR
 * @param {Object} [opts]
 * @param {'top'|'full'} [opts.ports]   top ~1000 ports (default) or all 65535
 * @param {boolean} [opts.vuln]         run nuclei on web services
 * @param {string}  [opts.shodanQuery]  extra Shodan search query (uses query credits)
 * @param {string[]} [opts.tools]       limit to these tools
 * @param {Function} [opts.fetch]       for tests
 */
async function runMultiScan(target, opts = {}) {
  const started = Date.now();
  const mode = opts.ports === 'full' ? 'full' : 'top';
  const want = (t) => !opts.tools || opts.tools.includes(t);
  const doFetch = opts.fetch || globalThis.fetch;
  const shodanKey = opts.shodanKey ?? process.env.SHODAN_API_KEY;
  const runner = opts.run || run;
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'netscan-multi-'));
  const raw = {};
  const toolRuns = [];
  const record = (r, extra = {}) => {
    toolRuns.push({ name: r.name, status: r.status, durationMs: r.durationMs, command: r.command,
      ...(r.status !== 'ok' && r.stderr ? { error: r.stderr.trim().split('\n').slice(-3).join(' ') } : {}),
      ...(r.error ? { error: r.error } : {}), ...extra });
  };
  const addRaw = (tool, text) => { if (text) (raw[tool] = raw[tool] || []).push(text); };

  try {
    const { ips, hostname, cidr } = await resolveTarget(target);
    const masscanTarget = cidr || ips.join(',');

    // ---- 1) discovery -------------------------------------------------------
    const discovery = [];
    if (want('naabu')) {
      discovery.push(runner('naabu', ['-host', target, '-json', '-silent', ...(mode === 'full' ? ['-p', '-'] : ['-top-ports', '1000']), '-rate', process.env.NAABU_RATE || '1000'], { timeoutMs: 6 * 60000 })
        .then((r) => { record(r); if (r.status === 'ok') addRaw('naabu', r.stdout); }));
    }
    if (want('rustscan')) {
      discovery.push(runner('rustscan', ['-a', target, '-g', '--ulimit', '5000', ...(mode === 'full' ? ['-r', '1-65535'] : ['--top']), '--scan-order', 'serial'], { timeoutMs: 6 * 60000 })
        .then((r) => { record(r); if (r.status === 'ok') addRaw('rustscan', r.stdout); }));
    }
    if (want('masscan')) {
      if (!masscanTarget) {
        toolRuns.push({ name: 'masscan', status: 'skipped', error: 'masscan needs an IP address; the host name did not resolve' });
      } else {
        const file = path.join(tmp, 'masscan.json');
        discovery.push(runner('masscan', [masscanTarget, `-p${mode === 'full' ? '1-65535' : COMMON_PORTS}`, '--rate', process.env.MASSCAN_RATE || '1000', '-oJ', file, '--wait', '3'], { timeoutMs: 8 * 60000 })
          .then(async (r) => {
            const text = await fs.readFile(file, 'utf8').catch(() => '');
            if (r.status === 'error' && text.trim()) r.status = 'ok';
            record(r);
            addRaw('masscan', text);
          }));
      }
    }
    await Promise.all(discovery);

    const discovered = aggregate(Object.entries(raw).flatMap(([tool, outs]) => outs.flatMap((o) => PARSERS[tool](o))));
    const openPorts = [...new Set(discovered.hosts.flatMap((h) => h.ports.filter((p) => p.protocol === 'tcp' && p.state === 'open').map((p) => p.port)))].sort((a, b) => a - b);
    const liveIps = discovered.hosts.filter((h) => h.openPorts).map((h) => h.address);

    // ---- 2) nmap fingerprint ------------------------------------------------
    if (want('nmap')) {
      const xmlFile = path.join(tmp, 'nmap.xml');
      // Scan only what discovery found. Fall back to a normal top-ports scan when discovery found nothing.
      const scanTargets = openPorts.length && liveIps.length ? liveIps : [target];
      const portArgs = openPorts.length ? ['-p', openPorts.join(',')] : (mode === 'full' ? ['-p-'] : ['--top-ports', '1000']);
      const r = await runner('nmap', ['-sV', '--version-light', '-Pn', '-T4', ...portArgs, '-oX', xmlFile, ...scanTargets], { timeoutMs: 10 * 60000 });
      const xml = await fs.readFile(xmlFile, 'utf8').catch(() => '');
      if (xml.includes('<nmaprun')) { addRaw('nmap', xml); if (r.status === 'error') r.status = 'ok'; }
      record(r, { portsScanned: openPorts.length ? openPorts.length : (mode === 'full' ? 65535 : 1000), focused: Boolean(openPorts.length) });
    }

    // ---- 3) httpx on every open TCP port -------------------------------------
    let merged = aggregate(Object.entries(raw).flatMap(([tool, outs]) => outs.flatMap((o) => PARSERS[tool](o))));
    const httpTargets = [];
    for (const h of merged.hosts) {
      for (const p of h.ports) {
        if (p.protocol !== 'tcp' || p.state !== 'open') continue;
        httpTargets.push(`${h.address}:${p.port}`);
        for (const n of h.hostnames.slice(0, 3)) httpTargets.push(`${n}:${p.port}`);
      }
    }
    let webUrls = [];
    if (want('httpx') && httpTargets.length) {
      const r = await runner('httpx', ['-json', '-silent', '-title', '-status-code', '-tech-detect', '-web-server', '-ip', '-no-color', '-timeout', '8'],
        { timeoutMs: 4 * 60000, input: [...new Set(httpTargets)].slice(0, 500).join('\n') });
      record(r);
      if (r.status === 'ok') {
        addRaw('httpx', r.stdout);
        webUrls = [...new Set(PARSERS.httpx(r.stdout).filter((o) => o.kind === 'web').map((o) => o.url).filter(Boolean))];
      }
    }

    // ---- 4) nuclei (opt-in, it sends real attack payloads) -------------------
    if (opts.vuln && want('nuclei')) {
      if (!webUrls.length) {
        toolRuns.push({ name: 'nuclei', status: 'skipped', error: 'no web services found' });
      } else {
        const r = await runner('nuclei', ['-jsonl', '-silent', '-no-color', '-severity', 'low,medium,high,critical', '-rate-limit', '50', '-timeout', '8'],
          { timeoutMs: 12 * 60000, input: webUrls.slice(0, 200).join('\n') });
        record(r);
        if (r.status === 'ok') addRaw('nuclei', r.stdout);
      }
    }

    // ---- 5) Shodan ------------------------------------------------------------
    if (want('shodan')) {
      if (!shodanKey) {
        toolRuns.push({ name: 'shodan', status: 'skipped', error: 'set SHODAN_API_KEY in .env to add Shodan data' });
      } else {
        const { isPublicIp } = require('../services/intel');
        merged = aggregate(Object.entries(raw).flatMap(([tool, outs]) => outs.flatMap((o) => PARSERS[tool](o))));
        const candidates = [...new Set([...merged.hosts.map((h) => h.address), ...ips])].filter(isPublicIp).slice(0, SHODAN_MAX_HOSTS);
        const t0 = Date.now();
        let ok = 0; const errors = [];
        for (const ip of candidates) {
          try {
            const res = await doFetch(`https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(shodanKey)}`);
            if (res.status === 404) { ok += 1; continue; } // Shodan has no data for this IP
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            addRaw('shodan', await res.text());
            ok += 1;
          } catch (e) { errors.push(`${ip}: ${e.message}`); }
          await sleep(opts.shodanDelayMs ?? 1000); // Shodan allows about 1 request per second
        }
        if (opts.shodanQuery) {
          try {
            const res = await doFetch(`https://api.shodan.io/shodan/host/search?key=${encodeURIComponent(shodanKey)}&query=${encodeURIComponent(opts.shodanQuery)}`);
            if (!res.ok) throw new Error(`search HTTP ${res.status}`);
            addRaw('shodan', await res.text());
          } catch (e) { errors.push(`query: ${e.message}`); }
        } else if (hostname && !cidr) {
          // Free on every plan: DNS names Shodan knows for this domain
          try {
            const res = await doFetch(`https://api.shodan.io/dns/domain/${encodeURIComponent(hostname)}?key=${encodeURIComponent(shodanKey)}`);
            if (res.ok) {
              const d = await res.json();
              const obs = (d.data || []).filter((x) => (x.type === 'A' || x.type === 'AAAA') && isIp(x.value))
                .map((x) => ({ kind: 'hostname', source: 'shodan', hostname: x.subdomain ? `${x.subdomain}.${hostname}` : hostname, ips: [x.value] }));
              raw._shodanDns = obs;
            }
          } catch { /* optional */ }
        }
        toolRuns.push({ name: 'shodan', status: errors.length && !ok ? 'error' : 'ok', durationMs: Date.now() - t0,
          command: `Shodan API: ${candidates.length} host lookup(s)${opts.shodanQuery ? ' + 1 search' : ''}`,
          ...(errors.length ? { error: errors.slice(0, 3).join('; ') } : {}) });
      }
    }

    // ---- 6) aggregate everything ----------------------------------------------
    const extra = raw._shodanDns || [];
    delete raw._shodanDns;
    const observations = [...Object.entries(raw).flatMap(([tool, outs]) => outs.flatMap((o) => PARSERS[tool](o))), ...extra];
    const elapsedSeconds = Math.round((Date.now() - started) / 100) / 10;
    const result = aggregate(observations, { target, tools: toolRuns, elapsedSeconds });
    if (!toolRuns.some((t) => t.status === 'ok')) {
      const e = new Error('None of the scan tools could run. Install nmap at least (see backend/recon/README.md).');
      e.toolRuns = toolRuns;
      throw e;
    }
    result.stats.summary = `${result.stats.openPorts} open ports on ${result.stats.hostsUp} host(s); ${result.stats.duplicatesRemoved} duplicate findings merged`;
    return { ...result, scanOutput: toText(result) };
  } finally {
    fs.rm(tmp, { recursive: true, force: true }).catch(() => {});
  }
}

module.exports = { runMultiScan, availableTools, which, COMMON_PORTS };
