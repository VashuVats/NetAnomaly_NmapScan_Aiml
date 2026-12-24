const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const os = require('os');
const P = require('../recon/parsers');
const { aggregateRaw, toText } = require('../recon/aggregate');
const { runMultiScan } = require('../recon/pipeline');

const dir = path.join(__dirname, 'fixtures', 'recon');
const read = (f) => fs.readFileSync(path.join(dir, f), 'utf8');

const RAW = {
  naabu: read('naabu.jsonl'),
  rustscan: read('rustscan.txt'),
  masscan: read('masscan.json'),
  nmap: read('nmap.xml'),
  httpx: read('httpx.jsonl'),
  nuclei: read('nuclei.jsonl'),
  shodan: read('shodan-host.json'),
};

test('parsers read each tool format', () => {
  assert.deepStrictEqual(P.parseNaabu(RAW.naabu).map((o) => o.port), [22, 80, 9929]); // old + new naabu formats, banner skipped
  assert.deepStrictEqual(P.parseRustscan(RAW.rustscan).map((o) => o.port), [22, 80, 31337]);
  assert.deepStrictEqual(P.parseMasscan(RAW.masscan).map((o) => o.port), [80, 22]); // trailing comma tolerated
  assert.deepStrictEqual(P.parseMasscan('open tcp 443 1.2.3.4 1700000000\n').map((o) => o.port), [443]); // -oL
  const web = P.parseHttpx(RAW.httpx).find((o) => o.kind === 'web');
  assert.strictEqual(web.title, 'Go ahead and ScanMe!');
  assert.strictEqual(web.hostname, 'scanme.example');
  const vulns = P.parseNuclei(RAW.nuclei);
  assert.deepStrictEqual(vulns[1].cves, ['CVE-2021-41773']);
  const sh = P.parseShodan(RAW.shodan);
  assert.ok(sh.every((o) => o.kind !== 'port' || o.live === false));
  assert.strictEqual(sh.find((o) => o.kind === 'port' && o.port === 80).cpes[0], 'cpe:2.3:a:apache:http_server:2.4.6:*:*:*:*:*:*:*');
});

test('aggregation merges duplicates across tools', () => {
  const { hosts, stats } = aggregateRaw(RAW, { target: '45.33.32.156' });
  assert.strictEqual(hosts.length, 1);
  const h = hosts[0];

  // 22 was seen by naabu, rustscan, masscan, nmap and shodan -> one row
  const ssh = h.ports.find((p) => p.port === 22);
  assert.deepStrictEqual(ssh.sources, ['nmap', 'shodan', 'masscan', 'naabu', 'rustscan']);
  assert.strictEqual(ssh.state, 'open');
  assert.strictEqual(ssh.confidence, 'high');
  assert.strictEqual(ssh.product, 'OpenSSH');
  assert.strictEqual(ssh.version, '6.6.1p1'); // nmap wins over Shodan's longer string
  assert.strictEqual(ssh.detailsFrom, 'nmap');

  // 80: nmap says 2.4.7 now, Shodan saw 2.4.6 -> live CPE only, both versions in history
  const http = h.ports.find((p) => p.port === 80);
  assert.deepStrictEqual(http.cpes, ['cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*']);
  assert.strictEqual(http.versionHistory.length, 2);
  assert.strictEqual(http.web.title, 'Go ahead and ScanMe!');
  assert.deepStrictEqual(http.web.sources, ['httpx', 'shodan']);
  assert.strictEqual(http.web.server, 'Apache/2.4.7 (Ubuntu)'); // live httpx beats Shodan's old banner
  assert.ok(http.web.tech.includes('jQuery') && http.web.tech.includes('Ubuntu'));

  // 31337: rustscan says open, nmap says filtered -> open but disputed
  const elite = h.ports.find((p) => p.port === 31337);
  assert.strictEqual(elite.state, 'open');
  assert.strictEqual(elite.disputed, true);

  // 123/udp only on Shodan -> reported, not counted as open
  const ntp = h.ports.find((p) => p.port === 123);
  assert.strictEqual(ntp.protocol, 'udp');
  assert.strictEqual(ntp.state, 'reported');
  assert.strictEqual(ntp.confidence, 'low');

  // CVE-2021-41773 came from nuclei and Shodan (twice) -> one finding
  const cve = h.vulnerabilities.filter((v) => v.id === 'CVE-2021-41773');
  assert.strictEqual(cve.length, 1);
  assert.deepStrictEqual(cve[0].sources.sort(), ['nuclei', 'shodan']);
  assert.strictEqual(cve[0].severity, 'high');
  assert.strictEqual(cve[0].name, 'Apache 2.4.49 - Path Traversal');

  assert.ok(h.hostnames.includes('scanme.example') && h.hostnames.includes('scanme.nmap.example'));
  assert.strictEqual(h.org, 'Linode');
  assert.strictEqual(h.openPorts, 4); // 22, 80, 9929, 31337
  assert.strictEqual(h.reportedPorts, 1);
  assert.strictEqual(stats.uniquePorts, 5);
  assert.ok(stats.duplicatesRemoved >= 10);
  assert.match(toText({ hosts, stats }), /tools disagree/);
});

test('pipeline runs tools, focuses nmap on discovered ports and calls Shodan', async () => {
  const calls = [];
  const fakeRun = async (name, args) => {
    calls.push({ name, args });
    const base = { name, status: 'ok', durationMs: 1, command: name, stderr: '' };
    if (name === 'naabu') return { ...base, stdout: RAW.naabu };
    if (name === 'rustscan') return { ...base, stdout: RAW.rustscan };
    if (name === 'masscan') return { ...base, status: 'not installed', stdout: '' };
    if (name === 'nmap') {
      fs.writeFileSync(args[args.indexOf('-oX') + 1], RAW.nmap);
      return { ...base, stdout: '' };
    }
    if (name === 'httpx') return { ...base, stdout: RAW.httpx };
    return { ...base, stdout: '' };
  };
  const urls = [];
  const fakeFetch = async (url) => {
    urls.push(url);
    return { ok: true, status: 200, text: async () => RAW.shodan, json: async () => JSON.parse(RAW.shodan) };
  };
  const result = await runMultiScan('45.33.32.156', { run: fakeRun, fetch: fakeFetch, shodanKey: 'k', shodanDelayMs: 0 });

  const nmap = calls.find((c) => c.name === 'nmap');
  assert.strictEqual(nmap.args[nmap.args.indexOf('-p') + 1], '22,80,9929,31337');
  assert.ok(!calls.some((c) => c.name === 'nuclei')); // opt-in only
  assert.ok(urls[0].startsWith('https://api.shodan.io/shodan/host/45.33.32.156'));
  assert.strictEqual(result.stats.toolRuns.find((t) => t.name === 'masscan').status, 'not installed');
  assert.strictEqual(result.hosts[0].ports.find((p) => p.port === 22).sources.length, 4);
  assert.match(result.scanOutput, /duplicates removed/);
});

test('pipeline skips Shodan for private IPs and without a key', async () => {
  const fakeRun = async (name, args) => {
    if (name === 'nmap') {
      fs.writeFileSync(args[args.indexOf('-oX') + 1], RAW.nmap.replace(/45\.33\.32\.156/g, '192.168.1.5'));
      return { name, status: 'ok', stdout: '', durationMs: 1, command: name };
    }
    return { name, status: 'not installed', stdout: '', durationMs: 0, command: name };
  };
  let fetched = 0;
  const r1 = await runMultiScan('192.168.1.5', { run: fakeRun, fetch: async () => { fetched += 1; }, shodanKey: '' });
  assert.strictEqual(r1.stats.toolRuns.find((t) => t.name === 'shodan').status, 'skipped');
  await runMultiScan('192.168.1.5', { run: fakeRun, fetch: async () => { fetched += 1; }, shodanKey: 'k', shodanDelayMs: 0 });
  assert.strictEqual(fetched, 0);
});

test('pipeline fails clearly when no tool is installed', async () => {
  const none = async (name) => ({ name, status: 'not installed', stdout: '', durationMs: 0, command: name });
  await assert.rejects(runMultiScan('10.0.0.1', { run: none, shodanKey: '' }), /Install nmap/);
});

test('cli aggregates a multiscan.sh output folder', () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'recon-cli-'));
  fs.mkdirSync(path.join(out, 'raw'));
  for (const f of fs.readdirSync(dir)) fs.copyFileSync(path.join(dir, f), path.join(out, 'raw', f));
  fs.writeFileSync(path.join(out, 'tool_runs.tsv'), 'naabu\tok\t3\t\nmasscan\tskipped\t0\tneeds root\n');
  const text = execFileSync(process.execPath, [path.join(__dirname, '..', 'recon', 'cli.js'), out, '45.33.32.156'], { encoding: 'utf8' });
  assert.match(text, /Not run: masscan \(skipped\)/);
  const json = JSON.parse(fs.readFileSync(path.join(out, 'aggregated.json'), 'utf8'));
  assert.strictEqual(json.hosts[0].ports.length, 5);
  fs.rmSync(out, { recursive: true, force: true });
});
