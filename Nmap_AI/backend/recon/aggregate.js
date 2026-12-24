/**
 * Merge observations from many recon tools into one de-duplicated picture.
 *
 * Rules:
 *  - Hosts are keyed by IP. Hostnames from any tool (nmap, naabu, httpx, dnsx, Shodan) attach to that IP.
 *  - Ports are keyed by protocol/port. Every tool that saw the port is listed in `sources`.
 *  - State: a port is "open" if any tool that probed it live during this run saw it open.
 *    If only Shodan (historical data) lists it, the state is "reported" (not confirmed now).
 *    If tools disagree (nmap says filtered, naabu says open) the port is open and `disputed` is set.
 *  - Service details come from the most reliable tool that has them:
 *    nmap -sV > Shodan > httpx > masscan banners > naabu/rustscan (these only know the port is open).
 *    When nmap and Shodan report different versions, both are kept in `versionHistory`.
 *  - CPEs from live tools win; Shodan CPEs are used only when no live tool found a version.
 *  - Vulnerabilities (nuclei findings, Shodan CVEs) are merged by CVE id, else by template id + port.
 */
const { PARSERS } = require('./parsers');

const DETAIL_PRIORITY = ['nmap', 'shodan', 'httpx', 'masscan', 'naabu', 'rustscan'];
const WEB_PRIORITY = ['httpx', 'shodan']; // live answer first
const SEVERITY_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1, unknown: 0 };

const rank = (list, source) => {
  const i = list.indexOf(source);
  return i === -1 ? list.length : i;
};

function newHost(ip) {
  return {
    address: ip,
    addressType: ip.includes(':') ? 'ipv6' : 'ipv4',
    hostnames: new Set(),
    status: 'unknown',
    os: null,
    mac: null,
    vendor: null,
    org: null,
    isp: null,
    asn: null,
    country: null,
    tags: new Set(),
    sources: new Set(),
    ports: new Map(),
    vulns: new Map(),
    _osSource: null,
  };
}

function newPort(port, protocol) {
  return { port, protocol, obs: [], web: [] };
}

/** Pick the first non-empty value of `field`, trying observations in priority order. */
function pick(obs, field) {
  const sorted = [...obs].sort((a, b) => rank(DETAIL_PRIORITY, a.source) - rank(DETAIL_PRIORITY, b.source));
  for (const o of sorted) if (o[field]) return { value: o[field], source: o.source };
  return { value: '', source: null };
}

function finishPort(p) {
  const sources = [...new Set(p.obs.map((o) => o.source))].sort((a, b) => rank(DETAIL_PRIORITY, a) - rank(DETAIL_PRIORITY, b));
  const live = p.obs.filter((o) => o.live);
  const liveSources = [...new Set(live.map((o) => o.source))];
  const liveOpen = live.some((o) => o.state === 'open');
  const nmapObs = live.find((o) => o.source === 'nmap');

  let state;
  if (liveOpen) state = 'open';
  else if (live.length) state = nmapObs ? nmapObs.state : live[0].state;
  else state = 'reported';
  const liveStates = new Set(live.map((o) => o.state));
  const disputed = liveStates.size > 1 || (!liveOpen && live.length > 0 && p.obs.some((o) => !o.live && o.state === 'open'));

  const service = pick(p.obs, 'service');
  const product = pick(p.obs, 'product');
  const version = pick(p.obs, 'version');
  const tunnel = pick(p.obs, 'tunnel');
  const extrainfo = pick(p.obs, 'extrainfo');
  const banner = pick(p.obs, 'banner');

  // Product/version disagreements (often: Shodan saw an older version than nmap sees now)
  const versions = new Map();
  for (const o of p.obs) {
    if (!o.product && !o.version) continue;
    const key = `${o.product || ''} ${o.version || ''}`.trim();
    if (!versions.has(key)) versions.set(key, { product: o.product || '', version: o.version || '', sources: [], seen: null });
    const v = versions.get(key);
    if (!v.sources.includes(o.source)) v.sources.push(o.source);
    if (o.seen) v.seen = o.seen;
  }

  const liveCpes = [...new Set(live.flatMap((o) => o.cpes || []))];
  const passiveCpes = [...new Set(p.obs.filter((o) => !o.live).flatMap((o) => o.cpes || []))];
  const hasLiveVersion = liveCpes.some((c) => { const v = c.split(':')[5]; return v && v !== '*' && v !== '-'; });
  const cpes = hasLiveVersion || !passiveCpes.length ? liveCpes : [...new Set([...liveCpes, ...passiveCpes])];

  // Web info: live httpx first, then Shodan
  const webSorted = [...p.web].sort((a, b) => rank(WEB_PRIORITY, a.source) - rank(WEB_PRIORITY, b.source));
  let web = null;
  if (webSorted.length) {
    const best = webSorted[0];
    web = {
      url: best.url,
      status: best.status ?? webSorted.find((w) => w.status)?.status ?? null,
      title: best.title || webSorted.find((w) => w.title)?.title || '',
      server: best.server || webSorted.find((w) => w.server)?.server || '',
      tech: [...new Set(webSorted.flatMap((w) => w.tech || []))],
      sources: [...new Set(webSorted.map((w) => w.source))],
    };
  }

  let confidence = 'low';
  if (liveSources.length >= 2 && !disputed) confidence = 'high';
  else if (liveSources.length >= 2) confidence = 'medium';
  else if (liveSources.length === 1) confidence = 'medium';

  return {
    port: p.port,
    protocol: p.protocol,
    state,
    service: service.value,
    product: product.value,
    version: version.value,
    extrainfo: extrainfo.value,
    tunnel: tunnel.value,
    cpes,
    sources,
    detailsFrom: product.source || service.source || null,
    confidence,
    disputed,
    ...(versions.size > 1 ? { versionHistory: [...versions.values()] } : {}),
    ...(banner.value ? { banner: banner.value } : {}),
    ...(web ? { web } : {}),
  };
}

/**
 * @param {Array} observations  output of the parsers, any mix of tools
 * @param {Object} [meta]        { tools: [{ name, status, ... }], target }
 */
function aggregate(observations, meta = {}) {
  const hosts = new Map();
  const nameToIps = new Map();
  const perTool = {};
  let portObservations = 0;

  const host = (ip) => {
    if (!hosts.has(ip)) hosts.set(ip, newHost(ip));
    return hosts.get(ip);
  };

  for (const o of observations) {
    perTool[o.source] = perTool[o.source] || { observations: 0, ports: 0, hosts: new Set() };
    perTool[o.source].observations += 1;

    if (o.kind === 'hostname') {
      if (!nameToIps.has(o.hostname)) nameToIps.set(o.hostname, new Set());
      for (const ip of o.ips || []) nameToIps.get(o.hostname).add(ip);
      continue;
    }
    if (!o.ip) continue;
    const h = host(o.ip);
    h.sources.add(o.source);
    perTool[o.source].hosts.add(o.ip);
    if (o.hostname) h.hostnames.add(String(o.hostname).toLowerCase());

    if (o.kind === 'host') {
      for (const n of o.hostnames || []) if (n) h.hostnames.add(String(n).toLowerCase());
      if (o.live && o.status) h.status = o.status === 'up' || h.status !== 'up' ? o.status : h.status;
      // nmap OS fingerprint beats Shodan's guess
      if (o.os && (!h.os || (h._osSource !== 'nmap' && o.source === 'nmap'))) { h.os = { ...o.os, source: o.source }; h._osSource = o.source; }
      for (const f of ['mac', 'vendor', 'org', 'isp', 'asn', 'country']) if (o[f] && !h[f]) h[f] = o[f];
      for (const t of o.tags || []) h.tags.add(t);
      continue;
    }

    if (o.kind === 'port' || o.kind === 'web') {
      const key = `${o.protocol || 'tcp'}/${o.port}`;
      if (!h.ports.has(key)) h.ports.set(key, newPort(o.port, o.protocol || 'tcp'));
      if (o.kind === 'port') {
        h.ports.get(key).obs.push(o);
        portObservations += 1;
        perTool[o.source].ports += 1;
        if (o.live && o.state === 'open') h.status = 'up';
      } else {
        h.ports.get(key).web.push(o);
      }
      continue;
    }

    if (o.kind === 'vuln') {
      const cve = (o.cves && o.cves[0]) || (/^CVE-\d+-\d+$/i.test(o.id) ? o.id.toUpperCase() : null);
      const key = cve || `${o.id}@${o.port || ''}`;
      if (!h.vulns.has(key)) {
        h.vulns.set(key, { id: cve || o.id, name: o.name || o.id, severity: o.severity || 'unknown', cves: new Set(),
          ports: new Set(), sources: new Set(), evidence: new Set(), templates: new Set() });
      }
      const v = h.vulns.get(key);
      if ((SEVERITY_RANK[o.severity] || 0) > (SEVERITY_RANK[v.severity] || 0)) v.severity = o.severity;
      if (o.source === 'nuclei' && o.name) v.name = o.name; // nuclei names are human-readable
      for (const c of o.cves || []) v.cves.add(c);
      if (o.port) v.ports.add(o.port);
      v.sources.add(o.source);
      if (o.matchedAt) v.evidence.add(o.matchedAt);
      if (o.source === 'nuclei') v.templates.add(o.id);
    }
  }

  // Attach DNS-resolved names to hosts we actually found
  for (const [name, ips] of nameToIps) {
    for (const ip of ips) if (hosts.has(ip)) hosts.get(ip).hostnames.add(name);
  }

  let uniquePorts = 0;
  const out = [...hosts.values()].map((h) => {
    const ports = [...h.ports.values()].filter((p) => p.obs.length).map(finishPort)
      .sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol));
    uniquePorts += ports.length;
    const vulnerabilities = [...h.vulns.values()].map((v) => ({
      id: v.id, name: v.name, severity: v.severity, cves: [...v.cves], ports: [...v.ports].sort((a, b) => a - b),
      sources: [...v.sources], evidence: [...v.evidence].slice(0, 5), templates: [...v.templates],
    })).sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) || a.id.localeCompare(b.id));
    const liveSeen = ports.some((p) => p.state !== 'reported');
    return {
      address: h.address,
      addressType: h.addressType,
      hostnames: [...h.hostnames].sort(),
      status: h.status === 'unknown' && !liveSeen && ports.length ? 'reported' : h.status,
      os: h.os,
      mac: h.mac,
      vendor: h.vendor,
      org: h.org,
      isp: h.isp,
      asn: h.asn,
      country: h.country,
      tags: [...h.tags],
      sources: [...h.sources].sort((a, b) => rank(DETAIL_PRIORITY, a) - rank(DETAIL_PRIORITY, b)),
      ports,
      openPorts: ports.filter((p) => p.state === 'open').length,
      reportedPorts: ports.filter((p) => p.state === 'reported').length,
      vulnerabilities,
    };
  }).sort((a, b) => ipSortKey(a.address).localeCompare(ipSortKey(b.address)));

  const tools = Object.fromEntries(Object.entries(perTool).map(([k, v]) => [k, { observations: v.observations, ports: v.ports, hosts: v.hosts.size }]));
  return {
    hosts: out,
    stats: {
      engine: 'multi',
      target: meta.target || '',
      tools,
      toolRuns: meta.tools || [],
      hostsUp: out.filter((h) => h.status === 'up').length,
      hostsDown: 0,
      rawPortObservations: portObservations,
      uniquePorts,
      duplicatesRemoved: Math.max(0, portObservations - uniquePorts),
      openPorts: out.reduce((n, h) => n + h.openPorts, 0),
      reportedOnly: out.reduce((n, h) => n + h.reportedPorts, 0),
      disputedPorts: out.reduce((n, h) => n + h.ports.filter((p) => p.disputed).length, 0),
      vulnerabilities: out.reduce((n, h) => n + h.vulnerabilities.length, 0),
      elapsedSeconds: meta.elapsedSeconds || 0,
      summary: '',
    },
  };
}

function ipSortKey(ip) {
  if (ip.includes(':')) return `z${ip}`;
  return ip.split('.').map((n) => n.padStart(3, '0')).join('.');
}

/** Parse raw tool outputs ({ toolName: [rawText, ...] }) and aggregate them. */
function aggregateRaw(rawByTool, meta = {}) {
  const observations = [];
  const errors = [];
  for (const [tool, outputs] of Object.entries(rawByTool)) {
    const parse = PARSERS[tool];
    if (!parse) { errors.push(`No parser for ${tool}`); continue; }
    for (const raw of [].concat(outputs)) {
      if (raw == null || raw === '') continue;
      try { observations.push(...parse(raw)); } catch (e) { errors.push(`${tool}: ${e.message}`); }
    }
  }
  const result = aggregate(observations, meta);
  result.stats.parseErrors = errors;
  return result;
}

/** A plain-text table, used as `scanOutput` so the AI summary and PDF report keep working. */
function toText(result) {
  const lines = [];
  const s = result.stats;
  lines.push(`NetScan AI multi-tool scan of ${s.target || 'target'}`);
  const ran = (s.toolRuns || []).filter((t) => t.status === 'ok').map((t) => t.name);
  const skipped = (s.toolRuns || []).filter((t) => t.status !== 'ok').map((t) => `${t.name} (${t.status})`);
  if (ran.length) lines.push(`Tools run: ${ran.join(', ')}`);
  if (skipped.length) lines.push(`Not run: ${skipped.join(', ')}`);
  lines.push(`${s.rawPortObservations} port observations merged into ${s.uniquePorts} unique ports (${s.duplicatesRemoved} duplicates removed).`);
  lines.push('');
  for (const h of result.hosts) {
    const meta = [h.hostnames.join(', '), h.org, h.os && h.os.name].filter(Boolean).join(' | ');
    lines.push(`Host ${h.address}${meta ? `  (${meta})` : ''}  status=${h.status}`);
    lines.push('  PORT       STATE     CONF    SERVICE        VERSION                         SEEN BY');
    for (const p of h.ports) {
      const ver = [p.product, p.version].filter(Boolean).join(' ');
      lines.push(`  ${`${p.port}/${p.protocol}`.padEnd(10)} ${p.state.padEnd(9)} ${p.confidence.padEnd(7)} ${(p.service || '-').padEnd(14)} ${(ver || '-').slice(0, 31).padEnd(31)} ${p.sources.join(',')}${p.disputed ? '  [tools disagree]' : ''}`);
      if (p.web) lines.push(`             web: ${p.web.status || '-'} "${p.web.title}" ${p.web.server} ${p.web.tech.join(', ')}`.trimEnd());
      if (p.versionHistory) lines.push(`             versions seen: ${p.versionHistory.map((v) => `${v.product} ${v.version} (${v.sources.join(',')})`).join('; ')}`);
    }
    if (h.vulnerabilities.length) {
      lines.push('  Findings:');
      for (const v of h.vulnerabilities) lines.push(`    [${v.severity}] ${v.id} ${v.name !== v.id ? `- ${v.name}` : ''} ports=${v.ports.join(',') || '-'} via ${v.sources.join(',')}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

module.exports = { aggregate, aggregateRaw, toText };
