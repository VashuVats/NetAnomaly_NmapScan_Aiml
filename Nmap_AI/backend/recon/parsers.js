/**
 * Parsers for the output of each recon tool.
 *
 * Every parser turns one tool's raw output into a flat list of "observations".
 * The aggregator (aggregate.js) then merges observations from all tools, so
 * each parser only has to understand its own format.
 *
 * Observation kinds:
 *   { kind: 'port',     source, ip, hostname?, port, protocol, state, service?, product?, version?,
 *                       extrainfo?, tunnel?, cpes?, banner?, live }
 *   { kind: 'host',     source, ip, hostnames?, os?, mac?, vendor?, org?, isp?, asn?, country?, live }
 *   { kind: 'web',      source, ip, hostname?, port, protocol, url, status, title, server, tech[] }
 *   { kind: 'vuln',     source, ip, port?, id, name?, severity?, matchedAt?, cves[] }
 *   { kind: 'hostname', source, hostname, ips[] }
 *
 * `live: true` means the tool actually talked to the target during this run.
 * `live: false` means the data is historical (Shodan's crawlers saw it at some point).
 */
const { parseNmapXml, toCpe23 } = require('../utils/nmapXml');

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const isIp = (s) => typeof s === 'string' && (IPV4.test(s) || (s.includes(':') && /^[0-9a-fA-F:]+$/.test(s)));

/** Parse JSON Lines, skipping blank and broken lines (tools sometimes print banners). */
function jsonLines(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t[0] !== '{') continue;
    try { out.push(JSON.parse(t)); } catch { /* ignore partial lines */ }
  }
  return out;
}

/** CPE 2.2 or (possibly shortened) CPE 2.3 -> full 13-part CPE 2.3, as NVD expects. */
function normCpe(cpe) {
  const c = toCpe23(cpe);
  if (!c) return null;
  const parts = c.split(':');
  while (parts.length < 13) parts.push('*');
  return parts.slice(0, 13).join(':');
}

function toPort(v) {
  const n = Number(v);
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : null;
}

// ---------------------------------------------------------------------------
// nmap  (-oX)
// ---------------------------------------------------------------------------
function parseNmap(xml) {
  const { hosts } = parseNmapXml(xml);
  const obs = [];
  for (const h of hosts) {
    if (!h.address) continue;
    obs.push({ kind: 'host', source: 'nmap', ip: h.address, hostnames: h.hostnames, os: h.os, mac: h.mac,
      vendor: h.vendor, live: true, status: h.status });
    for (const p of h.ports) {
      obs.push({ kind: 'port', source: 'nmap', ip: h.address, port: p.port, protocol: p.protocol, state: p.state,
        service: p.service, product: p.product, version: p.version, extrainfo: p.extrainfo, tunnel: p.tunnel,
        cpes: p.cpes, live: true });
    }
  }
  return obs;
}

// ---------------------------------------------------------------------------
// naabu  (-json)   {"host":"scanme.nmap.org","ip":"45.33.32.156","port":22,"protocol":"tcp"}
// Older releases nest the port: {"port":{"Port":22,"Protocol":0,"TLS":false}}
// ---------------------------------------------------------------------------
function parseNaabu(text) {
  const obs = [];
  for (const r of jsonLines(text)) {
    const portField = r.port && typeof r.port === 'object' ? r.port : null;
    const port = toPort(portField ? (portField.Port ?? portField.port) : r.port);
    const ip = r.ip || (isIp(r.host) ? r.host : null);
    if (!port || !ip) continue;
    let protocol = r.protocol || (portField && portField.Protocol === 1 ? 'udp' : 'tcp');
    if (typeof protocol !== 'string') protocol = 'tcp';
    obs.push({ kind: 'port', source: 'naabu', ip, hostname: isIp(r.host) ? undefined : r.host, port,
      protocol: protocol.toLowerCase(), state: 'open', tunnel: r.tls || (portField && portField.TLS) ? 'ssl' : '', live: true });
  }
  return obs;
}

// ---------------------------------------------------------------------------
// RustScan  (-g greppable)   45.33.32.156 -> [22,80,9929]
// ---------------------------------------------------------------------------
function parseRustscan(text) {
  const obs = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.match(/^\s*([0-9a-fA-F.:]+)\s*->\s*\[([\d,\s]*)\]/);
    if (!m || !isIp(m[1])) continue;
    for (const p of m[2].split(',')) {
      const port = toPort(p.trim());
      if (port) obs.push({ kind: 'port', source: 'rustscan', ip: m[1], port, protocol: 'tcp', state: 'open', live: true });
    }
  }
  return obs;
}

// ---------------------------------------------------------------------------
// masscan  (-oJ, or -oL list format)
// -oJ is a JSON array, but many versions leave a trailing comma before "]".
// ---------------------------------------------------------------------------
function parseMasscan(text) {
  const raw = String(text || '').trim();
  let records = [];
  if (raw.startsWith('[')) {
    try {
      records = JSON.parse(raw.replace(/,\s*\]\s*$/, ']'));
    } catch {
      records = jsonLines(raw.replace(/^\[|\]$/g, '').split(/\r?\n/).map((l) => l.replace(/,\s*$/, '')).join('\n'));
    }
  } else if (raw.startsWith('{')) {
    records = jsonLines(raw.split(/\r?\n/).map((l) => l.replace(/,\s*$/, '')).join('\n'));
  }
  const obs = [];
  for (const r of records) {
    if (!r || !isIp(r.ip)) continue;
    for (const p of r.ports || []) {
      const port = toPort(p.port);
      if (!port || (p.status && p.status !== 'open')) continue;
      obs.push({ kind: 'port', source: 'masscan', ip: r.ip, port, protocol: (p.proto || 'tcp').toLowerCase(),
        state: 'open', live: true, ...(p.service ? { service: p.service.name, banner: p.service.banner } : {}) });
    }
  }
  if (!records.length) {
    // -oL:  open tcp 80 45.33.32.156 1700000000
    for (const line of raw.split(/\r?\n/)) {
      const m = line.match(/^open\s+(tcp|udp|sctp)\s+(\d+)\s+(\S+)/);
      if (m && isIp(m[3]) && toPort(m[2])) {
        obs.push({ kind: 'port', source: 'masscan', ip: m[3], port: Number(m[2]), protocol: m[1], state: 'open', live: true });
      }
    }
  }
  return obs;
}

// ---------------------------------------------------------------------------
// httpx (ProjectDiscovery, -json)
// {"url":"https://x:443","input":"x:443","host":"1.2.3.4","port":"443","scheme":"https",
//  "title":"..","status_code":200,"webserver":"nginx","tech":["Nginx"],"a":["1.2.3.4"]}
// ---------------------------------------------------------------------------
function parseHttpx(text) {
  const obs = [];
  for (const r of jsonLines(text)) {
    const ip = isIp(r.host) ? r.host : (Array.isArray(r.a) && r.a[0]) || null;
    let port = toPort(r.port);
    if (!port && r.url) {
      try {
        const u = new URL(r.url);
        port = toPort(u.port) || (u.protocol === 'https:' ? 443 : 80);
      } catch { /* ignore */ }
    }
    if (!ip || !port) continue;
    let hostname;
    try { hostname = new URL(r.url).hostname; } catch { /* ignore */ }
    if (hostname && isIp(hostname)) hostname = undefined;
    const tech = Array.isArray(r.tech) ? r.tech : Array.isArray(r.technologies) ? r.technologies : [];
    obs.push({ kind: 'web', source: 'httpx', ip, hostname, port, protocol: 'tcp', url: r.url || '',
      status: Number(r.status_code ?? r['status-code']) || null, title: r.title || '', server: r.webserver || '', tech });
    // A web answer also proves the port is open, and tells us the service.
    obs.push({ kind: 'port', source: 'httpx', ip, hostname, port, protocol: 'tcp', state: 'open',
      service: r.scheme === 'https' ? 'https' : 'http', tunnel: r.scheme === 'https' ? 'ssl' : '', live: true });
  }
  return obs;
}

// ---------------------------------------------------------------------------
// nuclei  (-jsonl)
// ---------------------------------------------------------------------------
function parseNuclei(text) {
  const obs = [];
  for (const r of jsonLines(text)) {
    const info = r.info || {};
    let ip = isIp(r.ip) ? r.ip : null;
    let port = toPort(r.port);
    if (!ip || !port) {
      try {
        const u = new URL(r['matched-at'] || r.host);
        if (!ip && isIp(u.hostname)) ip = u.hostname;
        port = port || toPort(u.port) || (u.protocol === 'https:' ? 443 : u.protocol === 'http:' ? 80 : null);
      } catch {
        const m = String(r.host || '').match(/^([0-9.]+):(\d+)$/);
        if (m) { ip = ip || m[1]; port = port || toPort(m[2]); }
      }
    }
    if (!ip || !r['template-id']) continue;
    const cls = info.classification || {};
    const cves = [].concat(cls['cve-id'] || []).filter(Boolean).map((c) => String(c).toUpperCase());
    obs.push({ kind: 'vuln', source: 'nuclei', ip, port: port || null, id: r['template-id'], name: info.name || r['template-id'],
      severity: (info.severity || 'unknown').toLowerCase(), matchedAt: r['matched-at'] || r.host || '', cves });
  }
  return obs;
}

// ---------------------------------------------------------------------------
// Shodan host API  (GET https://api.shodan.io/shodan/host/{ip}?key=...)
// Also accepts a search result ({ matches: [...] }) from /shodan/host/search,
// where every match is one service banner.
// ---------------------------------------------------------------------------
function shodanBanner(ip, b, hostLevel = {}) {
  const port = toPort(b.port);
  if (!port) return [];
  const cpes = [].concat(b.cpe23 || [], b.cpe || []).map(normCpe).filter(Boolean);
  const out = [{
    kind: 'port', source: 'shodan', ip, port, protocol: (b.transport || 'tcp').toLowerCase(), state: 'open',
    service: (b._shodan && b._shodan.module) ? b._shodan.module.replace(/-simple-new$|-\d+$/, '') : '',
    product: b.product || '', version: b.version != null ? String(b.version) : '', tunnel: b.ssl ? 'ssl' : '',
    cpes: [...new Set(cpes)], banner: typeof b.data === 'string' ? b.data.slice(0, 300) : '', live: false, seen: b.timestamp || null,
  }];
  if (b.http) {
    out.push({ kind: 'web', source: 'shodan', ip, hostname: (b.hostnames || hostLevel.hostnames || [])[0], port, protocol: 'tcp',
      url: `${b.ssl ? 'https' : 'http'}://${ip}:${port}${b.http.location && b.http.location.startsWith('/') ? b.http.location : '/'}`,
      status: b.http.status || null, title: b.http.title || '', server: b.http.server || '',
      tech: Object.keys(b.http.components || {}) });
  }
  const vulns = b.vulns ? Object.keys(b.vulns) : [];
  for (const id of vulns) {
    out.push({ kind: 'vuln', source: 'shodan', ip, port, id: id.toUpperCase(), name: id.toUpperCase(),
      severity: cvssToSeverity(b.vulns[id] && b.vulns[id].cvss), matchedAt: `${ip}:${port}`, cves: /^CVE-/i.test(id) ? [id.toUpperCase()] : [] });
  }
  return out;
}

function cvssToSeverity(score) {
  const s = Number(score);
  if (!Number.isFinite(s)) return 'unknown';
  if (s >= 9) return 'critical';
  if (s >= 7) return 'high';
  if (s >= 4) return 'medium';
  return s > 0 ? 'low' : 'info';
}

function parseShodan(input) {
  const doc = typeof input === 'string' ? JSON.parse(input) : input;
  if (!doc) return [];
  const obs = [];
  if (Array.isArray(doc.matches)) {
    for (const m of doc.matches) {
      const ip = m.ip_str;
      if (!isIp(ip)) continue;
      obs.push({ kind: 'host', source: 'shodan', ip, hostnames: m.hostnames || [], org: m.org || null, isp: m.isp || null,
        asn: m.asn || null, country: (m.location && m.location.country_name) || null, os: m.os ? { name: m.os, accuracy: null } : null, live: false });
      obs.push(...shodanBanner(ip, m));
    }
    return obs;
  }
  const ip = doc.ip_str;
  if (!isIp(ip)) return [];
  obs.push({ kind: 'host', source: 'shodan', ip, hostnames: doc.hostnames || [], org: doc.org || null, isp: doc.isp || null,
    asn: doc.asn || null, country: doc.country_name || null, os: doc.os ? { name: doc.os, accuracy: null } : null,
    tags: doc.tags || [], live: false });
  const banners = Array.isArray(doc.data) ? doc.data : [];
  for (const b of banners) obs.push(...shodanBanner(ip, b, doc));
  // Ports listed at host level but without a full banner
  for (const p of doc.ports || []) {
    if (!banners.some((b) => Number(b.port) === Number(p))) {
      const port = toPort(p);
      if (port) obs.push({ kind: 'port', source: 'shodan', ip, port, protocol: 'tcp', state: 'open', live: false });
    }
  }
  // Host-level CVE list (summary) when banners did not carry them
  const known = new Set(obs.filter((o) => o.kind === 'vuln').map((o) => o.id));
  for (const id of doc.vulns || []) {
    if (!known.has(String(id).toUpperCase())) {
      obs.push({ kind: 'vuln', source: 'shodan', ip, port: null, id: String(id).toUpperCase(), name: String(id).toUpperCase(),
        severity: 'unknown', matchedAt: ip, cves: /^CVE-/i.test(id) ? [String(id).toUpperCase()] : [] });
    }
  }
  return obs;
}

// ---------------------------------------------------------------------------
// subfinder (-silent, one name per line) and dnsx (-json)
// ---------------------------------------------------------------------------
function parseSubfinder(text) {
  const names = new Set();
  for (const r of jsonLines(text)) if (r.host) names.add(String(r.host).toLowerCase());
  for (const line of String(text || '').split(/\r?\n/)) {
    const t = line.trim().toLowerCase();
    if (t && !t.startsWith('{') && /^[a-z0-9.-]+\.[a-z]{2,}$/.test(t)) names.add(t);
  }
  return [...names].map((hostname) => ({ kind: 'hostname', source: 'subfinder', hostname, ips: [] }));
}

function parseDnsx(text) {
  const obs = [];
  for (const r of jsonLines(text)) {
    const ips = [].concat(r.a || [], r.aaaa || []).filter(isIp);
    if (r.host) obs.push({ kind: 'hostname', source: 'dnsx', hostname: String(r.host).toLowerCase(), ips });
  }
  return obs;
}

const PARSERS = {
  nmap: parseNmap,
  naabu: parseNaabu,
  rustscan: parseRustscan,
  masscan: parseMasscan,
  httpx: parseHttpx,
  nuclei: parseNuclei,
  shodan: parseShodan,
  subfinder: parseSubfinder,
  dnsx: parseDnsx,
};

module.exports = { PARSERS, parseNmap, parseNaabu, parseRustscan, parseMasscan, parseHttpx, parseNuclei, parseShodan,
  parseSubfinder, parseDnsx, isIp, jsonLines };
