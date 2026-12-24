import React, { useEffect, useState } from 'react';
import { Button, Spinner } from './ui';
import { apiScanTools } from '../utils/api';

const SCAN_TYPES = [
  { value: 'basic', label: 'Quick', help: 'Top 100 ports and service versions (-F -sV)' },
  { value: 'aggressive', label: 'Deep', help: 'Versions, OS detection and default scripts (-A). Slower.' },
  { value: 'passive', label: 'Stealth', help: 'SYN scan without version checks (-sS -Pn). Needs admin rights.' },
  { value: 'multi', label: 'Multi-tool', help: 'naabu, RustScan and masscan find open ports, nmap fingerprints them, httpx checks web services, Shodan adds what the internet already sees. Results are merged with duplicates removed.' },
];
const TOOL_NAMES = ['naabu', 'rustscan', 'masscan', 'nmap', 'httpx', 'nuclei', 'shodan'];

const TARGET_RE = /^[a-zA-Z0-9.:/-]{1,253}$/;

export default function ScanForm({ onStartScan, isLoading = false }) {
  const [target, setTarget] = useState('');
  const [scanType, setScanType] = useState('basic');
  const [error, setError] = useState('');
  const [fullPorts, setFullPorts] = useState(false);
  const [runNuclei, setRunNuclei] = useState(false);
  const [shodanQuery, setShodanQuery] = useState('');
  const [tools, setTools] = useState(null);

  useEffect(() => {
    if (scanType !== 'multi' || tools) return;
    apiScanTools().then((d) => setTools(d.tools)).catch(() => setTools({}));
  }, [scanType, tools]);

  async function submit(e) {
    e.preventDefault();
    const value = target.trim();
    if (!value) return setError('Enter an IP address, host name or network (for example 192.168.1.0/24).');
    if (!TARGET_RE.test(value)) return setError('That does not look like an IP address, host name or network.');
    setError('');
    const options = scanType === 'multi'
      ? { ports: fullPorts ? 'full' : 'top', vuln: runNuclei, ...(shodanQuery.trim() ? { shodanQuery: shodanQuery.trim() } : {}) }
      : undefined;
    await onStartScan({ target: value, scanType, options });
  }

  const help = SCAN_TYPES.find((t) => t.value === scanType).help;

  return (
    <form onSubmit={submit} className="rounded-lg border border-line bg-surface p-4" noValidate>
      <div className="flex flex-col gap-3 md:flex-row md:items-end">
        <label className="flex-1">
          <span className="mb-1 block text-sm font-medium">Target</span>
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="scanme.nmap.org or 192.168.1.10"
            autoComplete="off"
            spellCheck="false"
            aria-invalid={!!error}
            className="w-full rounded-md border border-line bg-bg px-3 py-2 font-mono text-sm placeholder:font-sans placeholder:text-muted"
          />
        </label>
        <fieldset className="md:w-auto">
          <legend className="mb-1 text-sm font-medium">Scan type</legend>
          <div className="flex rounded-md border border-line bg-bg p-0.5">
            {SCAN_TYPES.map((t) => (
              <label key={t.value} className={`cursor-pointer rounded px-3 py-1.5 text-sm ${scanType === t.value ? 'bg-surface font-medium shadow-sm' : 'text-muted'}`}>
                <input type="radio" name="scanType" value={t.value} checked={scanType === t.value} onChange={() => setScanType(t.value)} className="sr-only" />
                {t.label}
              </label>
            ))}
          </div>
        </fieldset>
        <Button type="submit" disabled={isLoading} className="md:w-32">
          {isLoading ? 'Scanning' : 'Start scan'}
        </Button>
      </div>
      {scanType === 'multi' && (
        <div className="mt-3 space-y-2 border-t border-line pt-3 text-sm">
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            <label className="flex items-center gap-2"><input type="checkbox" checked={fullPorts} onChange={(e) => setFullPorts(e.target.checked)} /> All 65,535 ports (slower)</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={runNuclei} onChange={(e) => setRunNuclei(e.target.checked)} /> Run nuclei vulnerability checks (sends real attack payloads)</label>
          </div>
          <label className="block">
            <span className="mb-1 block text-xs text-muted">Extra Shodan search query (optional, uses query credits)</span>
            <input value={shodanQuery} onChange={(e) => setShodanQuery(e.target.value)} maxLength={300} placeholder='ssl.cert.subject.cn:"example.com"'
              className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs placeholder:text-muted" />
          </label>
          {tools && (
            <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
              Installed on the server:
              {TOOL_NAMES.map((t) => (
                <span key={t} className={`rounded border px-1.5 py-0.5 font-mono ${tools[t] ? 'border-safe text-safe' : 'border-line line-through'}`}
                  title={tools[t] ? 'will run' : t === 'shodan' ? 'set SHODAN_API_KEY in .env' : 'not installed, will be skipped'}>{t}</span>
              ))}
            </p>
          )}
        </div>
      )}
      <p className="mt-2 text-xs text-muted">{help} Only scan networks you own or have permission to test.</p>
      {error && <p className="mt-2 text-sm text-critical">{error}</p>}
      {isLoading && <div className="mt-3"><Spinner label={scanType === 'multi' ? 'Running several scanners and merging the results. This can take a few minutes.' : 'Running nmap. A quick scan usually takes under a minute.'} /></div>}
    </form>
  );
}
