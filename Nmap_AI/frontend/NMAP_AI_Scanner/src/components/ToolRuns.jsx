import React from 'react';

const STATUS_STYLE = {
  ok: 'border-safe text-safe',
  'not installed': 'border-line text-muted line-through',
  skipped: 'border-line text-muted',
  error: 'border-critical text-critical',
  timeout: 'border-warning text-warning',
};

/** Which tools ran in a multi-tool scan, and how much the merge removed. */
export default function ToolRuns({ stats }) {
  const runs = stats.toolRuns || [];
  return (
    <div className="rounded-lg border border-line bg-surface px-4 py-3 text-sm">
      <div className="flex flex-wrap items-center gap-1.5">
        {runs.map((t) => (
          <span key={t.name} className={`rounded border px-1.5 py-0.5 font-mono text-xs ${STATUS_STYLE[t.status] || 'border-line'}`}
            title={[t.status, t.durationMs ? `${(t.durationMs / 1000).toFixed(1)}s` : '', t.error || '', t.command || ''].filter(Boolean).join(' | ')}>
            {t.name}{t.status !== 'ok' && t.status !== 'not installed' ? ` (${t.status})` : ''}
          </span>
        ))}
      </div>
      <p className="mt-2 text-muted">
        {stats.rawPortObservations} port findings from all tools merged into {stats.uniquePorts} unique ports
        ({stats.duplicatesRemoved} duplicates removed).
        {stats.disputedPorts > 0 && <> {stats.disputedPorts} port{stats.disputedPorts === 1 ? '' : 's'} where tools disagree.</>}
        {stats.reportedOnly > 0 && <> {stats.reportedOnly} only reported by Shodan.</>}
      </p>
    </div>
  );
}
