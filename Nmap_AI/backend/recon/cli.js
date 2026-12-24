#!/usr/bin/env node
/**
 * Aggregate the raw files written by multiscan.sh.
 *
 *   node recon/cli.js <output-dir> [target]
 *
 * Reads <output-dir>/raw/<tool>*.(json|jsonl|xml|txt), where <tool> is one of
 * nmap, naabu, rustscan, masscan, httpx, nuclei, shodan, subfinder, dnsx.
 * Writes <output-dir>/aggregated.json and <output-dir>/report.txt and prints the report.
 */
const fs = require('fs');
const path = require('path');
const { PARSERS } = require('./parsers');
const { aggregate, toText } = require('./aggregate');

function main() {
  const [dir, target = ''] = process.argv.slice(2);
  if (!dir) {
    console.error('usage: node recon/cli.js <output-dir> [target]');
    process.exit(2);
  }
  const rawDir = path.join(dir, 'raw');
  const files = fs.existsSync(rawDir) ? fs.readdirSync(rawDir).sort() : [];
  const observations = [];
  const errors = [];
  for (const f of files) {
    const tool = Object.keys(PARSERS).find((t) => f.toLowerCase().startsWith(t));
    if (!tool) continue;
    const text = fs.readFileSync(path.join(rawDir, f), 'utf8');
    if (!text.trim()) continue;
    try {
      observations.push(...PARSERS[tool](text));
    } catch (e) {
      errors.push(`${f}: ${e.message}`);
    }
  }

  let toolRuns = [];
  const runsFile = path.join(dir, 'tool_runs.tsv');
  if (fs.existsSync(runsFile)) {
    toolRuns = fs.readFileSync(runsFile, 'utf8').split('\n').filter(Boolean).map((l) => {
      const [name, status, seconds, note] = l.split('\t');
      return { name, status, durationMs: Number(seconds) * 1000 || 0, ...(note ? { error: note } : {}) };
    });
  }

  const result = aggregate(observations, { target, tools: toolRuns });
  result.stats.parseErrors = errors;
  const text = toText(result);
  fs.writeFileSync(path.join(dir, 'aggregated.json'), JSON.stringify({ target, generatedAt: new Date().toISOString(), ...result }, null, 2));
  fs.writeFileSync(path.join(dir, 'report.txt'), text);
  console.log(text);
  if (errors.length) console.error(`Parse problems:\n  ${errors.join('\n  ')}`);
}

main();
