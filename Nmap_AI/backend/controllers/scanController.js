const { spawn } = require('child_process');
const fs = require('fs/promises');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { isValidTarget } = require('../utils/validator');
const { parseNmapXml } = require('../utils/nmapXml');
const { runMultiScan, availableTools } = require('../recon/pipeline');

// Map scan type -> args. -sV (service versions) is what makes CVE lookups possible.
const scanOptions = {
  basic: ['-F', '-sV', '--version-light', '-T4'],      // top 100 ports, quick version check
  aggressive: ['-A', '-T4'],                          // versions, OS, default scripts, traceroute
  passive: ['-sS', '-T3', '-Pn'],                     // stealthy SYN scan, no versions (needs root)
};
// "multi" runs naabu + RustScan + masscan + nmap + httpx (+ nuclei) + Shodan and merges the results
const SCAN_TYPES = [...Object.keys(scanOptions), 'multi'];

/** GET /api/scan/tools  which recon tools are installed on this machine */
exports.listTools = (req, res) => {
  res.json({ tools: availableTools() });
};

exports.runScan = async (req, res) => {
  const { target, scanType } = req.body;

  // Input validation
  if (!target || !isValidTarget(target)) {
    return res.status(400).json({ 
      error: 'Invalid or missing target. Provide a valid IP or hostname.',
      validFormats: ['IPv4 addresses', 'hostnames (example.com)']
    });
  }
  
  if (!scanType || !SCAN_TYPES.includes(scanType)) {
    return res.status(400).json({ 
      error: 'Invalid scan type.',
      validTypes: SCAN_TYPES
    });
  }

  // Security: Prevent scanning private/local networks in production
  if (process.env.NODE_ENV === 'production' && isPrivateNetwork(target)) {
    return res.status(403).json({ 
      error: 'Scanning private networks is not allowed in production' 
    });
  }

  if (scanType === 'multi') return runMulti(req, res, target.trim());

  try {
    console.log(`Starting ${scanType} scan for target: ${target}`);
    const xmlFile = path.join(os.tmpdir(), `netscan-${crypto.randomUUID()}.xml`);
    let output;
    let parsed = { hosts: [], stats: null };
    try {
      output = await runNmap([...scanOptions[scanType], '-oX', xmlFile, target]);
      try {
        parsed = parseNmapXml(await fs.readFile(xmlFile, 'utf8'));
      } catch (parseErr) {
        console.warn('Could not read nmap XML output:', parseErr.message);
      }
    } finally {
      fs.unlink(xmlFile).catch(() => {});
    }

    console.log(`Scan completed for target: ${target}`);
    return res.json({
      scanOutput: output,
      hosts: parsed.hosts,
      stats: parsed.stats,
      target,
      scanType,
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    console.error(`Scan failed for target ${target}:`, err.message);
    return res.status(500).json({ 
      error: 'Scan failed', 
      details: err.message,
      target,
      scanType
    });
  }
};

async function runMulti(req, res, target) {
  const { ports, vuln, shodanQuery } = req.body;
  if (shodanQuery != null && (typeof shodanQuery !== 'string' || shodanQuery.length > 300)) {
    return res.status(400).json({ error: 'shodanQuery must be text of at most 300 characters' });
  }
  try {
    console.log(`Starting multi-tool scan for target: ${target}`);
    const result = await runMultiScan(target, {
      ports: ports === 'full' ? 'full' : 'top',
      vuln: vuln === true,
      shodanQuery: shodanQuery ? shodanQuery.trim() : undefined,
    });
    console.log(`Multi-tool scan completed for target: ${target} (${result.stats.summary})`);
    return res.json({
      scanOutput: result.scanOutput,
      hosts: result.hosts,
      stats: result.stats,
      target,
      scanType: 'multi',
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    console.error(`Multi-tool scan failed for target ${target}:`, err.message);
    return res.status(500).json({ error: 'Scan failed', details: err.message, toolRuns: err.toolRuns, target, scanType: 'multi' });
  }
}

// Helper: run nmap with spawn
function runNmap(args) {
  return new Promise((resolve, reject) => {
    const p = spawn('nmap', args);
    let out = '';
    let err = '';

    p.stdout.on('data', d => out += d.toString());
    p.stderr.on('data', d => err += d.toString());

    // Timeout after 5 minutes
    const timer = setTimeout(() => {
      p.kill();
      reject(new Error('Scan timeout - operation took too long'));
    }, 300000);

    p.on('error', e => {
      clearTimeout(timer);
      reject(new Error(e.code === 'ENOENT' ? 'nmap is not installed or not in PATH' : e.message));
    });

    p.on('close', code => {
      clearTimeout(timer);
      if (code === 0 || out) resolve(out);
      else reject(new Error(err || 'Unknown error'));
    });
  });
}

// Helper: Check if target is a private network
function isPrivateNetwork(target) {
  const privateRanges = [
    /^10\./,
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./,
    /^192\.168\./,
    /^127\./,
    /^169\.254\./,
    /^::1$/,
    /^fc00:/,
    /^fe80:/
  ];
  
  return privateRanges.some(range => range.test(target));
}
