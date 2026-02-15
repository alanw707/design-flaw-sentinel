const fs = require('fs');
const path = require('path');

const CODE_EXT = new Set(['.js', '.ts', '.jsx', '.tsx', '.py', '.go', '.java', '.rb', '.php']);

function walk(dir, files = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.git')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, files);
    else if (CODE_EXT.has(path.extname(entry.name).toLowerCase())) files.push(full);
  }
  return files;
}

function lineNoFromIndex(text, idx) {
  return text.slice(0, idx).split('\n').length;
}

function addFinding(findings, file, ruleId, severity, title, detail, line) {
  findings.push({ file, line, ruleId, severity, title, detail });
}

function scanFile(file, findings) {
  const text = fs.readFileSync(file, 'utf8');

  // 1) Cryptographic subversion for passwords
  const cryptoBad = /(createCipher|CryptoJS\.AES|aes-\d+|encrypt\s*\(.*password|password\s*[:=].*encrypt)/gi;
  for (const m of text.matchAll(cryptoBad)) {
    addFinding(findings, file, 'DF-001', 'high', 'Password crypto misuse', 'Possible reversible encryption used for password handling; prefer bcrypt/argon2 hashing.', lineNoFromIndex(text, m.index));
  }

  // 2) Privilege escalation by default
  const adminDefault = /(role\s*[:=]\s*['"`]admin['"`]|isAdmin\s*[:=]\s*true|permissions?\s*[:=]\s*\[[^\]]*['"`]\*['"`])/g;
  for (const m of text.matchAll(adminDefault)) {
    addFinding(findings, file, 'DF-002', 'high', 'Privilege escalation by default', 'Default admin privileges detected. Verify this is never reachable from self-serve flows.', lineNoFromIndex(text, m.index));
  }

  // 3) Command/code execution with user input
  const dangerousExec = /(exec\(|spawn\(|eval\(|Function\()/g;
  for (const m of text.matchAll(dangerousExec)) {
    const idx = m.index;
    const window = text.slice(Math.max(0, idx - 400), Math.min(text.length, idx + 500));
    if (/req\.(body|query|params)|input|payload|userInput/i.test(window)) {
      addFinding(findings, file, 'DF-003', 'critical', 'Potential injection sink', 'Dynamic execution appears near user-controlled input.', lineNoFromIndex(text, idx));
    }
  }

  // 4) Missing auth middleware on sensitive routes (Express-style)
  const routeRegex = /app\.(post|put|patch|delete|get)\s*\(\s*['"`]([^'"`]+)['"`]\s*,([\s\S]{0,220})\)/g;
  for (const m of text.matchAll(routeRegex)) {
    const route = m[2].toLowerCase();
    const sig = m[3];
    const sensitive = /(admin|billing|payment|refund|user\/role|permission|token|apikey|secret|webhook|payout|transfer|delete)/.test(route);
    if (!sensitive) continue;

    const hasAuth = /(auth|requireAuth|jwt|verifyToken|checkPermission|rbac|acl)/i.test(sig);
    if (!hasAuth) {
      addFinding(findings, file, 'DF-004', 'high', 'Sensitive route without obvious auth middleware', `Route '${route}' appears sensitive but does not include auth middleware in signature.`, lineNoFromIndex(text, m.index));
    }

    const hasRate = /(rateLimit|limiter|throttle)/i.test(sig);
    const bruteForceRisk = /(login|signin|password|otp|token|auth)/.test(route);
    if (bruteForceRisk && !hasRate) {
      addFinding(findings, file, 'DF-005', 'medium', 'Auth route missing rate limit', `Route '${route}' looks brute-forceable and has no explicit rate limiting middleware.`, lineNoFromIndex(text, m.index));
    }
  }

  // 5) Missing audit logging in sensitive handlers
  const fnRegex = /(async\s+function\s+\w+|function\s+\w+|const\s+\w+\s*=\s*async\s*\([^)]*\)\s*=>)\s*\{([\s\S]{0,1200})\}/g;
  for (const m of text.matchAll(fnRegex)) {
    const body = m[2];
    const sensitiveOperation = /(delete|remove|refund|transfer|role|permission|password|suspend|ban|api.?key|secret)/i.test(body);
    if (!sensitiveOperation) continue;
    const hasAudit = /(audit|auditLog|logger\.|logEvent|activityLog|securityLog)/i.test(body);
    if (!hasAudit) {
      addFinding(findings, file, 'DF-006', 'medium', 'Sensitive operation without audit trail', 'Detected sensitive operation with no obvious audit logging call.', lineNoFromIndex(text, m.index));
    }
  }
}

function summarize(findings) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byRule = {};
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byRule[f.ruleId] = (byRule[f.ruleId] || 0) + 1;
  }
  return { total: findings.length, bySeverity, byRule };
}

function scanProject(targetPath) {
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) throw new Error(`Path not found: ${abs}`);
  const stat = fs.statSync(abs);
  const files = stat.isDirectory() ? walk(abs) : [abs];
  const findings = [];
  for (const file of files) {
    try { scanFile(file, findings); } catch (_) {}
  }
  return { scannedFiles: files.length, findings, summary: summarize(findings) };
}

if (require.main === module) {
  const target = process.argv[2] || '.';
  const result = scanProject(target);
  console.log(JSON.stringify(result, null, 2));
}

module.exports = { scanProject };
