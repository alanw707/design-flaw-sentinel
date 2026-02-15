const http = require('http');
const fs = require('fs');
const path = require('path');
const { scanProject } = require('./scanner');

const PORT = process.env.PORT || 3026;
const ROOT_ALLOWLIST = [
  '/home/node/clawd/projects',
  '/home/node/.openclaw/workspace'
];

function send(res, code, data, type = 'application/json') {
  res.writeHead(code, { 'Content-Type': type });
  res.end(type === 'application/json' ? JSON.stringify(data) : data);
}

function isAllowedPath(p) {
  const abs = path.resolve(p);
  return ROOT_ALLOWLIST.some(root => abs.startsWith(root));
}

const server = http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/') {
    const html = fs.readFileSync(path.join(__dirname, 'public/index.html'), 'utf8');
    return send(res, 200, html, 'text/html; charset=utf-8');
  }

  if (req.method === 'POST' && req.url === '/api/scan') {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 2e6) req.destroy();
    });
    req.on('end', () => {
      try {
        const payload = JSON.parse(body || '{}');
        const targetPath = payload.path;
        if (!targetPath) return send(res, 400, { error: 'path is required' });
        if (!isAllowedPath(targetPath)) return send(res, 403, { error: 'path outside allowlist' });

        const result = scanProject(targetPath);
        result.findings = result.findings.slice(0, 200);
        return send(res, 200, result);
      } catch (err) {
        return send(res, 500, { error: err.message || 'scan failed' });
      }
    });
    return;
  }

  send(res, 404, { error: 'Not found' });
});

server.listen(PORT, () => {
  console.log(`Design Flaw Sentinel running on http://localhost:${PORT}`);
});
