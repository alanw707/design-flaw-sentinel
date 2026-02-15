# Design Flaw Sentinel

Design-aware linter for AI-generated code. This MVP targets a high-severity blindspot: architectural flaws that pass traditional SAST.

## Problem
Teams are shipping more AI-generated code than humans can deeply verify. Recent reports show:
- **15/20** AI completions had design flaws and only ~10% were both correct and secure.
- **6/20** flaws were **invisible** to traditional static analysis.
- Developers report verification bottlenecks as AI code output volume rises.

## What this MVP does
Scans real source code (JS/TS/Python/Go/etc.) and flags:
- `DF-001` Password crypto misuse (reversible encryption vs hashing)
- `DF-002` Default admin privileges
- `DF-003` Dangerous dynamic execution near user input
- `DF-004` Sensitive routes missing auth middleware
- `DF-005` Auth routes missing rate limiting
- `DF-006` Sensitive operations without audit logging

## Run
```bash
cd /home/node/clawd/projects/daily-mvp/2026-02-15-design-flaw-sentinel
node server.js
# open http://localhost:3026
```

CLI mode:
```bash
node scanner.js /path/to/project
```

## Why it's different
Most tools focus on syntax or known CVEs. This one checks **design convention drift** in app flow (auth, privilege boundaries, auditability) — the exact category highlighted as SAST blindspots in AI-generated code.
