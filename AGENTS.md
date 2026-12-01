# SegInfo Secure Scan - Agent Instructions

## Quick Commands
- `npm test` - run 278 tests (must pass)
- `npm run build` - compile TypeScript (exit 0 required)
- `npm run scan` - scan current directory
- `npm run serve` - start web UI at http://127.0.0.1:4314

## Project Structure
- `src/` - TypeSource source (ESM, NodeNext)
- `src/modules/` - leakscan, sca, iac modules
- `src/server/` - UI (ui.ts) + API (app.ts)
- `tests/` - vitest suite, mirrors src/
- `odd/` - ODD workflow task tracking
- `dist/` - compiled output (never edit directly)

## Key Quirks (don't skip these)
- **278 tests**: `npm test` fails if you break anything. Rerun after any src change.
- **Build before serve**: `npm run build` must pass before `npm run serve`; old dist serves stale code.
- **Server port**: Default 4314; change with `npm run serve -- --port 8080`.
- **Background jobs die**: PowerShell/background jobs don't persist between calls; use `Start-Process -FilePath "node" ...` detached.
- **`.gitignore`**: Excludes `analyze-sensitivity*.js`, `node_modules/`, `seginfo-secure-scan-results.sarif`. These are not part of the real system.
- **12 secret patterns**: Scanner uses 12 regex patterns (aws-key, github-token, stripe-key, jwt, private-key, db-url-credentials, hardcoded-credential). Matches are technical - verify context before marking as real findings.

## Architecture
- **Modules**: leakscan (secret detection), sca (dependencies), iac (infrastructure), web (URL headers), repo (git clone)
- **Findings**: classified into buckets `confirmed`/`review`/`likely-example` via `src/triage/triage.ts`
- **Output**: SARIF 2.1.0 + web UI at `/api/scan` + dashboard UI
- **Provenance**: Every scan includes origin/source/ref/commit/scannedAt in the response

## Development
- `npm run typecheck` / `npm run lint` for static checks
- Modules normalize to shared `Finding` type in `src/report/sarif.ts`
- Test-first: `tests/` mirrors `src/`
- ODD workflow: see `odd/tasks/` for task tracking

## Never skip
- Re-building after src changes
- Verifying test results after UI changes
- Checking `.gitignore` when files appear untracked