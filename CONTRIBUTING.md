# Contributing

## Ground rules

1. **No fake output.** A tool is `implemented` only if it works end to end for the formats it documents, and its logic has unit tests. Otherwise it stays `planned` (not built), `partial` (works, with documented gaps) or `unsupported` (cannot be done reliably in a static browser app, with the reason).
2. **Everything runs in the browser.** No backend, no network calls with analyst data, no secrets in the client. Third-party lookups must be optional, use the analyst's own key and never send evidence automatically.
3. **Never execute evidence.** Treat files as bytes. Never render uploaded content as HTML or evaluate it.
4. **Keep provenance.** Preserve original text, units, zones and sources. Do not guess ambiguous input; show the candidates.
5. **Label certainty.** Distinguish raw data, parser output, heuristics and analyst conclusions.

## Setup

```bash
npm ci
npm run dev
npm run typecheck && npm test && npm run build   # what CI runs
```

## Adding or finishing a tool

1. **Engine** (`src/engine/...`): pure TypeScript with no DOM or React, so it can be tested and run in a worker. Add tests next to it (`*.test.ts`) with known-answer vectors, edge cases and malformed input.
2. **Worker task** (only for heavy or file-sized work): register it in `src/workers/tasks.ts` and call it through `useAnalysis`, so the UI stays responsive and the job can be cancelled.
3. **Component** (`src/tools/<category>/`): use the shared dropzone/`useLoadedFiles` for files, `Field` for labelled inputs and the `ui.tsx` components. Register it in `src/tools/components.ts` as a lazy import.
4. **Registry entry** (`src/registry/tools.ts`): change the planned row to an `impl({...})` entry with `component`, `docs`, `formats` and `limitations`. State what the tool does *not* do.
5. **Matrix**: run `npm run docs:matrix`. A test fails if `docs/TOOL-MATRIX.md` is out of date.
6. **Check in a browser** with `npm run build && npm run preview`: desktop and phone width, light and dark, keyboard use, and a file larger than a few MB if the tool reads files.

`src/registry/registry.test.ts` enforces: unique ids, required metadata for working tools, a UI component for every working tool, no orphaned component keys, and a synchronized matrix.

## Code style

- TypeScript strict mode; no `any` without a reason.
- Prefer small pure functions; avoid duplicating logic between engines.
- Never use `innerHTML`, `eval` or `new Function`.
- Comments explain why, not what.

## Pull requests

Describe what changed, how you verified it (tests run, browsers used) and anything you could not verify. Do not mark a tool implemented in the PR description unless the registry entry and tests are included.
