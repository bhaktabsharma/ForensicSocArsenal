# Architecture

## Constraints that shape everything

- Hosted on **GitHub Pages**: static files only, no response headers, no server code.
- **Local-first**: evidence never leaves the browser; the core works with no API keys.
- Must remain usable on low-end laptops: heavy work happens in Web Workers, in chunks, with cancellation.

## Layers

```
UI (React, Tailwind)        src/pages, src/components, src/tools
  │  hooks                  src/hooks: useAnalysis (run/cancel/audit), useLoadedFiles (SHA-256, sniffing)
  ▼
Worker client               src/workers: typed task map, one worker per task, main-thread fallback in tests
  ▼
Engines (pure TS)           src/engine: hashing, signatures, strings, entropy, hexdump, IOC, timestamps, JWT, ...
Persistence (Dexie)         src/db: schema, repository (cases, evidence, IOCs, timeline, audit)
Registry                    src/registry: one entry per tool: status, docs, formats, limitations, component key
Reports                     src/reports/buildReport.ts: HTML/JSON/CSV builders with section separation
```

## Key decisions

| Decision | Reason |
| --- | --- |
| `HashRouter`, `base: './'` | Deep links and refresh work on GitHub Pages without a 404 fallback, on project sites or custom domains. |
| Registry as the single source of truth | Sidebar, search, palette, dashboard counts, help page and `docs/TOOL-MATRIX.md` all derive from it, so a planned tool cannot show up as working. |
| Planned tools render no controls | Prevents non-functional buttons; the page shows status, intended behaviour and the phase. |
| Streaming hashes via hash-wasm in a worker | SHA-256 of large files without loading them whole; Web Crypto lacks incremental hashing and MD5. |
| Evidence stores metadata and hashes only | Files are never copied into IndexedDB; the registration hash is the immutable reference. |
| Append-only audit log and chain of custody | Every create, verify and export action is recorded with a timestamp and actor. |
| Exact timestamp arithmetic (BigInt ns) | Avoids float rounding on 100 ns and ns epochs (FILETIME, .NET ticks). |
| Ambiguity is shown, not resolved | A bare number is listed under every plausible epoch; ambiguous date strings are rejected rather than guessed. |
| JSON formatter re-emits source tokens | `JSON.stringify` would round big integers and reorder integer-like keys, silently altering evidence. |
| Email tools never use the network | SPF, DKIM and DMARC records are pasted in, not fetched, and DKIM is parsed but never verified; redirects are unwrapped from the URL text, not followed. A lookup would disclose the analyst's interest to a third party and the result could not be trusted offline anyway. |
| HTML email is tokenized, never parsed into a DOM | Nothing is inserted into the page, so no image loads, script runs or style applies while inspecting a hostile message. The open-element tracking is O(1) per tag, and tests cap the time taken by pathological input. |
| Email parsing runs on the main thread | Simpler and measured at about 0.5 s for a 30 MiB message in Node; moving it into the worker pool is a follow-up. |
| Year-less syslog timestamps are never resolved silently | `Dec  1 09:00:00` has no year or zone. The text as written is always kept; an absolute time exists only when the line carries year and zone, or the analyst supplies both, and then it is labelled "assumed". Ordering and detection windows use a separate order key in which only differences matter, so a missing year cannot skew a rule. Feb 29 in a non-leap year stays unresolved instead of rolling to 1 March. |
| Log counters stream everything, tables keep a prefix | `readLines` streams (gzip supported, line and size caps, cancellation); counters, patterns, the activity chart and the authentication detections see every line, while only the first 200,000 events are retained for tables. Every cap is shown in the UI. |
| SSH attempts are counted per connection | One attempt can log `Failed password`, `Invalid user` and a PAM failure; counting lines would triple it. Attempts are de-duplicated by host and sshd PID, unrecognised sshd lines are counted and shown, and "last message repeated N times" marks counts as lower bounds. |
| Journal exports are parsed as bytes | `-o export` fields can be length-prefixed and contain newlines. A truncated export drops the half-read entry and says so; an export without a final line break is flagged. |
| CSP via `<meta>` in production builds | GitHub Pages cannot send headers; see SECURITY.md for what a meta policy cannot do. |

## Data model (IndexedDB, Dexie)

`cases`, `evidence`, `iocs`, `timeline`, `audit`, `toolUsage`, `favorites`, `counters` (id sequences). Ids are counters (`CASE-YYYY-0001`, `EV-0001`). IOCs are de-duplicated by `type|normalised value|caseId`. The schema version is shown in Settings; migrations must be added for any change.

## Roadmap

Status of every entry is in [`TOOL-MATRIX.md`](TOOL-MATRIX.md). Planned phases, in the order that best fits browser constraints:

1. **Done:** foundation, workspace pages, file/hash tools, text utilities.
2. **Email and phishing: done** (`src/engine/email/`, `src/tools/email/`; 15 tools, offline, no DNS). Email follow-ups: Outlook `.msg` parsing, and optional DKIM verification against a public key the analyst pastes in (it would never fetch keys).
   **Linux and SOC logs, part 1: done** (`src/engine/logs/`, `src/tools/linux/`; syslog, journal export, auth log, SSH, failed logins, brute force, Linux timeline [partial]). **Linux command artefacts: done** (`src/engine/linux/` rule catalogue in `commandRules.ts`, `history.ts`, `cron.ts`, `systemd.ts`; screens in `src/tools/linux/`; the rules are a fixed list with a why and an innocent-explanation per rule, linear-time patterns checked by hostile-input timing tests). **Linux host artefacts: done** (`netlog.ts`/`netlogParse.ts`, `process.ts`/`processParse.ts`, `fileMeta.ts`/`fileMetaParse.ts`, `persistence.ts` with `src/engine/sha256.ts`; the persistence detector reuses the cron and systemd analyzers and the shared command rules, and shows a coverage panel so a clean result never reads as "nothing persists"). **Interface motion:** one orchestrated moment (the dashboard coverage ring) and motion that answers an action (tabs, modals, popovers, route change); tokens and keyframes are in `src/index.css`, everything is disabled under `prefers-reduced-motion`, and fonts are bundled (Geist, precached for offline). **Windows text-based artefacts: done** (`src/engine/windows/`: `xml.ts` tolerant linear XML tokenizer that never expands DOCTYPE entities, `events.ts` event reader, `winCommand.ts` shared `win.*` rules with caret/backtick folding and base64 decoding, `schtasks.ts`, `autoruns.ts`, `powershell.ts`, `rdp.ts`, `defender.ts`; screens in `src/tools/windows/`; `readLines` now detects UTF-16). Still to do in this phase: privilege-escalation indicators, multi-log correlation and IOC scanning, the cross-platform persistence detector. **Regex tester: done** (`src/engine/regex.ts`; `runTask` gained `timeoutMs` and `requireWorker`, so the worker is terminated at the limit and the task never falls back to the main thread). Follow-up: move the email and log parsers into the worker pool.
3. Network: PCAP/PCAPNG parsing, DNS/HTTP/TLS extraction.
4. Malware static analysis (PE/ELF/Mach-O headers), mobile backups, SQLite (via WASM).
5. Windows binary artefacts (registry hives, EVTX, prefetch, LNK) and disk images.
6. Memory, media forensics and optional threat-intelligence integrations (user-supplied keys, opt-in).

Some tools may end up `unsupported`: for example ESE databases (SRUM) lack a mature browser parser, and full memory-image analysis exceeds browser memory limits. They will be listed with the reason rather than faked.
