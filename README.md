# DFIR & SOC Investigation Platform

A browser-only digital forensics and SOC analysis workbench. It is a static site (React, TypeScript, Vite, Tailwind) that runs entirely in the analyst's browser and deploys to **GitHub Pages**. There is no server, database, container or account.

**Live demo:** https://bhaktabsharma.github.io/ForensicSocArsenal/

![Dashboard](docs/screenshots/dashboard-dark.png)

## What it is, and what it is not (honest status)

The platform tracks **220 tools in 16 categories**, taken from the project specification. Only tools that actually work are presented as working.

| Status | Count | Meaning |
| --- | ---: | --- |
| Implemented | 68 | Works end to end for the documented formats, with unit-tested logic |
| Partial | 5 | Works, but part of the specified behaviour is missing: File Metadata Extractor, SPF Record Inspector (no DNS), URL Redirect Inspector (redirects are not followed), Email Attachment Inspector (`.eml` only, no `.msg`) and Linux Timeline Generator (log events only: filesystem times are in the File Metadata Analyzer's own MACB view, not merged here; one log per run). See each tool's limitations |
| Planned | 147 | Not built. Shown as "planned" with a design note; they never display simulated output |
| Unsupported | 0 | None classified yet |

Eight in-app pages (Dashboard, Cases, Evidence, IOC manager, Timeline, Reports, Settings, Help) are also built. The full per-tool list is generated into [`docs/TOOL-MATRIX.md`](docs/TOOL-MATRIX.md).

**Working tools today**

- *File and hash:* MD5, SHA-1, SHA-256, SHA-384, SHA-512 and multi-hash generators, hash comparison, file signature, MIME and magic-byte detection, file type validator, suspicious extension detector, file metadata (partial), hex viewer with search, strings / ASCII / Unicode extractors, entropy analyzer, file integrity checker, SHA-256 verifier, file comparison, Base64 file decoder, IOC extractor, evidence hash manifest generator.
- *Utilities:* Base64, hex, URL, JWT (decode only), JSON, XML, timestamp (Unix s/ms/µs/ns, FILETIME, WebKit, Mac absolute, HFS+, .NET ticks, OLE, DOS/FAT), date normaliser, entropy calculator, defang / refang, UUID generate and inspect, IP validator, CIDR calculator.
- *Email and phishing (headers, policy, URLs, domains, attachments):* email header analyzer, sender IP extractor, email authentication analyzer, email timeline analyzer, SPF record inspector (partial), DKIM signature inspector (parses only; the signature is never verified), DMARC policy inspector, phishing URL analyzer, URL redirect inspector (partial: embedded destinations only), homograph detector, suspicious domain detector, email attachment inspector (partial, `.eml` only), HTML email inspector (never renders), Base64 attachment decoder and phishing IOC extractor. All work offline on pasted text or an `.eml` file; no DNS or network lookups are made.
- *Linux logs and SOC log analysis (syslog, journal, authentication):* syslog analyzer, journal export analyzer (`-o export`, `-o json`, short-iso), Linux auth log analyzer, SSH authentication analyzer, failed login analyzer, brute-force detector and Linux timeline generator (partial). They stream plain-text or `.gz` logs, never resolve a year-less syslog timestamp silently, link every finding to the raw log lines behind it, and can add events to the case timeline or public offender addresses to the IOC manager (low confidence). Nothing is uploaded or looked up.
- *Linux command and persistence artefacts (shell history, cron, systemd units):* Bash History Analyzer (bash with `HISTTIMEFORMAT` stamps, zsh extended history, plain command lists; fish is detected and refused), Cron Job Analyzer (user crontabs and system tables, with a live switch between the two readings) and Systemd Service Analyzer (`.service`, `.timer`, `.socket`, `.path` and drop-ins, system or user scope). They share a fixed, published list of command rules (shown on each tool's *Rules* tab) in which every rule states why it matters and what usually explains it innocently; they also find download-chmod-run sequences and bursts of discovery commands, flag cron and unit settings that hijack the environment or run files from writable places, and report any command longer than 4,000 characters as only partly checked. Heuristics are leads, not verdicts, and "no findings" never means safe. Commands are read as text and never run.
- *Linux host artefacts (firewall logs, processes, file metadata, persistence):* Network Log Analyzer (netfilter LOG lines from ufw.log, kern.log, syslog or `journalctl -k`: sources, ports, scan and flood heuristics with thresholds you can change), Process Artifact Parser (`ps`, `/proc`, `ss` and `netstat` text merged into one record per PID, PPID tree, decoded capability masks and socket tables, secret-looking environment values hidden), File Metadata Analyzer (`stat`, `ls -l` and `find -ls` into a MACB timeline, permission and location rules, timestamp-consistency rules, an analyst time window; ls times without a year or zone stay unplaced until you enter them) and Persistence Indicator Detector (many collected configuration files at once: cron, systemd, shell profiles, `ld.so.preload`, passwd/shadow/group, `authorized_keys` with SHA-256 fingerprints, sshd_config, sudoers, udev, XDG autostart, PAM, boot scripts; password hashes are never shown, and a coverage panel lists which mechanisms were not supplied and which are never read). They apply the same rule discipline: each rule states why it matters and when it is innocent, caps are reported, patterns are linear-time and hostile-input timing is tested. Their results are snapshots or text collected on the host itself and are leads, not verdicts.
- *Windows text artefacts (event XML exports, task XML, Autoruns CSV):* Scheduled Task Analyzer (task XML and `schtasks /query /v /fo csv`, a baseline comparison, hidden or frequent tasks, tasks that run user-writable files; zone-less times stay unplaced until you choose an offset), Autoruns Artifact Analyzer (`autorunsc` CSV/TSV, unverified or Microsoft-lookalike entries, missing files, baseline diff; signature rules run only when the export has signature data), PowerShell Log Analyzer (4104 script blocks reassembled by ScriptBlockId, 4103, 400, transcripts, PSReadLine history and scripts; encoded commands are decoded as text only), RDP Log Analyzer (4624/4625/4778/4779, Terminal Services 1149 and 21–25, RdpCoreTS 131: sources, accounts, failure bursts with adjustable thresholds, spraying, success after failures, public and loopback sources) and Windows Defender Log Analyzer (detections and what followed, failed or allowed actions, protection switched off, risky exclusions, deleted history, tamper blocks, ASR and controlled-folder-access blocks). All read UTF-8 or UTF-16 event XML or text, share an XML reader and the Windows command-line rule set (`win.*`), give every rule a why and an innocent explanation, report caps, and never execute, resolve or look up anything. They were written from documented formats and tested on synthetic data, not on a corpus of real logs.
- *Regex Tester:* JavaScript (ECMAScript) patterns against pasted text, with highlighting, capture and named groups, a replacement preview and CSV export. Every run is in a background worker that is terminated at a time limit you choose (0.5–10 s), so a catastrophic pattern cannot freeze the page; it refuses to run without a worker. A static check warns about nested repeats and overlapping alternatives, but that is a heuristic and the time limit is the real protection.
- *Workspace:* cases, evidence register with chain of custody and re-verification, IOC manager, timeline, and HTML / JSON / CSV reports.

Not built yet: disk, memory, network (PCAP), malware, the Windows binary artefacts (registry hives, EVTX, prefetch, LNK), the remaining Linux artefacts (privilege-escalation indicators and multi-log correlation) and the cross-platform SOC persistence detector (the Linux-only one is built), mobile, media and threat-intelligence tools. The phased roadmap is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Screenshots

| JWT analyzer (dark) | Hash generator (light) |
| --- | --- |
| ![JWT analyzer](docs/screenshots/jwt-analyzer-dark.png) | ![Hash generator](docs/screenshots/hash-generator-light.png) |
| **Timestamp converter** | **Mobile** |
| ![Timestamp converter](docs/screenshots/timestamp-dark.png) | ![Mobile layout](docs/screenshots/mobile-dark.png) |

## Design principles

- **Local only.** Files are read through browser file handles and processed in Web Workers. Nothing is uploaded. The production Content-Security-Policy sets `connect-src 'self'`, so the page cannot talk to other hosts.
- **Evidence is never modified.** Evidence records hold metadata and hashes, not file content. The SHA-256 recorded at registration is the immutable reference; re-verification records a result without changing it. The audit log is append-only.
- **No fake output.** A tool is "implemented" only when it works. Heuristic output is labelled as heuristic, and decoders never claim authenticity (the JWT tool states that the signature is not verified).
- **Timestamps keep their provenance.** Original text, original zone and source are preserved. Ambiguous dates are rejected rather than guessed, and a bare number is shown under every plausible epoch rather than one chosen silently.
- **Malware is never executed.** Uploaded content is only read as bytes. Decoded content is shown as hex or text, never rendered or run.

## Quick start

Requires Node.js 20 or newer.

```bash
npm ci
npm run dev          # http://localhost:5173
npm test             # unit tests (vitest)
npm run typecheck
npm run build        # outputs dist/
npm run preview      # serves dist/
```

`npm run docs:matrix` regenerates `docs/TOOL-MATRIX.md` after the registry changes. A test fails if the file is out of date.

## Deploying to GitHub Pages

The workflow in `.github/workflows/deploy.yml` type-checks, tests, builds and publishes `dist/` on every push to `main`.

1. Create a repository and push this project to its `main` branch.
2. In the repository, open **Settings → Pages** and set **Source** to **GitHub Actions**.
3. Push to `main` (or run the workflow manually from the **Actions** tab). The deployed address appears in the `deploy` job and under Settings → Pages.

Nothing else needs configuring. The build uses a relative base path and hash routing (`#/tool/...`), so it works on a project site (`user.github.io/repo/`), a user site and a custom domain, and deep links do not need a 404 fallback. To use an absolute base instead, build with `BASE_PATH=/repo/ npm run build`.

## Offline use

The build is a PWA. After the first visit the service worker caches the application shell and all tool chunks, so the platform keeps working without a network. Case data lives in IndexedDB in the same browser profile; clearing site data deletes it. Use **Settings → Local data → Export everything** to back it up.

## Privacy and security model

See [`SECURITY.md`](SECURITY.md) for the threat model and how to report a vulnerability. In short: no secrets in the client, no telemetry, no automatic transmission of evidence, CSP in production builds, no `innerHTML` with analyst data, and report previews rendered in a sandboxed iframe.

## Testing

- Unit tests (vitest) cover the analysis engines, database layer, import/normalisation logic, report builder and registry consistency (every implemented tool needs documentation, supported formats, limitations and a UI component).
- During development the production build was also driven by hand-written Playwright scripts in headless Chromium: all 228 registry routes were opened and checked for console errors, unlabelled form controls and planned tools that render working controls; the working tools were exercised end to end (file hashes compared with Node's `crypto`; the 15 email tools were run against a synthetic `.eml` with attachment hashes checked against Node, the 7 log tools against a synthetic `auth.log` (plain and gzip), journal exports (including truncated ones) and a 300,000-line syslog, and the 3 command-artefact tools (shell history, cron, systemd) against small synthetic inputs including a 4,500-character command, fish history and out-of-order stamps; expected counts and findings were derived by hand in the test script, and in each run a check confirmed that no request left the app's origin), and an offline reload through the service worker was confirmed. The 4 Linux host-artefact tools (firewall log, process, file metadata, persistence) and the redesigned interface were opened in the production build with a small synthetic input each, checking for console errors, external requests and (for the persistence tool) that a planted password hash never reached the page; unlike the earlier tools, the findings on screen were checked by eye against the unit-test vectors rather than asserted by script. **These browser scripts are not part of this repository and do not run in CI.** CI runs type-checking, unit tests and the build only.

## Known limitations

- Tested in Chromium only. Firefox and Safari have not been tested.
- Very large files are processed in chunks, but browser memory still bounds some operations. The default file size limit is 1 GiB and is configurable in Settings.
- "PDF" report output uses the browser's print dialog (save as PDF); there is no built-in PDF generator. Reports are therefore marked partial.
- Web pages cannot see full file paths, so evidence records hold file names only.
- Optional third-party intelligence lookups (VirusTotal, AbuseIPDB and similar) are not implemented. When added they will be off by default, will need the analyst's own key, and will never send evidence automatically.
- Email tools read only what the message says about itself. Headers are claims: only Received headers added by servers you trust and an Authentication-Results header added by your own receiving server are reliable. SPF, DKIM and DMARC are **not re-checked** (no DNS) and DKIM signatures are **never cryptographically verified**. Redirect chains are not followed. Domain and URL findings use a short built-in brand list and an approximate registrable-domain split rather than the full Public Suffix List, and "no findings" never means safe. Outlook `.msg` files are not supported. The email parsers run on the main thread, not in a worker: parsing a 30 MiB message with a 22 MiB attachment took about 0.5 s in Node on the build machine (measured outside a browser), so on a slow laptop the page can pause for a second or more. Messages above 32 MiB are refused.
- Log tools: classic syslog timestamps (`Dec  1 09:00:00`) have no year and no zone, so they stay unresolved until you enter both, and then every derived time is marked "assumed" (a fixed offset cannot follow daylight-saving changes; a log longer than a year relies on December-to-January roll-over detection and time-ordered lines). Authentication parsing covers English OpenSSH, sudo, su, login, PAM and shadow-utils messages only; the recognisers were written from the documented message formats and tested on synthetic logs, **not on a corpus of real-world logs**, so some formats will go unrecognised (the tool reports sshd coverage and lists unrecognised sshd messages). Counts are lower bounds when the log says "last message repeated N times". Detection thresholds are configurable heuristics: a hit is a lead, and "success after failures" can be a mistyped password. Source addresses are as logged and may be shared (NAT, proxy, VPN, Tor). Text logs are streamed up to 2,000,000 lines; only the first 200,000 events are kept for tables and exports (counters and detections cover everything read, and the page says when a cap applied); journal exports are parsed in memory (256 MiB limit), binary `*.journal` files are not read, and the log parsers run on the main thread (a 23.6 MiB, 300,000-line syslog finished in about 1.5 s in headless Chromium on the build machine; a slow laptop will take longer).
- Heuristics (entropy bands, unit-by-magnitude suggestions, "suspicious" labels) indicate where to look; they are not verdicts.

## Project layout

```
src/engine/      Pure analysis code (no DOM), unit tested
src/workers/     Web Worker tasks and the typed client
src/db/          Dexie schema and the repository layer (audit log, custody)
src/registry/    The tool registry: ids, statuses, docs, limitations
src/tools/       One folder per category; components.ts maps registry keys to lazy UI
src/pages/       Dashboard, cases, evidence, IOCs, timeline, reports, settings, help
src/components/  Shared UI (upload dropzone, virtual table, shell)
docs/            Architecture notes, generated tool matrix, screenshots
```

### ☕ Support This Project

If you find this project useful, consider supporting its development. Support is optional and helps maintain the project and create more free open-source cybersecurity and developer tools.

[![Buy Me a Coffee](https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png)](https://www.buymeacoffee.com/bhaktabsharma)

[Buy me a coffee](https://www.buymeacoffee.com/bhaktabsharma)

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-EA4AAA?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/bhaktabsharma)

## License

MIT. See [`LICENSE`](LICENSE).
