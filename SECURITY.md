# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue: use GitHub's **Security → Report a vulnerability** (private advisory) on this repository. Include the affected page or tool, the browser, steps to reproduce and, if possible, a minimal input file. Do not attach real evidence or malware samples; a synthetic reproducer is enough.

You can expect an acknowledgement, a fix or a documented decision, and credit in the release notes if you want it. There is no bug bounty.

## Security model

The platform is a static site. All processing happens in the visitor's browser.

| Property | How it is achieved |
| --- | --- |
| Evidence stays on the device | The code contains no `fetch`, `XMLHttpRequest`, WebSocket or beacon calls. Production builds ship a Content-Security-Policy with `connect-src 'self'`, so the page cannot contact other hosts even if a bug tried to. |
| No secrets in the client | There are no API keys or tokens in the source. Future third-party lookups must use a key the analyst enters, kept off by default, and must never send evidence automatically. |
| Uploaded files are never executed | Files are read as bytes (in Web Workers). Nothing is rendered as HTML, evaluated or opened. Decoded content is displayed as hex or escaped text. |
| No dynamic code | No `eval`, `new Function` or `innerHTML`/`dangerouslySetInnerHTML`; React escapes all analyst data. |
| Report preview is isolated | The HTML report preview is an iframe with `sandbox=""` (no scripts, forms, popups or same-origin access). The printable view opens as a separate `blob:` page with `noopener`. |
| Evidence is not altered | Evidence records store names, sizes and hashes, never file content. The SHA-256 taken at registration is the reference; verification appends a result and never rewrites it. |
| Hostile XML and JSON | XML documents that declare `<!ENTITY` are refused before parsing (entity-expansion and XXE). Text input is capped at 5 million characters. |

### Production Content-Security-Policy

```
default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline';
img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; worker-src 'self' blob:;
manifest-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'
```

## Limitations of this model

- **The CSP is delivered in a `<meta>` tag**, because GitHub Pages cannot set response headers. A meta policy cannot use `frame-ancestors` or reporting, so the site could be framed by another page. If you deploy elsewhere, serve the same policy as a header plus `frame-ancestors 'none'`.
- **`style-src 'unsafe-inline'`** is required because React sets inline `style` attributes. Scripts are not affected.
- **Local data is not encrypted.** Cases, evidence records, IOCs and the audit log are plain IndexedDB data readable by anyone with access to the browser profile. Use a dedicated profile on an encrypted disk for sensitive work.
- **The audit log is append-only inside the app only.** It is not tamper-proof against someone who edits IndexedDB directly, so it is not a substitute for external evidence-handling records or signed hashes.
- **Decoders do not authenticate.** For example, the JWT analyzer decodes tokens but never verifies signatures, and says so; a decoded token must not be trusted.
- **Heuristic results are leads, not verdicts.** Entropy bands, "suspicious extension" and magic-byte mismatch results need analyst confirmation.
- **Only Chromium has been tested.** Behaviour in other browsers is unverified.
- This project has not had an independent security review.

## Handling malware samples

Analysing a sample with these tools only reads its bytes, but the platform is not a sandbox. Handle samples in an isolated environment, keep them in archives or password-protected containers when transferring, and never open or run them on the analysis machine.
