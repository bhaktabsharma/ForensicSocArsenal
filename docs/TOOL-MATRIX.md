# Tool compatibility matrix

_Generated from `src/registry/tools.ts` by `npm run docs:matrix`. Do not edit by hand._

**220 tools:** 68 implemented, 5 partial, 147 planned, 0 unsupported.

Plus 8 in-app pages (Dashboard, Cases, Evidence, IOC Manager, Timeline, Reports, Settings, Help), which are listed below with the tools of their category. Registry total: 228 entries.

| Status | Meaning |
| --- | --- |
| Implemented | Works end to end for the documented formats and has unit-tested logic. |
| Partial | Works, but part of the specified behaviour is not covered yet (see limitations). |
| Planned | Not built yet. Shown in the app as "planned" and never as a working tool. |
| Unsupported | Cannot be done reliably in a static browser app (reason given). |

## Overview

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Dashboard | Implemented | 1 | In-app page |
| Help & Documentation | Implemented | 1 | In-app page |

## File & Hash Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| MD5 Generator | Implemented | 1 | Any file (any size within the configured limit) or pasted text |
| SHA-1 Generator | Implemented | 1 | Any file (any size within the configured limit) or pasted text |
| SHA-256 Generator | Implemented | 1 | Any file (any size within the configured limit) or pasted text |
| SHA-384 Generator | Implemented | 1 | Any file (any size within the configured limit) or pasted text |
| SHA-512 Generator | Implemented | 1 | Any file (any size within the configured limit) or pasted text |
| Multi-Hash Generator | Implemented | 1 | Any file(s) or pasted text |
| Hash Comparison | Implemented | 1 | Pasted hex digests; optional files |
| File Signature Detector | Implemented | 1 | Any file; only the header is read |
| MIME Type Detector | Implemented | 1 | Any file; only the header is read |
| File Metadata Extractor | Partial | 1 | Any file Limitation: Format-specific embedded metadata (EXIF, PDF info, Office core properties, PE headers) is handled by the dedicated tools in later phases. |
| Hex Viewer | Implemented | 1 | Any file |
| Strings Extractor | Implemented | 1 | Any file |
| ASCII Extractor | Implemented | 1 | Any file |
| Unicode String Extractor | Implemented | 1 | Any file |
| Entropy Analyzer | Implemented | 1 | Any file |
| File Integrity Checker | Implemented | 1 | Files + checksum text |
| File Comparison | Implemented | 1 | Any two files |
| File Type Validator | Implemented | 1 | Any file(s) |
| Suspicious Extension Detector | Implemented | 1 | File names (pasted list) or files |
| Magic Byte Analyzer | Implemented | 1 | Any file |
| Base64 File Decoder | Implemented | 1 | Pasted Base64 or a text file containing it |
| IOC Extractor | Implemented | 1 | Pasted text, or any file (strings are extracted first) |
| Evidence Hash Manifest Generator | Implemented | 1 | Any files |
| Hex Editor | Planned | 2 | Needs a copy-on-write editing model so the original evidence handle is never modified. |
| File Structure Inspector | Planned | 2 | Needs per-format parsers; scope will be documented format by format. |
| Archive Inspector | Planned | 2 | Will list entries only and never auto-extract. |
| YARA Rule Scanner | Planned | 4 | A maintained WebAssembly YARA engine must be evaluated first; if none is suitable only a documented rule subset will be offered, labelled as such. |
| File Carving | Planned | 5 |  |

## Disk & File System Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| File Carving _(also listed under File & Hash Forensics)_ | Planned | 5 |  |
| Disk Image Inspector | Planned | 5 | Supported formats will be documented; compressed/encrypted formats are out of scope until proven. |
| MBR Analyzer | Planned | 5 |  |
| GPT Analyzer | Planned | 5 |  |
| Partition Table Viewer | Planned | 5 |  |
| FAT32 Analyzer | Planned | 5 |  |
| NTFS Structure Analyzer | Planned | 5 |  |
| MFT Parser | Planned | 5 |  |
| NTFS Timestamp Analyzer | Planned | 5 |  |
| File Allocation Inspector | Planned | 5 |  |
| Deleted File Record Analyzer | Planned | 5 |  |
| USB Artifact Analyzer | Planned | 5 |  |
| Filesystem Timeline Analyzer | Planned | 5 |  |
| Directory Structure Inspector | Planned | 5 |  |
| Journal Artifact Parser | Planned | 5 |  |

## Memory Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Memory Dump Inspector | Planned | 6 | Header identification and string-level inspection only; no live RAM acquisition and no Volatility-grade analysis is claimed. |
| Memory Strings Extractor | Planned | 6 |  |
| Process List Parser | Planned | 6 |  |
| DLL Module Analyzer | Planned | 6 |  |
| Network Connection Parser | Planned | 6 |  |
| Command History Extractor | Planned | 6 |  |
| Suspicious Process Detector | Planned | 6 |  |
| Memory IOC Scanner | Planned | 6 |  |
| Memory Timeline Analyzer | Planned | 6 |  |
| Memory Artifact Viewer | Planned | 6 |  |

## Network Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| PCAP Analyzer | Planned | 3 |  |
| PCAPNG Analyzer | Planned | 3 |  |
| Packet Viewer | Planned | 3 |  |
| Protocol Analyzer | Planned | 3 |  |
| IP Address Extractor | Planned | 3 |  |
| DNS Query Analyzer | Planned | 3 |  |
| HTTP Traffic Analyzer | Planned | 3 |  |
| TLS Metadata Inspector | Planned | 3 |  |
| TCP Stream Reconstructor | Planned | 3 |  |
| UDP Traffic Analyzer | Planned | 3 |  |
| Network Conversation Analyzer | Planned | 3 |  |
| Network Timeline | Planned | 3 |  |
| Beaconing Detector | Planned | 3 |  |
| DNS Tunneling Detector | Planned | 3 |  |
| Port Scan Detector | Planned | 3 |  |
| Suspicious Traffic Detector | Planned | 3 |  |
| Network IOC Scanner | Planned | 3 |  |
| Network Statistics Dashboard | Planned | 3 |  |
| Packet Filter Builder | Planned | 3 |  |
| Network Endpoint Relationship Graph | Planned | 3 |  |

## Malware Analysis

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Entropy Analyzer _(also listed under File & Hash Forensics)_ | Implemented | 1 | Any file |
| YARA Rule Scanner _(also listed under File & Hash Forensics)_ | Planned | 4 | A maintained WebAssembly YARA engine must be evaluated first; if none is suitable only a documented rule subset will be offered, labelled as such. |
| PE Analyzer | Planned | 4 |  |
| ELF Analyzer | Planned | 4 |  |
| APK Static Analyzer _(also listed under Mobile Forensics)_ | Planned | 4 |  |
| Mach-O Inspector | Planned | 4 |  |
| Import Table Analyzer | Planned | 4 |  |
| Export Table Analyzer | Planned | 4 |  |
| Section Analyzer | Planned | 4 |  |
| Strings Analyzer | Planned | 4 |  |
| Suspicious API Detector | Planned | 4 |  |
| Embedded Resource Inspector | Planned | 4 |  |
| Malware IOC Extractor | Planned | 4 |  |
| File Similarity Analyzer | Planned | 4 |  |
| Rule-Based Malware Classifier | Planned | 4 |  |
| Signature Analyzer | Planned | 4 |  |
| Certificate Inspector | Planned | 4 |  |
| Packer Indicator Detector | Planned | 4 |  |
| Suspicious File Structure Detector | Planned | 4 |  |
| Malware Analysis Report Generator | Planned | 4 |  |

## Windows Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| EVTX Event Log Analyzer | Planned | 5 |  |
| Windows Registry Analyzer | Planned | 5 |  |
| Prefetch Analyzer | Planned | 5 |  |
| Amcache Analyzer | Planned | 5 |  |
| Shimcache Analyzer | Planned | 5 |  |
| SRUM Analyzer | Planned | 5 | SRUDB.dat is an ESE database; no maintained browser-compatible ESE parser has been identified yet. May remain unsupported or accept exports from other tools. |
| LNK File Analyzer | Planned | 5 |  |
| Jump List Analyzer | Planned | 5 |  |
| USB History Analyzer | Planned | 5 |  |
| Windows Timeline Analyzer | Planned | 4 |  |
| Browser History Analyzer | Planned | 4 |  |
| Recycle Bin Artifact Analyzer | Planned | 5 |  |
| Windows Event Correlation | Planned | 5 |  |
| Login Activity Analyzer | Planned | 5 |  |
| Windows Forensic Report Generator | Planned | 5 |  |
| Windows Defender Log Analyzer | Implemented | 1 | Event XML exports (wevtutil qe "Microsoft-Windows-Windows Defender/Operational" /f:xml, Get-WinEvent … ToXml()) from the Defender or Microsoft Antimalware provider; UTF-8 or UTF-16, several files at once |
| RDP Log Analyzer | Implemented | 1 | Event XML exports (wevtutil qe … /f:xml, Get-WinEvent … ToXml()) of Security (4624, 4625, 4634, 4647, 4778, 4779), TerminalServices-RemoteConnectionManager (1149), TerminalServices-LocalSessionManager (21–25, 39, 40) and RdpCoreTS (131); UTF-8 or UTF-16, several files at once |
| PowerShell Log Analyzer | Implemented | 1 | Event XML exports (wevtutil qe … /f:xml, Get-WinEvent … ToXml()) of Microsoft-Windows-PowerShell/Operational and Windows PowerShell; Start-Transcript text files; ConsoleHost_history.txt; .ps1 script text; UTF-8 or UTF-16, several files at once |
| Autoruns Artifact Analyzer | Implemented | 1 | autorunsc -c (CSV) and -ct (tab-separated) output, and the Autoruns "Save" CSV, with English column names; -s (signatures) and -h (hashes) recommended; UTF-8 or UTF-16, several files at once |
| Scheduled Task Analyzer | Implemented | 1 | Task Scheduler XML (files from C:\Windows\System32\Tasks, schtasks /query /xml, Export…; UTF-8 or UTF-16, several at once) and schtasks /query /fo csv /v output with English column names |

## Linux Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Linux Network Log Analyzer | Implemented | 1 | Plain-text or .gz ufw.log / kern.log / syslog / messages, or `journalctl -k` text, containing netfilter LOG lines (IN= OUT= SRC= DST= ...); pasted text |
| Linux Process Artifact Parser | Implemented | 1 | Plain text from ps aux / ps -ef / ps -eo / ps axjf, /proc/<pid>/status, cmdline, environ, ls -l of exe, cwd and fd, /proc/net/tcp\|udp, ss -tulpn, netstat -tulpn; several artefacts in one file or pasted text |
| Linux File Metadata Analyzer | Implemented | 1 | Plain text from GNU stat, ls -l / -lR / -li / --full-time / --time-style=iso\|long-iso\|full-iso, and find -ls (English month names); several in one file; pasted text |
| Linux Persistence Indicator Detector | Implemented | 1 | Plain-text configuration files, several at once (each type is recognised by name and content and can be overridden): crontabs, systemd units and timers, shell start-up files, ld.so.preload and ld.so.conf, passwd, shadow, group, authorized_keys, sshd_config, sudoers, udev .rules, XDG .desktop, PAM service files, rc.local and init scripts |
| Syslog Analyzer | Implemented | 1 | Plain-text or .gz syslog files (/var/log/syslog, messages, kern.log, ...) with classic, RFC 3164 (PRI), RFC 5424 or ISO 8601 timestamps; pasted text |
| Journal Export Analyzer | Implemented | 1 | journalctl -o export, -o json (one object per line) and -o short-iso text; pasted text or a file (export files up to 256 MiB) |
| Linux Auth Log Analyzer | Implemented | 1 | Plain-text or .gz auth.log / secure files, journalctl text/JSON/export output; pasted text |
| SSH Authentication Analyzer | Implemented | 1 | Plain-text or .gz auth.log / secure files, journalctl text/JSON/export output; pasted text |
| Linux Timeline Generator | Partial | 1 | Same inputs as the Syslog Analyzer and Journal Export Analyzer; one file per run Limitation: Partial by design: only log events are covered. Filesystem metadata (stat / ls -l output) is not included yet, and several logs cannot be merged in one run. |
| Bash History Analyzer | Implemented | 1 | Plain-text or .gz ~/.bash_history and ~/.zsh_history (including extended history), or a plain list of commands; pasted text. fish history is detected but not parsed |
| Cron Job Analyzer | Implemented | 1 | Plain-text or .gz output of crontab -l, /var/spool/cron/crontabs/<user>, /etc/crontab or a file from /etc/cron.d; pasted text |
| Systemd Service Analyzer | Implemented | 1 | Plain-text or .gz unit files and drop-ins (for example override.conf), from /etc/systemd/system, /usr/lib/systemd/system or ~/.config/systemd/user; pasted text. One file per run |

## Email & Phishing Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Email Header Analyzer | Implemented | 1 | Pasted headers, or an .eml / message source file (only the header block is read) |
| SPF Record Inspector | Partial | 1 | Pasted TXT record (bare, quoted, split strings or a zone-file line) Limitation: Partial by design: include, a, mx, exists, ptr and redirect need DNS, so evaluation stops there and reports "undetermined" instead of guessing. |
| DKIM Signature Inspector | Implemented | 1 | One DKIM-Signature header, or a complete header block |
| DMARC Policy Inspector | Implemented | 1 | Pasted TXT record published at _dmarc.<domain> |
| Sender IP Extractor | Implemented | 1 | Pasted headers, or an .eml / message source file |
| Email Authentication Analyzer | Implemented | 1 | Pasted headers, or an .eml / message source file |
| Phishing URL Analyzer | Implemented | 1 | Pasted URLs, one per line (up to 500); defanged input is accepted |
| URL Redirect Inspector | Partial | 1 | One pasted URL Limitation: Partial by design: only destinations visible inside the URL are extracted. HTTP 30x, meta-refresh and JavaScript redirects are NOT followed (that would contact the site and browsers block cross-origin reads), so the real landing page may differ. |
| Homograph Detector | Implemented | 1 | Pasted domains, hostnames, URLs or addresses, one per line (up to 300) |
| Suspicious Domain Detector | Implemented | 1 | Pasted domains, hostnames, URLs or addresses, one per line (up to 300) |
| Email Attachment Inspector | Partial | 1 | Pasted message source or an .eml file (up to 32 MiB). Outlook .msg files are not supported. Limitation: Partial: .eml / RFC 5322 sources only. Outlook .msg (OLE compound files) are not parsed. |
| HTML Email Inspector | Implemented | 1 | Pasted HTML, an .html file, or a full .eml (its text/html part is extracted) |
| Base64 Attachment Decoder | Implemented | 1 | Pasted Base64, a data: URI, or a MIME part with headers |
| Phishing IOC Extractor | Implemented | 1 | Pasted message source or an .eml file (up to 32 MiB) |
| Email Timeline Analyzer | Implemented | 1 | Pasted headers, or an .eml / message source file |

## Mobile Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| APK Static Analyzer | Planned | 4 |  |
| Android Manifest Analyzer | Planned | 4 |  |
| Android Permission Inspector | Planned | 4 |  |
| APK Certificate Inspector | Planned | 4 |  |
| APK Signature Inspector | Planned | 4 | Inspection, not cryptographic verification, unless verification is implemented and tested. |
| Android SQLite Database Explorer | Planned | 4 |  |
| Android Backup Inspector | Planned | 4 |  |
| Android Artifact Analyzer | Planned | 4 |  |
| iOS Plist Viewer | Planned | 4 |  |
| iOS Backup Metadata Inspector | Planned | 4 |  |
| Mobile EXIF Analyzer | Planned | 4 |  |
| Mobile IOC Scanner | Planned | 4 |  |
| Mobile Timeline Analyzer | Planned | 4 |  |

## Image, Video & Audio Forensics

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| EXIF Metadata Viewer | Planned | 6 |  |
| GPS Metadata Extractor | Planned | 6 |  |
| Image Hash Generator | Planned | 6 |  |
| Perceptual Hash Generator | Planned | 6 |  |
| Image Comparison | Planned | 6 |  |
| Image Similarity Analyzer | Planned | 6 |  |
| JPEG Error Level Analysis | Planned | 6 |  |
| Image Metadata Inspector | Planned | 6 |  |
| Thumbnail Extractor | Planned | 6 |  |
| Video Metadata Analyzer | Planned | 6 |  |
| Video Frame Extractor | Planned | 6 |  |
| Audio Metadata Analyzer | Planned | 6 |  |
| Audio Spectrogram Generator | Planned | 6 |  |
| Media File Inspector | Planned | 6 |  |
| Timestamp Inspector | Planned | 6 |  |
| Image Integrity Inspector | Planned | 6 |  |

## SOC & Incident Response

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Cases _(also listed under Investigation Workspace)_ | Implemented | 1 | In-app page |
| IOC Manager _(also listed under Investigation Workspace)_ | Implemented | 1 | In-app page |
| Timeline _(also listed under Investigation Workspace)_ | Implemented | 1 | In-app page |
| Reports _(also listed under Reports & Evidence)_ | Partial | 1 | In-app page Limitation: PDF output uses the browser's Print → Save as PDF on the generated report; there is no built-in PDF generator yet. |
| IOC Extractor _(also listed under File & Hash Forensics)_ | Implemented | 1 | Pasted text, or any file (strings are extracted first) |
| IOC Defanger/Refanger _(also listed under Investigation Workspace)_ | Implemented | 1 | Text |
| Regex Tester _(also listed under Investigation Workspace)_ | Implemented | 1 | Text (pasted); a JavaScript (ECMAScript) pattern with the flags i, m, s, u or v |
| Failed Login Analyzer | Implemented | 1 | Plain-text or .gz auth.log / secure files, journalctl text/JSON/export output; pasted text |
| Brute-Force Detector | Implemented | 1 | Plain-text or .gz auth.log / secure files, journalctl text/JSON/export output; pasted text |
| Security Log Analyzer | Planned | 2 |  |
| Multi-Log Correlator | Planned | 2 |  |
| IOC Scanner | Planned | 2 |  |
| IOC Correlation Engine | Planned | 2 |  |
| IP Reputation Checker | Planned | 6 | Requires an external service; nothing is sent unless you trigger it. |
| Domain Reputation Checker | Planned | 6 |  |
| URL Reputation Checker | Planned | 6 |  |
| Hash Reputation Checker | Planned | 6 |  |
| GeoIP Lookup | Planned | 6 | No GeoIP database is bundled; will read a user-supplied database file offline. |
| Attack Timeline Builder | Planned | 2 |  |
| Alert Prioritization Engine | Planned | 2 |  |
| Impossible Travel Detector | Planned | 2 | Needs coordinates in the log or a user-supplied GeoIP database. |
| Suspicious Login Detector | Planned | 2 |  |
| Privilege Escalation Indicator Detector | Planned | 2 |  |
| Persistence Indicator Detector | Planned | 2 |  |
| Incident Response Checklist | Planned | 2 |  |
| MITRE ATT&CK Mapper | Planned | 2 | Will bundle a versioned ATT&CK dataset and record its version. |
| Security Event Dashboard | Planned | 2 |  |
| Incident Report Generator | Planned | 2 | The base report export is available from the Reports page. |

## Threat Intelligence

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| VirusTotal | Planned | 6 | Needs the user's own API key, stored only in this browser. CORS support must be verified. |
| AbuseIPDB | Planned | 6 | Needs the user's own API key; CORS support must be verified. |
| URLhaus | Planned | 6 |  |
| MalwareBazaar | Planned | 6 |  |
| ThreatFox | Planned | 6 |  |
| AlienVault OTX | Planned | 6 |  |
| Shodan | Planned | 6 | Needs the user's own API key; CORS support must be verified. A secret-bearing proxy is outside the GitHub-Pages-only design. |
| Censys | Planned | 6 | Needs credentials; CORS support must be verified. A secret-bearing proxy is outside the GitHub-Pages-only design. |
| WHOIS Lookup | Planned | 6 | Classic port-43 WHOIS is impossible from a browser; this would use RDAP over HTTPS. |
| DNS Lookup | Planned | 6 | Sends the queried name to the chosen DoH resolver. |
| Reverse DNS | Planned | 6 |  |
| ASN Lookup | Planned | 6 |  |
| Certificate Transparency Search | Planned | 6 | Sends the queried name to a public CT search service; CORS must be verified. |
| MITRE ATT&CK Explorer | Planned | 2 |  |
| IOC Relationship Mapper | Planned | 3 |  |

## Investigation Workspace

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Cases | Implemented | 1 | In-app page |
| Evidence | Implemented | 1 | In-app page |
| IOC Manager | Implemented | 1 | In-app page |
| Timeline | Implemented | 1 | In-app page |
| Evidence Hash Manifest Generator _(also listed under File & Hash Forensics)_ | Implemented | 1 | Any files |
| Base64 Encoder/Decoder | Implemented | 1 | Text |
| Hex-to-Text Converter | Implemented | 1 | Text |
| URL Encoder/Decoder | Implemented | 1 | Text |
| JWT Analyzer | Implemented | 1 | Text |
| JSON Formatter | Implemented | 1 | Text |
| XML Formatter | Implemented | 1 | Text |
| Timestamp Converter | Implemented | 1 | Numbers or date strings |
| Unix Epoch Converter | Implemented | 1 | Numbers or ISO dates |
| Date and Time Normalizer | Implemented | 1 | Date/time strings |
| Entropy Calculator | Implemented | 1 | Text or hex |
| IOC Defanger/Refanger | Implemented | 1 | Text |
| UUID Generator | Implemented | 1 | Text |
| SHA-256 Integrity Verifier | Implemented | 1 | Any file + hash |
| IP Address Validator | Implemented | 1 | Text (one per line) |
| CIDR Calculator | Implemented | 1 | Text |
| Regex Tester | Implemented | 1 | Text (pasted); a JavaScript (ECMAScript) pattern with the flags i, m, s, u or v |
| CyberChef-Style Decoder | Planned | 2 |  |
| Chain of Custody Generator _(also listed under Reports & Evidence)_ | Planned | 2 | The custody log itself is already recorded in the Evidence page. |
| Forensic Report Generator _(also listed under Reports & Evidence)_ | Planned | 3 |  |

## Reports & Evidence

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Evidence _(also listed under Investigation Workspace)_ | Implemented | 1 | In-app page |
| Reports | Partial | 1 | In-app page Limitation: PDF output uses the browser's Print → Save as PDF on the generated report; there is no built-in PDF generator yet. |
| Evidence Hash Manifest Generator _(also listed under File & Hash Forensics)_ | Implemented | 1 | Any files |
| SHA-256 Integrity Verifier _(also listed under Investigation Workspace)_ | Implemented | 1 | Any file + hash |
| Chain of Custody Generator | Planned | 2 | The custody log itself is already recorded in the Evidence page. |
| Forensic Report Generator | Planned | 3 |  |
| Incident Report Generator _(also listed under SOC & Incident Response)_ | Planned | 2 | The base report export is available from the Reports page. |

## Settings

| Tool | Status | Phase | Formats / notes |
| --- | --- | --- | --- |
| Settings | Implemented | 1 | In-app page |
