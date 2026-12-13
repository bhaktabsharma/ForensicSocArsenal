import { lazy, type ComponentType, type LazyExoticComponent } from 'react';
import type { ToolDef } from '../registry/types';

type ToolComponent = LazyExoticComponent<ComponentType<{ tool: ToolDef }>>;

/**
 * Registry `component` key -> lazily loaded tool UI. Each tool is its own chunk, so the first paint only loads the shell.
 * The registry test checks that every implemented tool's key exists here.
 */
export const COMPONENTS: Record<string, ToolComponent> = {
  // File & hash
  'hash-generator': lazy(() => import('./filehash/HashGenerator')),
  'hash-compare': lazy(() => import('./filehash/HashCompare')),
  'signature-detector': lazy(() => import('./filehash/SignatureDetector')),
  'mime-detector': lazy(() => import('./filehash/MimeDetector')),
  'file-metadata': lazy(() => import('./filehash/FileMetadata')),
  'magic-bytes': lazy(() => import('./filehash/MagicBytes')),
  'type-validator': lazy(() => import('./filehash/TypeValidator')),
  'suspicious-extension': lazy(() => import('./filehash/SuspiciousExtension')),
  'hex-viewer': lazy(() => import('./filehash/HexViewer')),
  strings: lazy(() => import('./filehash/Strings')),
  entropy: lazy(() => import('./filehash/Entropy')),
  integrity: lazy(() => import('./filehash/Integrity')),
  'file-compare': lazy(() => import('./filehash/FileCompare')),
  'base64-file': lazy(() => import('./filehash/Base64File')),
  'ioc-extractor': lazy(() => import('./filehash/IocExtractor')),
  manifest: lazy(() => import('./filehash/Manifest')),
  // Utilities
  'u-base64': lazy(() => import('./util/Base64')),
  'u-hex': lazy(() => import('./util/Hex')),
  'u-url': lazy(() => import('./util/Url')),
  'u-jwt': lazy(() => import('./util/Jwt')),
  'u-json': lazy(() => import('./util/Json')),
  'u-xml': lazy(() => import('./util/Xml')),
  'u-timestamp': lazy(() => import('./util/Timestamp')),
  'u-entropy': lazy(() => import('./util/Entropy')),
  'u-defang': lazy(() => import('./util/Defang')),
  'u-uuid': lazy(() => import('./util/Uuid')),
  'u-regex': lazy(() => import('./util/Regex')),
  'u-ip': lazy(() => import('./util/Ip')),
  'u-cidr': lazy(() => import('./util/Cidr')),
  // Linux logs
  'linux-syslog': lazy(() => import('./linux/SyslogTool')),
  'linux-auth': lazy(() => import('./linux/AuthTool')),
  'linux-history': lazy(() => import('./linux/HistoryTool')),
  'linux-cron': lazy(() => import('./linux/CronTool')),
  'linux-systemd': lazy(() => import('./linux/SystemdTool')),
  'linux-netlog': lazy(() => import('./linux/NetLogTool')),
  'linux-process': lazy(() => import('./linux/ProcessTool')),
  'linux-filemeta': lazy(() => import('./linux/FileMetaTool')),
  'linux-persistence': lazy(() => import('./linux/PersistenceTool')),
  'windows-autoruns': lazy(() => import('./windows/AutorunsTool')),
  'windows-powershell': lazy(() => import('./windows/PowerShellTool')),
  'windows-rdp': lazy(() => import('./windows/RdpTool')),
  'windows-defender': lazy(() => import('./windows/DefenderTool')),
  'windows-scheduled-task': lazy(() => import('./windows/ScheduledTaskTool')),
  // Email
  'email-headers': lazy(() => import('./email/EmailHeaders')),
  'email-policy': lazy(() => import('./email/PolicyTools')),
  'email-urls': lazy(() => import('./email/UrlTools')),
  'email-domains': lazy(() => import('./email/DomainTools')),
  'email-attachments': lazy(() => import('./email/EmailAttachments')),
  'email-html': lazy(() => import('./email/HtmlEmail')),
  'email-iocs': lazy(() => import('./email/PhishIocs')),
};
