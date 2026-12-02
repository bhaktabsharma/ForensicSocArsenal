import { asciiAt, isPrintableAscii } from './bytes';

export type SignatureCategory =
  | 'image'
  | 'document'
  | 'archive'
  | 'executable'
  | 'forensic'
  | 'database'
  | 'network'
  | 'media'
  | 'disk'
  | 'font'
  | 'other';

export type Confidence = 'high' | 'medium' | 'low';

export interface SignatureDef {
  id: string;
  name: string;
  /** Extensions (lower-case, no dot) that legitimately use this signature. */
  extensions: string[];
  mime: string;
  category: SignatureCategory;
  /** Absolute byte offset of the pattern. */
  offset: number;
  /** Hex pattern; "??" is a single-byte wildcard. */
  pattern: string;
  confidence: Confidence;
  note?: string;
}

const S = (
  id: string,
  name: string,
  extensions: string[],
  mime: string,
  category: SignatureCategory,
  offset: number,
  pattern: string,
  confidence: Confidence = 'high',
  note?: string,
): SignatureDef => ({ id, name, extensions, mime, category, offset, pattern, confidence, note });

/**
 * Signature database. Patterns come from the file-format specifications; where
 * a magic number is short or shared by several formats the confidence is
 * lowered and a note explains the ambiguity.
 */
export const SIGNATURES: SignatureDef[] = [
  // Images
  S('png', 'PNG image', ['png'], 'image/png', 'image', 0, '89 50 4E 47 0D 0A 1A 0A'),
  S('jpeg', 'JPEG image', ['jpg', 'jpeg', 'jpe', 'jfif'], 'image/jpeg', 'image', 0, 'FF D8 FF'),
  S('gif87', 'GIF image (87a)', ['gif'], 'image/gif', 'image', 0, '47 49 46 38 37 61'),
  S('gif89', 'GIF image (89a)', ['gif'], 'image/gif', 'image', 0, '47 49 46 38 39 61'),
  S('bmp', 'BMP image', ['bmp', 'dib'], 'image/bmp', 'image', 0, '42 4D', 'low', 'Two-byte magic ("BM"); confirm with the DIB header.'),
  S('tiff-le', 'TIFF image (little-endian)', ['tif', 'tiff'], 'image/tiff', 'image', 0, '49 49 2A 00'),
  S('tiff-be', 'TIFF image (big-endian)', ['tif', 'tiff'], 'image/tiff', 'image', 0, '4D 4D 00 2A'),
  S('webp', 'WebP image', ['webp'], 'image/webp', 'image', 0, '52 49 46 46 ?? ?? ?? ?? 57 45 42 50'),
  S('ico', 'Windows icon', ['ico'], 'image/vnd.microsoft.icon', 'image', 0, '00 00 01 00', 'low', 'Short magic; also matches some unrelated binary data.'),
  S('psd', 'Adobe Photoshop document', ['psd'], 'image/vnd.adobe.photoshop', 'image', 0, '38 42 50 53'),

  // Documents
  S('pdf', 'PDF document', ['pdf'], 'application/pdf', 'document', 0, '25 50 44 46 2D'),
  S('ole2', 'OLE2 compound file', ['doc', 'xls', 'ppt', 'msi', 'msg', 'db'], 'application/x-ole-storage', 'document', 0, 'D0 CF 11 E0 A1 B1 1A E1', 'high', 'Legacy Office, MSI and Outlook MSG all share this container; inspect the directory to tell them apart.'),
  S('rtf', 'Rich Text Format', ['rtf'], 'application/rtf', 'document', 0, '7B 5C 72 74 66 31'),
  S('ps', 'PostScript', ['ps', 'eps'], 'application/postscript', 'document', 0, '25 21 50 53'),
  S('pst', 'Outlook PST/OST', ['pst', 'ost'], 'application/vnd.ms-outlook', 'document', 0, '21 42 44 4E'),
  S('xml', 'XML text', ['xml', 'svg', 'plist', 'xsl'], 'application/xml', 'document', 0, '3C 3F 78 6D 6C', 'medium', 'Text signature "<?xml"; generic XML.'),
  S('bplist', 'Apple binary property list', ['plist'], 'application/x-plist', 'document', 0, '62 70 6C 69 73 74 30 30'),

  // Archives and compressed data
  S('zip', 'ZIP archive', ['zip', 'docx', 'xlsx', 'pptx', 'jar', 'apk', 'aar', 'odt', 'ods', 'odp', 'epub', 'xpi', 'whl', 'nupkg', 'vsix', 'ipa', 'war', 'kmz'], 'application/zip', 'archive', 0, '50 4B 03 04', 'high', 'ZIP is also the container for OOXML, JAR, APK, ODF and EPUB.'),
  S('zip-empty', 'ZIP archive (empty)', ['zip'], 'application/zip', 'archive', 0, '50 4B 05 06'),
  S('zip-span', 'ZIP archive (spanned)', ['zip'], 'application/zip', 'archive', 0, '50 4B 07 08'),
  S('rar4', 'RAR archive (v1.5–4)', ['rar'], 'application/vnd.rar', 'archive', 0, '52 61 72 21 1A 07 00'),
  S('rar5', 'RAR archive (v5+)', ['rar'], 'application/vnd.rar', 'archive', 0, '52 61 72 21 1A 07 01 00'),
  S('7z', '7-Zip archive', ['7z'], 'application/x-7z-compressed', 'archive', 0, '37 7A BC AF 27 1C'),
  S('gzip', 'GZIP compressed data', ['gz', 'tgz'], 'application/gzip', 'archive', 0, '1F 8B 08'),
  S('bzip2', 'BZIP2 compressed data', ['bz2', 'tbz2'], 'application/x-bzip2', 'archive', 0, '42 5A 68', 'medium'),
  S('xz', 'XZ compressed data', ['xz', 'txz'], 'application/x-xz', 'archive', 0, 'FD 37 7A 58 5A 00'),
  S('zstd', 'Zstandard compressed data', ['zst'], 'application/zstd', 'archive', 0, '28 B5 2F FD'),
  S('lz4', 'LZ4 frame', ['lz4'], 'application/x-lz4', 'archive', 0, '04 22 4D 18'),
  S('tar', 'TAR archive (ustar)', ['tar'], 'application/x-tar', 'archive', 257, '75 73 74 61 72'),
  S('cab', 'Microsoft Cabinet', ['cab'], 'application/vnd.ms-cab-compressed', 'archive', 0, '4D 53 43 46 00 00 00 00'),
  S('iso9660', 'ISO 9660 disc image', ['iso'], 'application/x-iso9660-image', 'disk', 0x8001, '43 44 30 30 31'),

  // Executables and code
  S('mz', 'DOS/Windows executable (MZ)', ['exe', 'dll', 'sys', 'scr', 'ocx', 'cpl', 'drv', 'efi', 'com'], 'application/vnd.microsoft.portable-executable', 'executable', 0, '4D 5A', 'medium', 'Two-byte magic; a valid PE header is checked separately.'),
  S('elf', 'ELF executable', ['elf', 'so', 'o', 'bin', 'axf', 'ko'], 'application/x-elf', 'executable', 0, '7F 45 4C 46'),
  S('macho-32', 'Mach-O 32-bit', ['dylib', 'o', 'bundle'], 'application/x-mach-binary', 'executable', 0, 'CE FA ED FE'),
  S('macho-64', 'Mach-O 64-bit', ['dylib', 'o', 'bundle'], 'application/x-mach-binary', 'executable', 0, 'CF FA ED FE'),
  S('macho-32-be', 'Mach-O 32-bit (big-endian)', ['dylib', 'o'], 'application/x-mach-binary', 'executable', 0, 'FE ED FA CE'),
  S('macho-64-be', 'Mach-O 64-bit (big-endian)', ['dylib', 'o'], 'application/x-mach-binary', 'executable', 0, 'FE ED FA CF'),
  S('shebang', 'Script with shebang', ['sh', 'bash', 'py', 'pl', 'rb', 'zsh'], 'text/x-script', 'executable', 0, '23 21', 'medium', 'Starts with "#!" (interpreter line).'),
  S('dex', 'Android DEX', ['dex'], 'application/vnd.android.dex', 'executable', 0, '64 65 78 0A'),
  S('wasm', 'WebAssembly module', ['wasm'], 'application/wasm', 'executable', 0, '00 61 73 6D'),
  S('axml', 'Android binary XML', ['xml'], 'application/vnd.android.axml', 'executable', 0, '03 00 08 00', 'low', 'Compiled AndroidManifest.xml and resources.'),
  S('swf', 'Flash SWF', ['swf'], 'application/x-shockwave-flash', 'executable', 0, '46 57 53', 'medium'),
  S('swf-z', 'Flash SWF (zlib)', ['swf'], 'application/x-shockwave-flash', 'executable', 0, '43 57 53', 'medium'),
  S('crx', 'Chrome extension', ['crx'], 'application/x-chrome-extension', 'executable', 0, '43 72 32 34'),

  // Forensic artefacts
  S('lnk', 'Windows shortcut (LNK)', ['lnk'], 'application/x-ms-shortcut', 'forensic', 0, '4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46'),
  S('regf', 'Windows registry hive', ['dat', 'hiv'], 'application/x-ms-registry-hive', 'forensic', 0, '72 65 67 66'),
  S('evtx', 'Windows event log (EVTX)', ['evtx'], 'application/x-ms-evtx', 'forensic', 0, '45 6C 66 46 69 6C 65 00'),
  S('pf-scca', 'Windows Prefetch (uncompressed)', ['pf'], 'application/x-ms-prefetch', 'forensic', 4, '53 43 43 41'),
  S('pf-mam', 'Windows Prefetch (compressed)', ['pf'], 'application/x-ms-prefetch', 'forensic', 0, '4D 41 4D 04'),
  S('minidump', 'Windows minidump', ['dmp', 'mdmp'], 'application/x-ms-minidump', 'forensic', 0, '4D 44 4D 50'),
  S('pagedump32', 'Windows kernel crash dump (32-bit)', ['dmp'], 'application/x-ms-crashdump', 'forensic', 0, '50 41 47 45 44 55 4D 50'),
  S('pagedump64', 'Windows kernel crash dump (64-bit)', ['dmp'], 'application/x-ms-crashdump', 'forensic', 0, '50 41 47 45 44 55 36 34'),
  S('lime', 'LiME Linux memory dump', ['lime', 'mem', 'raw'], 'application/x-lime-memory', 'forensic', 0, '45 4D 69 4C'),
  S('ewf', 'EnCase / EWF evidence file', ['e01', 'ex01', 'l01'], 'application/x-ewf', 'forensic', 0, '45 56 46 09 0D 0A FF 00'),

  // Databases
  S('sqlite', 'SQLite 3 database', ['sqlite', 'sqlite3', 'db', 'db3'], 'application/vnd.sqlite3', 'database', 0, '53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00'),

  // Network captures
  S('pcap-le', 'PCAP capture (little-endian, µs)', ['pcap', 'cap'], 'application/vnd.tcpdump.pcap', 'network', 0, 'D4 C3 B2 A1'),
  S('pcap-be', 'PCAP capture (big-endian, µs)', ['pcap', 'cap'], 'application/vnd.tcpdump.pcap', 'network', 0, 'A1 B2 C3 D4'),
  S('pcap-ns-le', 'PCAP capture (little-endian, ns)', ['pcap'], 'application/vnd.tcpdump.pcap', 'network', 0, '4D 3C B2 A1'),
  S('pcap-ns-be', 'PCAP capture (big-endian, ns)', ['pcap'], 'application/vnd.tcpdump.pcap', 'network', 0, 'A1 B2 3C 4D'),
  S('pcapng', 'PCAPNG capture', ['pcapng', 'ntar'], 'application/x-pcapng', 'network', 0, '0A 0D 0D 0A'),

  // Disk structures and images
  S('ntfs-boot', 'NTFS volume boot record', ['img', 'dd', 'raw', 'bin'], 'application/x-ntfs-volume', 'disk', 3, '4E 54 46 53 20 20 20 20'),
  S('fat32-boot', 'FAT32 volume boot record', ['img', 'dd', 'raw', 'bin'], 'application/x-fat-volume', 'disk', 82, '46 41 54 33 32 20 20 20'),
  S('fat16-boot', 'FAT16 volume boot record', ['img', 'dd', 'raw', 'bin'], 'application/x-fat-volume', 'disk', 54, '46 41 54 31 36 20 20 20'),
  S('fat12-boot', 'FAT12 volume boot record', ['img', 'dd', 'raw', 'bin', 'ima'], 'application/x-fat-volume', 'disk', 54, '46 41 54 31 32 20 20 20'),
  S('gpt', 'GPT partition table header', ['img', 'dd', 'raw', 'bin'], 'application/x-gpt-disk', 'disk', 512, '45 46 49 20 50 41 52 54'),
  S('mbr-sig', 'MBR boot signature (0x55AA)', ['img', 'dd', 'raw', 'bin', 'mbr'], 'application/x-mbr-disk', 'disk', 510, '55 AA', 'low', 'Present in MBR disks and in most FAT/NTFS boot sectors.'),
  S('vmdk', 'VMware VMDK (sparse)', ['vmdk'], 'application/x-vmdk', 'disk', 0, '4B 44 4D 56'),
  S('vhd', 'Microsoft VHD (dynamic)', ['vhd'], 'application/x-vhd', 'disk', 0, '63 6F 6E 65 63 74 69 78'),
  S('vhdx', 'Microsoft VHDX', ['vhdx'], 'application/x-vhdx', 'disk', 0, '76 68 64 78 66 69 6C 65'),
  S('qcow2', 'QEMU QCOW2', ['qcow2', 'qcow'], 'application/x-qemu-disk', 'disk', 0, '51 46 49 FB'),

  // Media
  S('id3', 'MP3 audio (ID3v2 tag)', ['mp3'], 'audio/mpeg', 'media', 0, '49 44 33'),
  S('mp3-sync', 'MPEG audio frame', ['mp3', 'mp2'], 'audio/mpeg', 'media', 0, 'FF FB', 'low', 'Frame-sync bytes only.'),
  S('mp3-sync2', 'MPEG audio frame', ['mp3', 'mp2'], 'audio/mpeg', 'media', 0, 'FF F3', 'low', 'Frame-sync bytes only.'),
  S('wav', 'WAV audio', ['wav'], 'audio/wav', 'media', 0, '52 49 46 46 ?? ?? ?? ?? 57 41 56 45'),
  S('avi', 'AVI video', ['avi'], 'video/x-msvideo', 'media', 0, '52 49 46 46 ?? ?? ?? ?? 41 56 49 20'),
  S('ogg', 'Ogg container', ['ogg', 'oga', 'ogv', 'opus'], 'application/ogg', 'media', 0, '4F 67 67 53'),
  S('flac', 'FLAC audio', ['flac'], 'audio/flac', 'media', 0, '66 4C 61 43'),
  S('matroska', 'Matroska / WebM', ['mkv', 'webm', 'mka'], 'video/x-matroska', 'media', 0, '1A 45 DF A3'),
  S('flv', 'Flash Video', ['flv'], 'video/x-flv', 'media', 0, '46 4C 56 01'),
  S('midi', 'MIDI audio', ['mid', 'midi'], 'audio/midi', 'media', 0, '4D 54 68 64'),
  S('ftyp', 'ISO base media (MP4/MOV/HEIC family)', ['mp4', 'm4a', 'm4v', 'mov', 'heic', 'heif', 'avif', '3gp'], 'video/mp4', 'media', 4, '66 74 79 70', 'high', 'Brand at offset 8 identifies the exact format.'),

  // Fonts
  S('woff', 'WOFF font', ['woff'], 'font/woff', 'font', 0, '77 4F 46 46'),
  S('woff2', 'WOFF2 font', ['woff2'], 'font/woff2', 'font', 0, '77 4F 46 32'),
  S('ttf', 'TrueType font', ['ttf'], 'font/ttf', 'font', 0, '00 01 00 00 00', 'medium'),
  S('otf', 'OpenType font', ['otf'], 'font/otf', 'font', 0, '4F 54 54 4F'),
];

interface CompiledSignature {
  def: SignatureDef;
  bytes: number[];
  mask: boolean[];
  specificity: number;
}

function compile(def: SignatureDef): CompiledSignature {
  const tokens = def.pattern.trim().split(/\s+/);
  const bytes: number[] = [];
  const mask: boolean[] = [];
  for (const t of tokens) {
    if (t === '??') {
      bytes.push(0);
      mask.push(false);
    } else {
      bytes.push(parseInt(t, 16));
      mask.push(true);
    }
  }
  return { def, bytes, mask, specificity: mask.filter(Boolean).length };
}

const COMPILED: CompiledSignature[] = SIGNATURES.map(compile);

/** Largest header window any signature needs; callers should read at least this many bytes. */
export const SIGNATURE_HEADER_BYTES = Math.max(...COMPILED.map((c) => c.def.offset + c.bytes.length)) + 16;

export interface SignatureMatch {
  id: string;
  name: string;
  extensions: string[];
  mime: string;
  category: SignatureCategory;
  offset: number;
  confidence: Confidence;
  matchedHex: string;
  note?: string;
}

const CONF_RANK: Record<Confidence, number> = { high: 3, medium: 2, low: 1 };

function matchesAt(c: CompiledSignature, data: Uint8Array): boolean {
  const { offset } = c.def;
  if (data.length < offset + c.bytes.length) return false;
  for (let i = 0; i < c.bytes.length; i++) {
    if (c.mask[i] && data[offset + i] !== c.bytes[i]) return false;
  }
  return true;
}

function hexOf(data: Uint8Array, start: number, len: number): string {
  const parts: string[] = [];
  for (let i = start; i < Math.min(data.length, start + len); i++) parts.push(data[i].toString(16).padStart(2, '0').toUpperCase());
  return parts.join(' ');
}

/** Returns every signature that matches, most specific and most confident first. */
export function detectSignatures(data: Uint8Array): SignatureMatch[] {
  const hits = COMPILED.filter((c) => matchesAt(c, data));
  hits.sort(
    (a, b) =>
      CONF_RANK[b.def.confidence] - CONF_RANK[a.def.confidence] ||
      b.specificity - a.specificity ||
      a.def.offset - b.def.offset,
  );
  const results = hits.map<SignatureMatch>((c) => ({
    id: c.def.id,
    name: c.def.name,
    extensions: c.def.extensions,
    mime: c.def.mime,
    category: c.def.category,
    offset: c.def.offset,
    confidence: c.def.confidence,
    matchedHex: hexOf(data, c.def.offset, c.bytes.length),
    note: c.def.note,
  }));
  return refine(results, data);
}

/** Resolves ambiguous magics (MZ → PE, 0xCAFEBABE, ZIP containers, MP4 brands, etc.). */
function refine(matches: SignatureMatch[], data: Uint8Array): SignatureMatch[] {
  const out: SignatureMatch[] = [];
  for (const m of matches) {
    if (m.id === 'mz') {
      out.push(refineMz(m, data));
    } else if (m.id === 'ftyp') {
      out.push(refineFtyp(m, data));
    } else if (m.id === 'zip') {
      out.push(refineZip(m, data));
    } else {
      out.push(m);
    }
  }
  // 0xCAFEBABE: Java class vs Mach-O universal binary (same disambiguation rule as the `file` utility).
  if (data.length >= 8 && data[0] === 0xca && data[1] === 0xfe && data[2] === 0xba && data[3] === 0xbe) {
    const n = ((data[4] << 24) | (data[5] << 16) | (data[6] << 8) | data[7]) >>> 0;
    const isFat = n > 0 && n < 30;
    out.unshift({
      id: isFat ? 'macho-fat' : 'java-class',
      name: isFat ? 'Mach-O universal (fat) binary' : 'Java class file',
      extensions: isFat ? ['dylib'] : ['class'],
      mime: isFat ? 'application/x-mach-binary' : 'application/java-vm',
      category: 'executable',
      offset: 0,
      confidence: 'medium',
      matchedHex: hexOf(data, 0, 8),
      note: 'CAFEBABE is shared by Java classes and Mach-O fat binaries; chosen from the value of bytes 4–7.',
    });
  }
  // Heuristic text results when no binary magic is conclusive.
  return out;
}

function refineMz(m: SignatureMatch, data: Uint8Array): SignatureMatch {
  if (data.length >= 0x40) {
    const peOffset = data[0x3c] | (data[0x3d] << 8) | (data[0x3e] << 16) | (data[0x3f] << 24);
    if (peOffset > 0 && peOffset + 4 <= data.length) {
      const isPe = data[peOffset] === 0x50 && data[peOffset + 1] === 0x45 && data[peOffset + 2] === 0 && data[peOffset + 3] === 0;
      if (isPe) {
        return { ...m, id: 'pe', name: 'Windows PE executable (MZ + PE header)', confidence: 'high', note: `"PE\\0\\0" found at offset 0x${peOffset.toString(16)}. DLL vs EXE is decided by the characteristics field (PE analyzer).` };
      }
      return { ...m, note: 'MZ header without a PE signature at e_lfanew: DOS/16-bit executable or a corrupt/truncated PE.' };
    }
    if (peOffset > data.length) {
      return { ...m, note: 'PE header lies beyond the inspected window; only the MZ magic was verified.' };
    }
  }
  return m;
}

const FTYP_BRANDS: Record<string, { name: string; ext: string[]; mime: string }> = {
  isom: { name: 'MP4 video (ISO base media)', ext: ['mp4'], mime: 'video/mp4' },
  iso2: { name: 'MP4 video (ISO base media v2)', ext: ['mp4'], mime: 'video/mp4' },
  mp41: { name: 'MP4 video (v1)', ext: ['mp4'], mime: 'video/mp4' },
  mp42: { name: 'MP4 video (v2)', ext: ['mp4', 'm4v'], mime: 'video/mp4' },
  avc1: { name: 'MP4 video (AVC)', ext: ['mp4'], mime: 'video/mp4' },
  'M4A ': { name: 'Apple M4A audio', ext: ['m4a'], mime: 'audio/mp4' },
  'M4V ': { name: 'Apple M4V video', ext: ['m4v'], mime: 'video/x-m4v' },
  'qt  ': { name: 'QuickTime movie', ext: ['mov'], mime: 'video/quicktime' },
  heic: { name: 'HEIC image', ext: ['heic'], mime: 'image/heic' },
  heix: { name: 'HEIC image (extended)', ext: ['heic'], mime: 'image/heic' },
  mif1: { name: 'HEIF image', ext: ['heif', 'heic'], mime: 'image/heif' },
  avif: { name: 'AVIF image', ext: ['avif'], mime: 'image/avif' },
  '3gp4': { name: '3GPP video', ext: ['3gp'], mime: 'video/3gpp' },
  '3gp5': { name: '3GPP video', ext: ['3gp'], mime: 'video/3gpp' },
};

function refineFtyp(m: SignatureMatch, data: Uint8Array): SignatureMatch {
  if (data.length < 12) return m;
  const brand = asciiAt(data, 8, 4);
  const known = FTYP_BRANDS[brand];
  if (known) {
    return { ...m, id: `ftyp-${brand.trim()}`, name: known.name, extensions: known.ext, mime: known.mime, note: `ftyp major brand "${brand}".` };
  }
  return { ...m, note: `ftyp major brand "${brand}" is not in the local brand table.` };
}

function refineZip(m: SignatureMatch, data: Uint8Array): SignatureMatch {
  if (data.length < 30) return m;
  const nameLen = data[26] | (data[27] << 8);
  const extraLen = data[28] | (data[29] << 8);
  const name = asciiAt(data, 30, Math.min(nameLen, 128));
  if (name === '[Content_Types].xml') {
    return { ...m, id: 'ooxml', name: 'Office Open XML package (docx/xlsx/pptx family)', extensions: ['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'xlsb', 'vsdx'], mime: 'application/vnd.openxmlformats-officedocument', note: 'First ZIP entry is [Content_Types].xml. The exact type is determined by the word/, xl/ or ppt/ folders.' };
  }
  if (name === 'mimetype') {
    const content = asciiAt(data, 30 + nameLen + extraLen, 80);
    if (content.startsWith('application/epub+zip')) {
      return { ...m, id: 'epub', name: 'EPUB e-book', extensions: ['epub'], mime: 'application/epub+zip' };
    }
    if (content.startsWith('application/vnd.oasis.opendocument')) {
      return { ...m, id: 'odf', name: 'OpenDocument package', extensions: ['odt', 'ods', 'odp', 'odg'], mime: content.split(/[^\x20-\x7e]/)[0] };
    }
  }
  if (name === 'AndroidManifest.xml') {
    return { ...m, id: 'apk', name: 'Android package (APK)', extensions: ['apk', 'aar'], mime: 'application/vnd.android.package-archive', note: 'First ZIP entry is AndroidManifest.xml.' };
  }
  if (name.startsWith('META-INF/')) {
    return { ...m, id: 'jar', name: 'Java archive (JAR/APK-style META-INF first)', extensions: ['jar', 'war', 'apk', 'xpi', 'vsix'], mime: 'application/java-archive', note: 'First ZIP entry is under META-INF/. APK, JAR and some extensions share this layout.' };
  }
  return m;
}

export function detectBest(data: Uint8Array): SignatureMatch | null {
  return detectSignatures(data)[0] ?? null;
}

export interface TextAnalysis {
  isText: boolean;
  encoding: 'ascii' | 'utf-8' | 'utf-8-bom' | 'utf-16le' | 'utf-16be' | null;
  printableRatio: number;
}

/** Heuristic text detection over a sample (not proof: binary data can pass). */
export function analyzeText(data: Uint8Array): TextAnalysis {
  if (data.length === 0) return { isText: false, encoding: null, printableRatio: 0 };
  if (data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf) return { isText: true, encoding: 'utf-8-bom', printableRatio: 1 };
  if (data[0] === 0xff && data[1] === 0xfe && data.length >= 4) return { isText: true, encoding: 'utf-16le', printableRatio: 1 };
  if (data[0] === 0xfe && data[1] === 0xff && data.length >= 4) return { isText: true, encoding: 'utf-16be', printableRatio: 1 };
  const sample = data.subarray(0, Math.min(data.length, 8192));
  let printable = 0;
  let controls = 0;
  let nul = 0;
  let high = 0;
  for (const b of sample) {
    if (isPrintableAscii(b) || b === 0x09 || b === 0x0a || b === 0x0d) printable++;
    else if (b === 0) nul++;
    else if (b >= 0x80) high++;
    else controls++;
  }
  const printableRatio = printable / sample.length;
  if (nul > 0 || controls / sample.length > 0.02) return { isText: false, encoding: null, printableRatio };
  if (high === 0) return { isText: printableRatio > 0.95, encoding: printableRatio > 0.95 ? 'ascii' : null, printableRatio };
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(sample);
    return { isText: true, encoding: 'utf-8', printableRatio };
  } catch {
    // A sample cut mid-sequence is still valid UTF-8 if only the final 3 bytes fail.
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(sample.subarray(0, sample.length - 3));
      return { isText: true, encoding: 'utf-8', printableRatio };
    } catch {
      return { isText: false, encoding: null, printableRatio };
    }
  }
}

export function extensionOf(filename: string): string {
  const base = filename.split(/[\\/]/).pop() ?? filename;
  const i = base.lastIndexOf('.');
  return i > 0 && i < base.length - 1 ? base.slice(i + 1).toLowerCase() : '';
}
