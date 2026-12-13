import { compareBlobs, type CompareResult } from '../engine/fileCompare';
import { analyzeEntropy, type EntropyReport } from '../engine/entropy';
import { hashBlob, type HashAlgorithm, type HashResult } from '../engine/hashing';
import { searchBlob, type SearchResult } from '../engine/hexdump';
import { extractIocs, type IocMatch, type IocType } from '../engine/ioc';
import { runRegex, type RegexInput, type RegexRun } from '../engine/regex';
import { extractStringsFromBlob, type BlobStringsResult, type StringsOptions } from '../engine/strings';

export interface TaskCtx {
  signal?: AbortSignal;
  onProgress?: (done: number, total: number) => void;
}

export interface IocFileResult {
  iocs: IocMatch[];
  scannedBytes: number;
  truncatedInput: boolean;
  stringCount: number;
}

/** Every heavy operation the UI can run. Add new engines here; the worker and the fallback both pick them up. */
export interface TaskMap {
  hash: { args: { blob: Blob; algos: HashAlgorithm[] }; result: HashResult };
  entropy: { args: { blob: Blob; maxBlocks?: number }; result: EntropyReport };
  strings: { args: { blob: Blob; opts: StringsOptions; maxBytes: number }; result: BlobStringsResult };
  compare: { args: { a: Blob; b: Blob }; result: CompareResult };
  search: { args: { blob: Blob; needle: Uint8Array; from?: number; maxHits?: number }; result: SearchResult };
  regex: { args: RegexInput; result: RegexRun };
  iocFile: { args: { blob: Blob; maxBytes: number; types?: IocType[]; refang?: boolean; includeLowConfidence?: boolean }; result: IocFileResult };
}

type Handlers = { [K in keyof TaskMap]: (args: TaskMap[K]['args'], ctx: TaskCtx) => Promise<TaskMap[K]['result']> };

export const TASKS: Handlers = {
  hash: (a, ctx) => hashBlob(a.blob, a.algos, ctx),
  entropy: (a, ctx) => analyzeEntropy(a.blob, { maxBlocks: a.maxBlocks, ...ctx }),
  strings: (a, ctx) => extractStringsFromBlob(a.blob, a.opts, { maxBytes: a.maxBytes, ...ctx }),
  compare: (a, ctx) => compareBlobs(a.a, a.b, ctx),
  search: (a, ctx) => searchBlob(a.blob, a.needle, { from: a.from, maxHits: a.maxHits, signal: ctx.signal }),
  regex: async (a) => runRegex(a),
  async iocFile(a, ctx) {
    // Binary files are searched through their extracted strings; the text layer is never re-encoded or modified.
    const r = await extractStringsFromBlob(a.blob, { minLength: 6, ascii: true, utf16le: true, maxResults: 500_000 }, { maxBytes: a.maxBytes, ...ctx });
    const text = r.strings.map((s) => s.value).join('\n');
    const iocs = extractIocs(text, { types: a.types, refang: a.refang, includeLowConfidence: a.includeLowConfidence });
    return { iocs, scannedBytes: r.scannedBytes, truncatedInput: r.truncatedInput, stringCount: r.strings.length };
  },
};
