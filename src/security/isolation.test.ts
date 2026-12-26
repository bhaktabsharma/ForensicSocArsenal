import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(__dirname, '../..');

describe('network isolation & CSP enforcement', () => {
  it('does not include arsenal-ai.js in public/ or index.html', () => {
    expect(fs.existsSync(path.join(ROOT, 'public/arsenal-ai.js'))).toBe(false);
    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    expect(html).not.toMatch(/arsenal-ai\.js/i);
  });

  it("enforces connect-src 'self' in vite.config.ts without external wildcards", () => {
    const cfg = fs.readFileSync(path.join(ROOT, 'vite.config.ts'), 'utf8');
    expect(cfg).toContain(`"connect-src 'self'"`);
    expect(cfg).not.toContain('https:');
  });

  it('contains no outbound fetch/XHR/WebSocket calls in src/', () => {
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (/\.(ts|tsx)$/.test(entry.name) && !/\.test\.(ts|tsx)$/.test(entry.name)) {
          files.push(full);
        }
      }
    };
    walk(path.join(ROOT, 'src'));
    for (const file of files) {
      const code = fs.readFileSync(file, 'utf8');
      expect(code, `Unexpected fetch() in ${path.relative(ROOT, file)}`).not.toMatch(/\bfetch\s*\(/);
      expect(code, `Unexpected XMLHttpRequest in ${path.relative(ROOT, file)}`).not.toMatch(/\bXMLHttpRequest\b/);
      expect(code, `Unexpected WebSocket in ${path.relative(ROOT, file)}`).not.toMatch(/\bnew\s+WebSocket\s*\(/);
    }
  });
});
