#!/usr/bin/env node
// Builds the public marketing site (landing, security, privacy, terms, get
// started) as plain static files for GitHub Pages, into ./_site.
//
// GitHub Pages serves a project site from a sub-path (/<repo>/) and has no
// backend, so this script:
//   - makes every asset and page link relative, and
//   - points "Sign in", "Start free trial" and "Open the live demo" at the
//     hosted app if APP_URL is set (e.g. https://alert.example.com), or at the
//     Get started page otherwise.
//
//   node scripts/build-pages.mjs            APP_URL=https://alert.example.com node scripts/build-pages.mjs
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const src = join(root, 'public');
const out = join(root, '_site');
const appUrl = (process.env.APP_URL || '').replace(/\/$/, '');

const PAGES = ['index.html', 'security.html', 'privacy.html', 'terms.html', 'get-started.html'];
const appLink = (path, hash = '') => (appUrl ? `${appUrl}${path}${hash}` : `get-started.html${hash === '#demo' ? '#demo' : ''}`);

function rewrite(html) {
  return html
    .replace(/(href|src)="\/(css|img|js)\//g, '$1="$2/')
    .replace(/href="\/login#demo"/g, `href="${appLink('/login', '#demo')}"`)
    .replace(/href="\/login"/g, `href="${appLink('/login')}"`)
    .replace(/href="\/register"/g, `href="${appLink('/register')}"`)
    .replace(/href="\/(security|privacy|terms)"/g, 'href="$1.html"')
    .replace(/href="\/#/g, 'href="index.html#')
    .replace(/href="\/"/g, 'href="index.html"');
}

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, 'js'), { recursive: true });
cpSync(join(src, 'img'), join(out, 'img'), { recursive: true });
cpSync(join(src, 'css'), join(out, 'css'), { recursive: true });
cpSync(join(src, 'js', 'site.js'), join(out, 'js', 'site.js'));
writeFileSync(join(out, 'css', 'style.css'), readFileSync(join(out, 'css', 'style.css'), 'utf8').replace(/url\(\/img\//g, 'url(../img/'));
for (const p of PAGES) writeFileSync(join(out, p), rewrite(readFileSync(join(src, p), 'utf8')));
writeFileSync(join(out, '.nojekyll'), '');
writeFileSync(join(out, '404.html'), rewrite(readFileSync(join(src, 'index.html'), 'utf8')));

// Fail the build if any root-relative link survived (it would 404 under /<repo>/).
for (const p of PAGES) {
  const left = readFileSync(join(out, p), 'utf8').match(/(href|src)="\/(?!\/)[^"]*"/g);
  if (left) { console.error(`${p}: root-relative links left: ${left.join(', ')}`); process.exit(1); }
}
console.log(`Built ${PAGES.length} pages into _site/${appUrl ? ` (app links → ${appUrl})` : ' (app links → get-started.html)'}`);
