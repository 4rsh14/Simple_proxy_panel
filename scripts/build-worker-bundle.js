/**
 * Builds the deployable Worker bundle: dist/worker.js
 *
 * Anti-reverse-engineering layers for the deployed artifact:
 *  - single-file bundle, identifiers mangled, syntax/whitespace minified
 *  - comments and console calls stripped, no source map is produced
 *  - panel assets ride along gzip+base64 (see bundle-worker.js), so no
 *    readable markup or endpoint strings sit in the bundle
 *  - no secret of any kind is baked in: panel path, credentials, session
 *    key and UUID are Worker secret bindings created on first deploy
 *
 * Honest limit: this raises the cost of analysing a leaked bundle or
 * probing the deployment. The source repository itself stays readable,
 * and a determined analyst with the bundle and time can still follow it.
 * The actual security boundary is the secrets, not the obfuscation.
 */

const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const OUT_DIR = path.join(ROOT_DIR, 'dist');
const OUT_FILE = path.join(OUT_DIR, 'worker.js');

require('./bundle-worker');

let esbuild;
try {
  esbuild = require('esbuild');
} catch {
  console.error('[BUILD:WORKER] esbuild is required: run `npm install` first.');
  process.exit(1);
}

fs.mkdirSync(OUT_DIR, { recursive: true });

esbuild.buildSync({
  entryPoints: [path.join(ROOT_DIR, 'worker', 'index.js')],
  outfile: OUT_FILE,
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  target: 'es2022',
  external: ['cloudflare:sockets'],
  minify: true,
  minifyIdentifiers: true,
  minifySyntax: true,
  minifyWhitespace: true,
  legalComments: 'none',
  charset: 'ascii',
  drop: ['console', 'debugger'],
  sourcemap: false,
  logLevel: 'info'
});

const size = fs.statSync(OUT_FILE).size;
console.log(`[BUILD:WORKER] dist/worker.js ${(size / 1024).toFixed(1)} KB (minified, mangled, no source map)`);
