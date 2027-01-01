/**
 * Cloudflare Worker deployer with first-deploy secret generation.
 *
 * First deploy (no secrets on the Worker yet):
 *   - generates a random 8-character secret panel path, a username, a
 *     strong password, a session key and a fresh VLESS UUID
 *   - stores them as Worker secret bindings (password only as a
 *     peppered HMAC hash) and prints the panel URL + credentials ONCE,
 *     here in the console
 * Normal update deploys:
 *   - existing secrets are detected and left untouched, nothing secret
 *     is regenerated and nothing secret is printed
 * Optional overrides in .env (PANEL_PATH, PANEL_USERNAME, PANEL_PASSWORD,
 * UUID) are honoured on first deploy instead of generating that value.
 *
 * Requires CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID in .env or env.
 */

const { spawnSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const WORKER_NAME = process.env.WORKER_NAME || 'mavis-panel';
const SECRET_NAMES = ['PANEL_PATH', 'PANEL_USERNAME', 'PANEL_PASSWORD_HASH', 'SESSION_SECRET', 'UUID'];

// --- .env ---------------------------------------------------------------
const envFile = path.join(ROOT_DIR, '.env');
if (fs.existsSync(envFile)) {
  for (const line of fs.readFileSync(envFile, 'utf8').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    if (!process.env[key]) process.env[key] = val;
  }
}

const apiToken = process.env.CLOUDFLARE_API_TOKEN;
const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
if (!apiToken || !accountId) {
  console.error('[ERROR] Missing CLOUDFLARE_API_TOKEN or CLOUDFLARE_ACCOUNT_ID in environment or .env file.');
  process.exit(1);
}

const API = `https://api.cloudflare.com/client/v4/accounts/${accountId}`;
async function cf(method, route, body) {
  const res = await fetch(`${API}${route}`, {
    method,
    headers: { Authorization: `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.success === false) {
    const msg = (data.errors || []).map(e => e.message).join('; ') || res.statusText;
    throw new Error(`${method} ${route} -> ${res.status}: ${msg}`);
  }
  return data.result;
}

// --- generators ---------------------------------------------------------
const PATH_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
function randomPath() {
  // 8 characters from a 57-symbol alphabet (~46 bits) instead of 8 digits
  // (~27 bits): same length, far harder to brute-force.
  const bytes = crypto.randomBytes(8);
  return [...bytes].map(b => PATH_ALPHABET[b % PATH_ALPHABET.length]).join('');
}
function randomPassword() {
  return crypto.randomBytes(18).toString('base64url');
}
function hashPassword(password, sessionSecret) {
  // Peppered HMAC keyed by the session secret: a slow KDF does not fit
  // the Workers free-tier CPU budget, and the hash alone (without the
  // secret) cannot be brute-forced offline.
  const hash = crypto.createHmac('sha256', sessionSecret).update(`password:${password}`).digest();
  return `hmac-sha256$${hash.toString('base64')}`;
}

async function main() {
  console.log('[DEPLOY:WORKER] Building hardened bundle...');
  require('./build-worker-bundle');

  // Which secrets already exist? Names only — values are never readable.
  let existing = [];
  try {
    existing = (await cf('GET', `/workers/scripts/${WORKER_NAME}/secrets`)).map(s => s.name);
  } catch (err) {
    if (!/404|not found/i.test(err.message)) throw err;
  }
  const missing = SECRET_NAMES.filter(n => !existing.includes(n));
  const firstDeploy = missing.length > 0;

  const toSet = {};
  const printed = {};
  if (missing.includes('PANEL_PATH')) {
    toSet.PANEL_PATH = (process.env.PANEL_PATH || randomPath()).replace(/^\/+|\/+$/g, '');
    if (!process.env.PANEL_PATH) printed.panelPath = toSet.PANEL_PATH;
  }
  if (missing.includes('PANEL_USERNAME')) {
    toSet.PANEL_USERNAME = process.env.PANEL_USERNAME || 'admin';
    printed.username = toSet.PANEL_USERNAME;
  }
  if (missing.includes('SESSION_SECRET') || missing.includes('PANEL_PASSWORD_HASH')) {
    // The password hash is keyed by the session secret, whose stored
    // value is unreadable, so (re)creating the hash rotates the secret.
    toSet.SESSION_SECRET = crypto.randomBytes(48).toString('base64url');
  }
  if (missing.includes('PANEL_PASSWORD_HASH')) {
    const password = process.env.PANEL_PASSWORD || randomPassword();
    toSet.PANEL_PASSWORD_HASH = hashPassword(password, toSet.SESSION_SECRET);
    if (!process.env.PANEL_PASSWORD) printed.password = password;
  }
  if (missing.includes('UUID')) {
    toSet.UUID = process.env.UUID || crypto.randomUUID();
  }

  console.log(`[DEPLOY:WORKER] Deploying "${WORKER_NAME}" (${firstDeploy ? 'first deploy: creating secrets' : 'update: keeping existing secrets'})...`);
  const result = spawnSync('npx', ['wrangler', 'deploy'], {
    cwd: ROOT_DIR,
    stdio: 'inherit',
    shell: process.platform === 'win32',
    env: { ...process.env, CLOUDFLARE_API_TOKEN: apiToken, CLOUDFLARE_ACCOUNT_ID: accountId }
  });
  if (result.status !== 0) {
    console.error('[ERROR] Wrangler deploy exited with code:', result.status);
    process.exit(result.status || 1);
  }

  for (const [name, text] of Object.entries(toSet)) {
    await cf('PUT', `/workers/scripts/${WORKER_NAME}/secrets`, { name, text, type: 'secret_text' });
  }

  console.log('\n[SUCCESS] Cloudflare Worker deployment complete!');
  if (printed.panelPath || printed.password) {
    console.log('\n============================================================');
    console.log(' FIRST DEPLOY — save these now, they are shown only once:');
    if (printed.panelPath) console.log(`   Panel path : /${printed.panelPath}/`);
    if (printed.username) console.log(`   Username   : ${printed.username}`);
    if (printed.password) console.log(`   Password   : ${printed.password}`);
    console.log(' The site root and every other path redirect to the cover');
    console.log(' site. Later update deploys keep these values and do not');
    console.log(' print them again.');
    console.log('============================================================');
  } else if (!firstDeploy) {
    console.log('Existing panel path and credentials were kept unchanged.');
  }
}

main().catch(err => {
  console.error('[ERROR] Deployment failed:', err.message);
  process.exit(1);
});
