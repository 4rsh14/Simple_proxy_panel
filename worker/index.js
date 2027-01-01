// Edge runtime. Server-side only: this code is never sent to browsers.
// Secrets (panel path, credentials hash, session key, UUID) come from
// Worker secret bindings set by scripts/deploy-worker.js on first deploy.
// Nothing secret has a default here; missing config fails closed.

import { connect } from 'cloudflare:sockets';
import { EMBEDDED_ASSETS, ASSET_VERSION } from './assets.js';

const COVER_URL = 'https://4rsh14.github.io/';
const STARTED_AT = Date.now();
// Long-lived session: fewer logins, fewer requests. Revoke by rotating
// SESSION_SECRET (also rotates the derived WS/subscription tokens).
const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
const COOKIE_NAME = 's';
// Candidate "clean" entry addresses: domains that resolve to Cloudflare
// anycast, so the client can reach the edge through them while SNI/Host
// still point at this Worker. Which ones are fast depends on the user's
// ISP; scripts/scan-clean.py measures them from the user's own network.
const DEFAULT_CLEAN_IPS = [
  'visa.com',
  'www.visa.com.sg',
  'icook.hk',
  'speed.cloudflare.com',
  'www.csgo.com.cn',
  'cloudflare.182682.xyz',
  'speed.marisalnc.com',
  'bestcf.top',
  'shopify.com',
  'discord.com',
  'medium.com',
  'gitlab.com'
];
// Fallback relays for targets on Cloudflare's own network, which Workers
// TCP sockets cannot reach directly. env.PROXY_IP (comma-separated
// host[:port]) overrides this list.
const DEFAULT_PROXY_IPS = [
  'ProxyIP.HK.CMLiussss.net',
  'ProxyIP.SG.CMLiussss.net',
  'ProxyIP.US.CMLiussss.net',
  'ProxyIP.JP.CMLiussss.net',
  'ProxyIP.DE.CMLiussss.net',
  'ProxyIP.NL.CMLiussss.net'
];

const te = new TextEncoder();

function b64urlEncode(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64Decode(str) {
  const bin = atob(String(str).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Constant-time equality for byte arrays of any length (length itself is
// folded into the accumulator so mismatched lengths still scan fully).
function ctEqual(a, b) {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    diff |= (a[i % a.length] || 0) ^ (b[i % b.length] || 0);
  }
  return diff === 0;
}

// Compare strings without a timing oracle on their contents. Byte-wise
// constant-time scan, no hashing: the Workers free-tier CPU budget
// (~10ms/request) cannot afford several WebCrypto digests per request.
function ctEqualStr(a, b) {
  return ctEqual(te.encode(String(a)), te.encode(String(b)));
}

async function hmac(keyStr, msgStr) {
  const key = await crypto.subtle.importKey(
    'raw', te.encode(keyStr), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, te.encode(msgStr)));
}

// Deterministic per-deployment tokens derived from the session secret:
// rotating SESSION_SECRET rotates the WS path and subscription token too,
// and neither value exists anywhere in source or config.
async function deriveToken(env, label, length) {
  return b64urlEncode(await hmac(env.SESSION_SECRET, label)).slice(0, length);
}

// Derived tokens are cached per isolate: recomputing two HMACs on every
// request blows the free-tier CPU budget and surfaces as error 1101.
const derivedCache = new Map();
async function derivedTokens(env) {
  let hit = derivedCache.get(env.SESSION_SECRET);
  if (!hit) {
    hit = {
      wsPath: '/' + (await deriveToken(env, 'ws-path', 18)),
      subToken: await deriveToken(env, 'subscription', 24)
    };
    if (derivedCache.size > 4) derivedCache.clear();
    derivedCache.set(env.SESSION_SECRET, hit);
  }
  return hit;
}

function uuidToBytes(uuidStr) {
  const clean = (uuidStr || '').replace(/-/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(clean)) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = parseInt(clean.substring(i * 2, i * 2 + 2), 16);
  return bytes;
}

function yamlSafeQuote(str) {
  return `"${String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

// Chrome-like TLS 1.2 cipher suites (TLS 1.3 suites are fixed by the
// protocol). Kept consistent with the chrome uTLS fingerprint below.
const CIPHER_SUITES = [
  'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
  'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'
];

// ECH config for this host, read from its DNS HTTPS record and cached.
// Embedding it in node links lets clients encrypt the ClientHello SNI
// without a DNS lookup that would bypass the tunnel. env.ECH_CONFIG
// overrides; env.PCS optionally pins a peer cert SHA-256 (not set by
// default: anycast certs rotate and pinning breaks every client).
const echCache = new Map();
async function getEchConfig(host, env) {
  if (env.ECH_CONFIG) return env.ECH_CONFIG;
  const hit = echCache.get(host);
  if (hit && hit.until > Date.now()) return hit.value;
  let value = '';
  try {
    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=HTTPS`,
      { headers: { Accept: 'application/dns-json' }, signal: AbortSignal.timeout(2000) }
    );
    const data = await res.json();
    for (const answer of data.Answer || []) {
      const match = /(?:^|\s)ech=([A-Za-z0-9+/=]+)/.exec(answer.data || '');
      if (match) { value = match[1]; break; }
    }
  } catch { /* ECH is an enhancement, never a hard dependency */ }
  echCache.set(host, { value, until: Date.now() + 3600000 });
  return value;
}

function buildNodes(host, uuid, prefix, cleanIps, wsPath, tlsOpts = {}) {
  const nodes = [];
  const add = (name, type, server, port, tls, sni, uri, note) =>
    nodes.push({ name, type, compat: true, server, port, tls, sni, uri, note });

  // Modern VLESS TLS parameters: chrome uTLS fingerprint, ALPN pinned to
  // http/1.1 (WebSocket upgrade cannot run over h2), ECH config, peer
  // certificate verification by name, and Chrome cipher suites.
  const tlsParams =
    `&fp=chrome&alpn=${encodeURIComponent('http/1.1')}` +
    `&vcn=${encodeURIComponent(host)}` +
    `&cs=${encodeURIComponent(CIPHER_SUITES.join(':'))}` +
    (tlsOpts.ech ? `&ech=${encodeURIComponent(tlsOpts.ech)}` : '') +
    (tlsOpts.pcs ? `&pcs=${encodeURIComponent(tlsOpts.pcs)}` : '');
  const edPath = encodeURIComponent(`${wsPath}?ed=2048`);

  const tlsName = `${prefix}TLS Direct`;
  add(tlsName, 'VLESS-WS-TLS', host, 443, true, host,
    `vless://${uuid}@${host}:443?encryption=none&security=tls&sni=${host}${tlsParams}&type=ws&host=${host}&path=${edPath}#${encodeURIComponent(tlsName)}`,
    'TLS 443 Direct');

  // Same node with Xray finalmask TLS-hello fragmentation, for networks
  // that fingerprint or reset on SNI. Separate node: older clients that
  // do not understand fm can simply use the plain TLS node.
  const fmName = `${prefix}TLS Fragment`;
  const finalmask = JSON.stringify({
    tcp: [{ type: 'fragment', settings: { packets: 'tlshello', length: '100-200', delay: '10-20' } }]
  });
  add(fmName, 'VLESS-WS-TLS', host, 443, true, host,
    `vless://${uuid}@${host}:443?encryption=none&security=tls&sni=${host}${tlsParams}&type=ws&host=${host}&path=${edPath}&fm=${encodeURIComponent(finalmask)}#${encodeURIComponent(fmName)}`,
    'TLS 443 + finalmask fragment');

  const httpName = `${prefix}HTTP 80`;
  add(httpName, 'VLESS-WS', host, 80, false, '',
    `vless://${uuid}@${host}:80?encryption=none&security=none&type=ws&host=${host}&path=${edPath}#${encodeURIComponent(httpName)}`,
    'Non-TLS Port 80');

  for (const ip of cleanIps) {
    const name = `${prefix}Clean (${ip})`;
    add(name, 'VLESS-WS-TLS', ip, 443, true, host,
      `vless://${uuid}@${ip}:443?encryption=none&security=tls&sni=${host}${tlsParams}&type=ws&host=${host}&path=${edPath}#${encodeURIComponent(name)}`,
      `Clean IP: ${ip}`);
  }
  return nodes;
}

function buildClashYaml(nodes, uuid, wsPath, tlsOpts = {}) {
  const lines = [];
  const names = [];
  for (const n of nodes) {
    names.push(n.name);
    lines.push(`  - name: ${yamlSafeQuote(n.name)}`);
    lines.push('    type: vless');
    lines.push(`    server: ${yamlSafeQuote(n.server)}`);
    lines.push(`    port: ${n.port}`);
    lines.push(`    uuid: ${yamlSafeQuote(uuid)}`);
    lines.push('    network: ws');
    lines.push(`    tls: ${n.tls}`);
    lines.push('    udp: true');
    if (n.tls) {
      lines.push(`    servername: ${yamlSafeQuote(n.sni)}`);
      lines.push('    client-fingerprint: chrome');
      lines.push('    alpn: [http/1.1]');
      lines.push('    skip-cert-verify: false');
      if (tlsOpts.ech) {
        lines.push('    ech-opts:');
        lines.push('      enable: true');
        lines.push(`      config: ${yamlSafeQuote(tlsOpts.ech)}`);
      }
    }
    lines.push('    ws-opts:');
    lines.push(`      path: ${yamlSafeQuote(wsPath)}`);
    lines.push('      max-early-data: 2048');
    lines.push('      early-data-header-name: Sec-WebSocket-Protocol');
    lines.push('      headers:');
    lines.push(`        Host: ${yamlSafeQuote(n.sni || n.server)}`);
  }
  const list = names.map(n => `      - ${yamlSafeQuote(n)}`).join('\n');
  return `port: 7890
socks-port: 7891
allow-lan: true
mode: rule
log-level: info

proxies:
${lines.join('\n')}

proxy-groups:
  - name: "Select"
    type: select
    proxies:
      - "Auto"
${list}

  - name: "Auto"
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    proxies:
${list}

rules:
  - DOMAIN-SUFFIX,ir,DIRECT
  - GEOSITE,category-ir,DIRECT
  - GEOIP,IR,DIRECT,no-resolve
  - MATCH,"Select"
`;
}

function buildSingBoxJson(nodes, uuid, wsPath, tlsOpts = {}) {
  const tags = nodes.map(n => n.name);
  const outbounds = nodes.map(n => {
    const ob = {
      type: 'vless',
      tag: n.name,
      server: n.server,
      server_port: n.port,
      uuid,
      transport: {
        type: 'ws',
        path: wsPath,
        headers: { Host: n.sni || n.server },
        max_early_data: 2048,
        early_data_header_name: 'Sec-WebSocket-Protocol'
      }
    };
    if (n.tls) {
      ob.tls = {
        enabled: true,
        server_name: n.sni,
        alpn: ['http/1.1'],
        cipher_suites: CIPHER_SUITES,
        utls: { enabled: true, fingerprint: 'chrome' }
      };
      if (tlsOpts.ech) ob.tls.ech = { enabled: true, config: [tlsOpts.ech] };
    }
    return ob;
  });
  return JSON.stringify({
    outbounds: [
      { type: 'selector', tag: 'select', outbounds: ['auto', ...tags] },
      { type: 'urltest', tag: 'auto', outbounds: tags, url: 'http://www.gstatic.com/generate_204', interval: '3m' },
      { type: 'direct', tag: 'direct' },
      ...outbounds
    ],
    route: {
      rule_set: [
        {
          type: 'remote', tag: 'geosite-ir', format: 'binary',
          url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ir.srs',
          download_detour: 'direct'
        },
        {
          type: 'remote', tag: 'geoip-ir', format: 'binary',
          url: 'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs',
          download_detour: 'direct'
        }
      ],
      rules: [
        { domain_suffix: ['.ir'], outbound: 'direct' },
        { rule_set: ['geosite-ir', 'geoip-ir'], outbound: 'direct' }
      ],
      final: 'select'
    }
  }, null, 2);
}

// Panel assets are stored gzip+base64 in the bundle so the deployed code
// carries no readable markup, strings or endpoint names to scrape.
const assetCache = new Map();
function decodeAsset(name) {
  if (!assetCache.has(name)) {
    assetCache.set(name, (async () => {
      const raw = b64Decode(EMBEDDED_ASSETS[name]);
      const stream = new Blob([raw]).stream().pipeThrough(new DecompressionStream('gzip'));
      return await new Response(stream).text();
    })());
  }
  return assetCache.get(name);
}

const SECURITY_HEADERS = {
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'X-Robots-Tag': 'noindex, nofollow'
};

function coverRedirect(cacheSeconds = 0) {
  // Everything that is not the secret panel path, a valid subscription
  // token or the derived WS path looks exactly like the cover site.
  // Identical cover redirects are cacheable so repeat hits never reach
  // the Worker again; panel-path responses are never cached this way.
  return new Response(null, {
    status: 302,
    headers: {
      Location: COVER_URL,
      'Cache-Control': cacheSeconds ? `public, max-age=${cacheSeconds}, immutable` : 'no-store',
      'Referrer-Policy': 'no-referrer'
    }
  });
}

// Identical authenticated responses are memoized per isolate so repeat
// requests cost no crypto and no rebuilding.
const responseCache = new Map();
function cachedBody(key, ttlMs, build) {
  const hit = responseCache.get(key);
  if (hit && hit.until > Date.now()) return hit.body;
  const body = build();
  if (responseCache.size > 64) responseCache.clear();
  responseCache.set(key, { body, until: Date.now() + ttlMs });
  return body;
}

async function verifyPassword(env, password, stored) {
  // Stored format: hmac-sha256$<hash b64>, keyed by SESSION_SECRET.
  // A peppered HMAC is used instead of a slow KDF because the Workers
  // free-tier CPU budget (~10ms) cannot run PBKDF2 at a safe iteration
  // count; without the session secret the stored hash cannot be
  // brute-forced offline, and with it the deployment is already lost.
  // Legacy pbkdf2-sha256$<iterations>$<salt b64>$<hash b64> still verifies.
  try {
    const parts = String(stored).split('$');
    if (parts[0] === 'hmac-sha256') {
      const expected = await hmac(env.SESSION_SECRET, `password:${password}`);
      return ctEqual(expected, b64Decode(parts[1] || ''));
    }
    const [scheme, iterStr, saltB64, hashB64] = parts;
    if (scheme !== 'pbkdf2-sha256') return false;
    const iterations = parseInt(iterStr, 10);
    if (!iterations || iterations < 10000 || iterations > 1000000) return false;
    const key = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: b64Decode(saltB64), iterations }, key, 256
    );
    return ctEqual(new Uint8Array(bits), b64Decode(hashB64));
  } catch {
    return false;
  }
}

async function makeSession(env, username) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
  const payload = `${exp}.${b64urlEncode(te.encode(username))}`;
  const sig = b64urlEncode(await hmac(env.SESSION_SECRET, `session:${payload}`));
  return `${payload}.${sig}`;
}

const sessionCache = new Map();
async function checkSession(env, request) {
  const cookie = request.headers.get('Cookie') || '';
  let value = '';
  for (const part of cookie.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq).trim() === COOKIE_NAME) value = part.slice(eq + 1).trim();
  }
  if (!value) return false;
  const cachedExp = sessionCache.get(value);
  if (cachedExp && cachedExp > Math.floor(Date.now() / 1000)) return true;
  const parts = value.split('.');
  if (parts.length !== 3) return false;
  const [expStr, userB64, sig] = parts;
  const exp = parseInt(expStr, 10);
  if (!exp || exp < Math.floor(Date.now() / 1000)) return false;
  const expected = b64urlEncode(await hmac(env.SESSION_SECRET, `session:${expStr}.${userB64}`));
  if (!ctEqualStr(sig, expected)) return false;
  let username = '';
  try { username = new TextDecoder().decode(b64Decode(userB64)); } catch { return false; }
  if (!ctEqualStr(username, env.PANEL_USERNAME || '')) return false;
  if (sessionCache.size > 128) sessionCache.clear();
  sessionCache.set(value, exp);
  return true;
}

function loginPage(error, message = 'Invalid credentials.') {
  // Deliberately generic: no brand, no product name, no external assets.
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Sign in</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#000;color:#e8e8e8;font:15px system-ui,sans-serif}
form{width:min(320px,88vw);display:grid;gap:12px}h1{font-size:18px;font-weight:600;margin:0 0 4px}
input{padding:11px 12px;border:1px solid #333;border-radius:8px;background:#111;color:#fff;font-size:15px}
button{padding:11px;border:0;border-radius:8px;background:#fff;color:#000;font-weight:600;cursor:pointer}
p{margin:0;color:#f87171;font-size:13px}</style></head><body>
<form method="post" action="login" autocomplete="off"><h1>Sign in</h1>
${error ? `<p>${message}</p>` : ''}
<input name="username" placeholder="Username" autocomplete="username" required autofocus>
<input name="password" type="password" placeholder="Password" autocomplete="current-password" required>
<button type="submit">Sign in</button></form></body></html>`;
  return new Response(html, {
    status: error ? (message.startsWith('Too many') ? 429 : 401) : 200,
    headers: {
      ...SECURITY_HEADERS,
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    }
  });
}

async function handleVlessWebSocket(request, env) {
  const webSocketPair = new WebSocketPair();
  const [clientWs, serverWs] = Object.values(webSocketPair);
  serverWs.accept();

  const targetUuidBytes = uuidToBytes(env.UUID || '');
  const proxyIp = (env.PROXY_IP || '').trim();

  let remoteSocket = null;
  let socketWriter = null;
  let state = 'handshake'; // handshake | tcp | udp-dns
  let pending = new Uint8Array(0);
  let tcpQueue = [];
  let tcpReady = false;
  let chain = Promise.resolve();

  const closeBoth = () => {
    if (socketWriter) try { socketWriter.releaseLock(); } catch {}
    if (remoteSocket) try { remoteSocket.close(); } catch {}
    try { serverWs.close(); } catch {}
  };

  async function dnsOverHttps(packet, withHeader) {
    try {
      const res = await fetch('https://cloudflare-dns.com/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/dns-message', Accept: 'application/dns-message' },
        body: packet
      });
      if (!res.ok) return;
      const answer = new Uint8Array(await res.arrayBuffer());
      if (withHeader) {
        const out = new Uint8Array(2 + answer.length);
        out.set(answer, 2);
        serverWs.send(out);
      } else {
        serverWs.send(answer);
      }
    } catch { /* drop the query */ }
  }

  // Returns false when more bytes are needed to finish the header.
  async function tryHandshake(buffer) {
    if (buffer.length < 22) return false;
    if (!targetUuidBytes || !ctEqual(buffer.subarray(1, 17), targetUuidBytes)) {
      serverWs.close(1008);
      state = 'closed';
      return true;
    }
    const cmdOffset = 18 + buffer[17];
    if (buffer.length < cmdOffset + 4) return false;
    const command = buffer[cmdOffset];
    const port = (buffer[cmdOffset + 1] << 8) | buffer[cmdOffset + 2];
    const addrType = buffer[cmdOffset + 3];
    let address = '';
    let payloadOffset = 0;
    if (addrType === 1) {
      if (buffer.length < cmdOffset + 8) return false;
      address = buffer.subarray(cmdOffset + 4, cmdOffset + 8).join('.');
      payloadOffset = cmdOffset + 8;
    } else if (addrType === 2) {
      if (buffer.length < cmdOffset + 5) return false;
      const domainLen = buffer[cmdOffset + 4];
      if (buffer.length < cmdOffset + 5 + domainLen) return false;
      address = new TextDecoder().decode(buffer.subarray(cmdOffset + 5, cmdOffset + 5 + domainLen));
      payloadOffset = cmdOffset + 5 + domainLen;
    } else if (addrType === 3) {
      if (buffer.length < cmdOffset + 20) return false;
      const ipv6 = [];
      for (let i = 0; i < 8; i++) {
        const idx = cmdOffset + 4 + i * 2;
        ipv6.push(((buffer[idx] << 8) | buffer[idx + 1]).toString(16));
      }
      address = ipv6.join(':');
      payloadOffset = cmdOffset + 20;
    } else {
      serverWs.close(1008);
      state = 'closed';
      return true;
    }

    const payload = buffer.subarray(payloadOffset);

    if (command === 2) {
      // UDP: only DNS, relayed over DoH (Workers sockets are TCP-only).
      if (port !== 53) {
        serverWs.close(1008);
        state = 'closed';
        return true;
      }
      state = 'udp-dns';
      if (payload.length) await dnsOverHttps(payload, true);
      else serverWs.send(new Uint8Array([0, 0]));
      return true;
    }
    if (command !== 1) {
      serverWs.close(1008);
      state = 'closed';
      return true;
    }

    // Plain-HTTP payloads go through fetch(): Workers TCP sockets cannot
    // connect to Cloudflare's own network, which is exactly where the
    // usual real-delay probe (cp.cloudflare.com/generate_204) lives, so
    // socket-only handling makes real delay fail while the proxy works.
    if (!proxyIp && port === 80 && /^(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH) /.test(new TextDecoder().decode(payload.subarray(0, 8)))) {
      const headEnd = (() => {
        for (let i = 0; i + 3 < payload.length; i++) {
          if (payload[i] === 13 && payload[i + 1] === 10 && payload[i + 2] === 13 && payload[i + 3] === 10) return i;
        }
        return -1;
      })();
      if (headEnd === -1) return false; // wait for the full request head
      state = 'closed';
      try {
        const head = new TextDecoder().decode(payload.subarray(0, headEnd));
        const [requestLine, ...headerLines] = head.split('\r\n');
        const [method, path] = requestLine.split(' ');
        const headers = {};
        for (const line of headerLines) {
          const colon = line.indexOf(':');
          if (colon > 0) headers[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
        }
        delete headers['Connection'];
        delete headers['Proxy-Connection'];
        const body = payload.subarray(headEnd + 4);
        const res = await fetch(`http://${address}${path.startsWith('/') ? path : '/'}`, {
          method,
          headers,
          body: method === 'GET' || method === 'HEAD' ? undefined : body,
          redirect: 'manual'
        });
        const respBody = new Uint8Array(await res.arrayBuffer());
        let respHead = `HTTP/1.1 ${res.status} ${res.statusText}\r\n`;
        res.headers.forEach((value, key) => {
          if (!['content-length', 'content-encoding', 'transfer-encoding', 'connection'].includes(key.toLowerCase())) {
            respHead += `${key}: ${value}\r\n`;
          }
        });
        respHead += `Content-Length: ${respBody.length}\r\nConnection: close\r\n\r\n`;
        const headBytes = te.encode(respHead);
        const out = new Uint8Array(2 + headBytes.length + respBody.length);
        out.set(headBytes, 2);
        out.set(respBody, 2 + headBytes.length);
        serverWs.send(out);
      } catch { /* probe target unreachable */ }
      try { serverWs.close(); } catch {}
      return true;
    }

    // Direct first. If the target sits on Cloudflare's own network the
    // socket dies without a byte (ERR_CONNECTION_CLOSED in browsers);
    // retry the same initial payload through ProxyIP relays, which route
    // by the TLS SNI inside the payload.
    state = 'tcp';
    // Header may arrive alone; wait briefly for the client's first
    // payload (usually the TLS ClientHello) before connecting.
    for (let waited = 0; !payload.length && !tcpQueue.length && waited < 5000; waited += 50) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    const relays = (proxyIp ? proxyIp.split(',') : DEFAULT_PROXY_IPS)
      .map(entry => {
        const [relayHost, relayPort] = entry.trim().split(':');
        return { hostname: relayHost, port: parseInt(relayPort, 10) || 443 };
      })
      .filter(relay => relay.hostname);
    const attempts = [{ hostname: address, port }, ...relays];
    for (let i = 0; i < attempts.length; i++) {
      let socket;
      try {
        socket = connect(attempts[i]);
        const writer = socket.writable.getWriter();
        let written = 0;
        if (payload.length) await writer.write(payload);
        for (; written < tcpQueue.length; written++) await writer.write(tcpQueue[written]);
        const reader = socket.readable.getReader();
        const first = await Promise.race([
          reader.read(),
          new Promise(resolve => setTimeout(() => resolve({ timeout: true }), i === 0 ? 4000 : 7000))
        ]);
        if (first.timeout || first.done || !first.value || !first.value.length) {
          try { reader.releaseLock(); } catch {}
          try { writer.releaseLock(); } catch {}
          try { socket.close(); } catch {}
          continue;
        }
        remoteSocket = socket;
        socketWriter = writer;
        for (; written < tcpQueue.length; written++) await writer.write(tcpQueue[written]);
        tcpQueue = [];
        tcpReady = true;
        const resp = new Uint8Array(2 + first.value.length);
        resp.set(first.value, 2);
        serverWs.send(resp);
        pipeRemoteToWs(socket, serverWs, reader);
        return true;
      } catch {
        if (socket) try { socket.close(); } catch {}
      }
    }
    serverWs.close(1011);
    state = 'closed';
    return true;
  }

  async function processChunk(chunk) {
    if (state === 'closed') return;
    if (state === 'tcp') {
      if (!chunk.length) return;
      if (tcpReady && socketWriter) await socketWriter.write(chunk);
      else tcpQueue.push(chunk);
      return;
    }
    if (state === 'udp-dns') {
      if (chunk.length) await dnsOverHttps(chunk, false);
      return;
    }
    // Handshake bytes may arrive fragmented across frames.
    const merged = new Uint8Array(pending.length + chunk.length);
    merged.set(pending);
    merged.set(chunk, pending.length);
    pending = merged;
    if (pending.length > 65536) { closeBoth(); state = 'closed'; return; }
    if (await tryHandshake(pending)) pending = new Uint8Array(0);
  }

  const enqueue = (chunk) => {
    // TCP payload must not queue behind the handshake: the handshake
    // waits for the target's first byte, which needs this payload.
    if (state === 'tcp') {
      processChunk(chunk).catch(() => closeBoth());
      return;
    }
    chain = chain.then(() => processChunk(chunk)).catch(() => closeBoth());
  };

  serverWs.addEventListener('message', async (event) => {
    // Workers delivers binary frames as Blob, not ArrayBuffer. Treating
    // them as ArrayBuffer yields an empty buffer and kills every
    // connection on the first frame (TCP ping works, real delay does not).
    const data = event.data;
    let chunk;
    if (data instanceof ArrayBuffer) chunk = new Uint8Array(data);
    else if (typeof data === 'string') chunk = te.encode(data);
    else chunk = new Uint8Array(await data.arrayBuffer());
    enqueue(chunk);
  });
  serverWs.addEventListener('close', closeBoth);
  serverWs.addEventListener('error', closeBoth);

  // 0-RTT early data: the client may put the first bytes, base64url
  // encoded, in Sec-WebSocket-Protocol (path carries ?ed=2048).
  const protocol = request.headers.get('sec-websocket-protocol') || '';
  const headers = {};
  if (protocol) {
    headers['Sec-WebSocket-Protocol'] = protocol;
    try {
      const early = b64Decode(protocol);
      if (early.length >= 22 && early[0] === 0) enqueue(early);
    } catch { /* plain subprotocol name, not early data */ }
  }

  return new Response(null, { status: 101, webSocket: clientWs, headers });
}

async function pipeRemoteToWs(socket, ws, existingReader) {
  let isFirst = !existingReader;
  const reader = existingReader || socket.readable.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.length > 0) {
        if (isFirst) {
          isFirst = false;
          const resp = new Uint8Array(2 + value.length);
          resp.set(value, 2);
          ws.send(resp);
        } else {
          ws.send(value);
        }
      }
    }
  } catch { /* socket ended */ } finally {
    try { reader.releaseLock(); } catch {}
    try { socket.close(); } catch {}
    try { ws.close(); } catch {}
  }
}
export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const pathname = url.pathname;
      const host = url.host;

      if (pathname === '/') return coverRedirect(604800);
      const panelPath = String(env.PANEL_PATH || '').replace(/^\/+|\/+$/g, '');
      const configured =
        /^[A-Za-z0-9_-]{8,64}$/.test(panelPath) &&
        Boolean(env.PANEL_USERNAME) &&
        Boolean(env.PANEL_PASSWORD_HASH) &&
        Boolean(env.SESSION_SECRET) &&
        Boolean(uuidToBytes(env.UUID || ''));
      if (!configured) return coverRedirect();

      const uuid = String(env.UUID).trim();
      const prefix = env.NODE_PREFIX || 'edge - ';
      const cleanIps = env.CLEAN_IPS
        ? env.CLEAN_IPS.split(',').map(s => s.trim()).filter(Boolean)
        : DEFAULT_CLEAN_IPS;
      const { wsPath, subToken } = await derivedTokens(env);

      // Proxy transport: only on the derived, unguessable WS path.
      if (request.headers.get('Upgrade')?.toLowerCase() === 'websocket') {
        if (ctEqualStr(pathname, wsPath)) return handleVlessWebSocket(request, env);
        return coverRedirect();
      }

      const segments = pathname.split('/').filter(Boolean);

      // Subscription links carry their own token, separate from the panel
      // path, so sharing a subscription never reveals where the panel is.
      if (segments[0] === 's' && segments.length === 3) {
        if (!ctEqualStr(segments[1], subToken)) return coverRedirect();
        const kind = segments[2];
        const tlsOpts = { ech: await getEchConfig(host, env), pcs: env.PCS || '' };
        const nodes = buildNodes(host, uuid, prefix, cleanIps, wsPath, tlsOpts);
        const subHeaders = {
          ...SECURITY_HEADERS,
          'Cache-Control': 'private, max-age=86400',
          'Content-Type': 'text/plain; charset=utf-8',
          // Weekly: subscription content only changes when secrets rotate.
          'Profile-Update-Interval': '168'
        };
        if (kind === 'base64' || kind === 'raw') {
          const body = cachedBody(`sub:${host}:${kind}`, 3600000, () => {
            const text = nodes.map(n => n.uri).join('\n');
            return kind === 'base64' ? btoa(text) : text;
          });
          return new Response(body, {
            headers: { ...subHeaders, 'Content-Disposition': 'attachment; filename="subscription.txt"' }
          });
        }
        if (kind === 'clash') {
          return new Response(cachedBody(`sub:${host}:clash`, 3600000, () => buildClashYaml(nodes, uuid, wsPath, tlsOpts)), {
            headers: { ...subHeaders, 'Content-Type': 'text/yaml; charset=utf-8' }
          });
        }
        if (kind === 'sb') {
          return new Response(cachedBody(`sub:${host}:sb`, 3600000, () => buildSingBoxJson(nodes, uuid, wsPath, tlsOpts)), {
            headers: { ...subHeaders, 'Content-Type': 'application/json; charset=utf-8' }
          });
        }
        return coverRedirect();
      }

      // Everything outside the secret panel path is the cover site.
      if (!segments.length || !ctEqualStr(segments[0], panelPath)) {
        return coverRedirect(3600);
      }
      const rest = '/' + segments.slice(1).join('/');
      const base = `/${panelPath}`;

      if (rest === '/' && pathname !== `${base}/`) {
        return new Response(null, { status: 302, headers: { Location: `${base}/`, 'Cache-Control': 'no-store' } });
      }

      if (rest === '/login') {
        if (request.method !== 'POST') return coverRedirect();
        if (env.LOGIN_LIMIT) {
          try {
            const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
            const { success } = await env.LOGIN_LIMIT.limit({ key: ip });
            if (!success) return loginPage(true, 'Too many attempts. Wait a minute and try again.');
          } catch { /* limiter unavailable: login still works */ }
        }
        const body = await request.text();
        if (body.length > 4096) return loginPage(true);
        const form = new URLSearchParams(body);
        const username = (form.get('username') || '').trim().toLowerCase();
        const password = (form.get('password') || '').trim();
        const userOk = ctEqualStr(username, String(env.PANEL_USERNAME).toLowerCase());
        const passOk = await verifyPassword(env, password, env.PANEL_PASSWORD_HASH);
        if (!userOk || !passOk) return loginPage(true);
        const session = await makeSession(env, env.PANEL_USERNAME);
        return new Response(null, {
          status: 303,
          headers: {
            Location: `${base}/`,
            'Cache-Control': 'no-store',
            'Set-Cookie': `${COOKIE_NAME}=${session}; Path=${base}; Max-Age=${SESSION_TTL_SECONDS}; HttpOnly; Secure; SameSite=Strict`
          }
        });
      }

      if (rest === '/logout') {
        if (request.method !== 'POST') return coverRedirect();
        return new Response(null, {
          status: 303,
          headers: {
            Location: COVER_URL,
            'Cache-Control': 'no-store',
            'Set-Cookie': `${COOKIE_NAME}=; Path=${base}; Max-Age=0; HttpOnly; Secure; SameSite=Strict`
          }
        });
      }

      const authed = await checkSession(env, request);

      if (rest === '/') {
        if (!authed) return loginPage(false);
        const html = (await decodeAsset('indexHtml'))
          .replaceAll('/mavis-assets/app.css', `${base}/assets/app.css?v=${ASSET_VERSION}`)
          .replaceAll('/mavis-assets/app.js', `${base}/assets/app.js?v=${ASSET_VERSION}`)
          .replaceAll('/mavis-assets/logo.svg', `${base}/assets/logo.svg?v=${ASSET_VERSION}`)
          .replaceAll('/mavis/wg.conf', '#');
        return new Response(html, {
          headers: {
            ...SECURITY_HEADERS,
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Security-Policy':
              "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
          }
        });
      }

      // Nothing below the panel root is served without a session.
      if (!authed) return coverRedirect();

      if (rest === '/assets/app.css' || rest === '/assets/app.js' || rest === '/assets/logo.svg') {
        const name = rest.endsWith('.css') ? 'appCss' : rest.endsWith('.js') ? 'appJs' : 'logoSvg';
        const type = rest.endsWith('.css')
          ? 'text/css; charset=utf-8'
          : rest.endsWith('.js')
            ? 'application/javascript; charset=utf-8'
            : 'image/svg+xml';
        return new Response(await decodeAsset(name), {
          headers: {
            ...SECURITY_HEADERS,
            // Versioned URL (?v=<build hash>): cache for a year, repeat
            // panel loads make zero asset requests.
            'Cache-Control': 'private, max-age=31536000, immutable',
            'Content-Type': type
          }
        });
      }

      if (rest === '/api/data') {
        const tlsOpts = { ech: await getEchConfig(host, env), pcs: env.PCS || '' };
        const body = cachedBody(`api:${host}`, 300000, () => {
        const nodes = buildNodes(host, uuid, prefix, cleanIps, wsPath, tlsOpts);
        const origin = `https://${host}`;
        return JSON.stringify({
          ok: true,
          uptime: Math.floor((Date.now() - STARTED_AT) / 1000),
          publicPort: 443,
          host,
          domain: host,
          forceHost: host,
          publicBaseUrl: origin,
          subBase: origin,
          forceHttps: true,
          location: `Edge (${request.cf?.colo || request.cf?.country || 'Global'})`,
          engines: { worker: true, vless_ws: true },
          subUrls: {
            base64: `${origin}/s/${subToken}/base64`,
            raw: `${origin}/s/${subToken}/raw`,
            clash: `${origin}/s/${subToken}/clash`,
            sb: `${origin}/s/${subToken}/sb`
          },
          nodes: nodes.map(n => ({ name: n.name, type: n.type, compat: n.compat, uri: n.uri, note: n.note }))
        });
        });
        return new Response(body, {
          headers: {
            ...SECURITY_HEADERS,
            'Cache-Control': 'private, max-age=300',
            'Content-Type': 'application/json; charset=utf-8'
          }
        });
      }

      return coverRedirect();
    } catch {
      // No stack traces, no error detail, no fingerprint.
      return coverRedirect();
    }
  }
};
