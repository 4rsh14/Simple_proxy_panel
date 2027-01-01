# Mavis Panel — Simple_proxy_panel

[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-green)](package.json)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-orange)](worker/index.js)
[![fork of mavis-panel](https://img.shields.io/badge/fork%20of-mavis--panel-grey)](https://github.com/ArashSeyfi/mavis-panel)
[![Project site](https://img.shields.io/badge/site-4rsh14.github.io-blue)](https://4rsh14.github.io/Simple_proxy_panel/)

**Simple_proxy_panel** is [4rsh14](https://github.com/4rsh14)'s fork of
[ArashSeyfi/mavis-panel](https://github.com/ArashSeyfi/mavis-panel) (upstream author & maintainer:
Arash Seyfi). The product keeps its **Mavis Panel** name: a single-port proxy multiplexer with a
web panel that routes TLS, HTTP, WebSocket, gRPC and HTTPUpgrade through one TCP port, running
sing-box (and xray for XHTTP) under the hood.

- 🌐 Project site: <https://4rsh14.github.io/Simple_proxy_panel/> (source: [docs/index.html](docs/index.html))
- 🏠 Main page: <https://4rsh14.github.io/>
- 📦 This fork: <https://github.com/4rsh14/Simple_proxy_panel>
- ⬆️ Upstream: <https://github.com/ArashSeyfi/mavis-panel>

![Mavis Panel web interface: Home tab with the status bar (uptime, location, host, port) and protocol chips for VLESS, Trojan, VMess, Shadowsocks, WireGuard and Reality](docs/assets/panel.png)

## Contents

- [What this fork adds](#what-this-fork-adds)
- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [Production build](#production-build)
- [Docker](#docker)
- [Cloudflare Workers (Serverless Edge)](#cloudflare-workers-serverless-edge)
- [Environment variables](#environment-variables)
- [Project structure](#project-structure)
- [License](#license)
- [Credits & Contributors](#credits--contributors)

## What this fork adds

On top of the upstream Mavis Panel core, this fork (by 4rsh14) adds:

- **Telegram MTProto (Fake-TLS) proxy engine** — a built-in `mtg` engine
  (`src/engines/mtproto.js`) serving MTProto over Fake-TLS (`ee…` secret with a cover SNI,
  default `www.google.com`), enabled by default (`ENABLE_MTPROTO=true`). Panel Subs/Nodes show
  the Telegram link with Copy/QR and a `t.me` Connect button.
- **Cloudflare Workers serverless edge deploy** — the same panel and subscription generator
  running on Cloudflare Workers (`worker/index.js`): native VLESS over WebSocket, subscription
  generation (Base64, Clash Meta, Sing-box), and clean-IP routing (`PROXY_IP` / `CLEAN_IPS`).
  One command: `npm run deploy:worker`.
- **Dark-theme panel UI reskin (2026-12)** — the web panel restyled to the 4rsh14 palette:
  background `#0e1217`, panel `#151a21`, border `#303947`, cyan accent `#42ddf4`
  (`src/public/app.css`).

## What it does

- Multiplexes all proxy traffic through a single TCP port
- Supports VLESS, Trojan, VMess, Shadowsocks, WireGuard, Reality, TUIC/Hysteria2 (opt-in), and Telegram MTProto (Fake-TLS)
- Generates subscription links for v2rayNG, Hiddify, Clash Meta, Streisand, etc., plus sing-box JSON and a WireGuard `.conf`
- Provides direct connection URIs with copy/QR
- Optional Cloudflare Argo tunnel integration
- Cloudflare Workers serverless edition (this fork)
- Zero logs

## Quick start

```bash
npm install
npm run dev
```

Panel opens at `http://localhost:2705/mavis`

## Production build

The build script compiles all source files and frontend assets into a single standalone `index.js`
(generated file — edit the sources under `src/` instead of hand-editing the bundle):

```bash
npm run build
node index.js
# or: npm start
```

## Docker

The `Dockerfile` copies the prebuilt standalone bundle, so build it first:

```bash
npm run build
docker build -t mavis-panel .
docker run -p 443:443 mavis-panel
```

The image sets `PORT=443` and `PANEL_PATH=mavis`, so the panel is at `http://<host>:443/mavis`.

Or with docker-compose (host networking, data persisted in `./data/`):

```bash
docker compose up -d
```

## Cloudflare Workers (Serverless Edge)

Deploy Mavis Panel directly to Cloudflare Workers with native VLESS over WebSocket, subscription
generation (Base64, Clash Meta, Sing-box), and clean IP routing:

```bash
# 1. Setup credentials in .env (token, account ID, your UUID)
cp .env.example .env
# Set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID in .env

# 2. Bundle panel assets for the worker (optional preview step)
npm run build:worker

# 3. Deploy to Cloudflare Workers (bundles assets, then runs wrangler deploy)
npm run deploy:worker
```

Worker runtime variables (`UUID`, `PANEL_PATH`, `PANEL_TOKEN`, `NODE_PREFIX`, `PROXY_IP`,
`CLEAN_IPS`) are set in `.env` / the `vars` block of `wrangler.jsonc` — see the tables below.

## Environment variables

Defaults below are verified against `src/config.js` (`buildConfig()`); worker-only variables are
verified against `.env.example`, `worker/index.js` and `wrangler.jsonc`. Boolean toggles accept
`1` or `true`.

### Core & panel

| Variable | Default | What it does |
|---|---|---|
| `PORT` (aliases `SERVER_PORT`, `SB_PORT`) | `2705` | Public ingress / panel port |
| `PANEL_PATH` (alias `SUB_PATH`) | `mavis` | Web panel URL path (`/<PANEL_PATH>`) |
| `PANEL_TOKEN` | — (open) | If set, panel/API require `?token=…` or `Authorization: Bearer …` |
| `UUID` (alias `SB_UUID`) | auto-generated, persisted in `state.json` | Proxy user UUID |
| `DOMAIN` (alias `SB_DOMAIN`) | auto-detected public host/IP | Public domain/hostname used in connection links |
| `FORCE_HOST` (alias `CFIP`) | — | Override public hostname (takes precedence over `DOMAIN`) |
| `PUBLIC_BASE_URL` (alias `SUB_BASE_URL`) | — | Override base URL used for subscription links |
| `SUB_BASE` | — | Fallback base URL for subscription links |
| `NODE_PREFIX` | `Mavis • ` | Prefix prepended to generated node names |
| `FORCE_HTTPS` | `false` | Force HTTPS in subscription URLs (only `true` enables it) |
| `ALLOW_LOCALHOST_LINKS` | `false` | Allow localhost addresses in generated links |
| `SNI_HY2` (alias `SB_SNI`) | `www.google.com` | Hysteria2 SNI masquerade domain |
| `MASS_PROXY_URL` (alias `SB_MASS_PROXY`) | `https://www.gstatic.com` | Mass-proxy / probe target URL |
| `MAVIS_DATA_DIR` (aliases `BK_DATA_DIR`, `FILE_PATH`) | `/home/container/mavis-data`, else `./mavis-data` | Writable dir for state, certs and downloaded engine binaries |
| `SB_URL` | upstream sing-box release URL (`v1.11.15`) | Override the sing-box binary download URL |
| `MTG_URL` | upstream mtg release URL (`v2.2.8`) | Override the mtg (MTProto) binary download URL |
| `CPU_LIMIT_PERCENT` | — | Optional CPU limit (%) passed to the engines |
| `LOG_LEVEL` (alias `SINGBOX_LOG_LEVEL`) | `warn` | Log level (lower-cased) |
| `XRAY_LOG_LEVEL` | — | Xray log level |
| `ARGO_LOG_LEVEL` | — | Argo / cloudflared log level |
| `MAX_LOG_SIZE_MB` | `5` | Truncate/rotate engine logs above this size |

> Not read by `src/config.js` (removed from earlier docs): `SERVER_NAME` and `ENGINE`.
> The engine is always sing-box, plus xray when `ENABLE_XHTTP=true`; node names use `NODE_PREFIX`.

### Protocol toggles (`ENABLE_*`)

| Variable | Default | Protocol |
|---|---|---|
| `ENABLE_VLESS_WS` | `true` | VLESS + WebSocket |
| `ENABLE_HTTPUPGRADE` | `true` | VLESS + HTTPUpgrade |
| `ENABLE_VLESS_GRPC` | `true` | VLESS + gRPC |
| `ENABLE_TROJAN_WS` (alias `ENABLE_TROJAN`) | `true` | Trojan |
| `ENABLE_REALITY` | `true` | REALITY |
| `ENABLE_SS` | `true` | Shadowsocks |
| `ENABLE_WIREGUARD` (alias `ENABLE_WG`) | `true` | WireGuard |
| `ENABLE_MTPROTO` | `true` | Telegram MTProto (Fake-TLS) — this fork |
| `ENABLE_XHTTP` | `false` | VLESS + XHTTP (pulls in the xray engine) |
| `ENABLE_SHADOWTLS_VLESS` | `false` | ShadowTLS + VLESS |
| `ENABLE_HYSTERIA2` | `false` | Hysteria2 |
| `ENABLE_TUIC` | `false` | TUIC |
| `ENABLE_SOCKS` | `false` | SOCKS inbound |
| `ENABLE_HTTP_PROXY` | `false` | HTTP proxy inbound |
| `ENABLE_ARGO` | `false` | Cloudflare Argo tunnel (needs `ARGO_DOMAIN` / `ARGO_AUTH`) |

VMess (WS / WS-TLS), VLESS-WS-TLS and Trojan-gRPC-TLS follow the core defaults in
`src/config.js` (enabled) and have no separate env toggle.

### MTProto, WireGuard, REALITY, Shadowsocks & Argo details

| Variable | Default | What it does |
|---|---|---|
| `MTPROTO_SNI` (alias `MTPROTO_DOMAIN`) | `www.google.com` | Fake-TLS cover domain (encoded into the secret) |
| `MTPROTO_SECRET` | auto Fake-TLS secret, persisted in `state.json` | Override the MTProto secret |
| `MTPROTO_PORT` | auto-allocated internal port | mtg listen port |
| `MTPROTO_CONCURRENCY` | `512` | mtg outbound concurrency |
| `MTPROTO_PREFER_IP` | `prefer-ipv4` | mtg IP preference |
| `MTPROTO_TIME_SKEW` | `120s` | mtg tolerated clock skew |
| `MTPROTO_SOCKS5` | — | Outbound SOCKS5 for mtg |
| `MTG_VERSION` | `2.2.8` | Pinned mtg release version |
| `WG_PORT` | `51820` | WireGuard listen port |
| `WG_SERVER_IP` | `10.66.66.1/24` | WireGuard server tunnel IP |
| `WG_CLIENT_IP` | `10.66.66.2/32` | WireGuard client tunnel IP |
| `TUIC_PORT` | `8443` | TUIC listen port |
| `TUIC_CC` | `bbr` | TUIC congestion controller |
| `REALITY_TARGET` | `www.microsoft.com` | REALITY destination |
| `REALITY_TARGET_PORT` | `443` | REALITY destination port |
| `REALITY_SHORT_ID` | auto, persisted in `state.json` | REALITY short ID |
| `SHADOWTLS_SNI` | `www.microsoft.com` | ShadowTLS SNI |
| `SHADOWTLS_PASSWORD` | auto, persisted in `state.json` | ShadowTLS password |
| `SS_METHOD` | `aes-256-gcm` | Shadowsocks cipher |
| `SS_PASSWORD` | auto, persisted in `state.json` | Shadowsocks password |
| `ARGO_DOMAIN` | — | Argo tunnel domain (required when `ENABLE_ARGO=true`) |
| `ARGO_AUTH` | — | Argo tunnel credentials/token |
| `ARGO_PORT` | `8001` | cloudflared local port |

### Cloudflare Workers deploy (`.env.example` / `wrangler.jsonc`)

| Variable | Default | What it does |
|---|---|---|
| `CLOUDFLARE_API_TOKEN` | — (required in `.env`) | Cloudflare API token for `wrangler deploy` |
| `CLOUDFLARE_ACCOUNT_ID` | — (required in `.env`) | Cloudflare account ID |
| `UUID` | generated on first deploy | VLESS user UUID on the Worker (secret binding) |
| `PANEL_PATH` | random 8 characters, generated on first deploy | Secret panel path on the Worker; printed once in the deploy console |
| `PANEL_USERNAME` | `admin` | Panel login username |
| `PANEL_PASSWORD` | generated on first deploy | Panel login password; printed once, stored only as a PBKDF2 hash |
| `NODE_PREFIX` | `edge - ` on the Worker | Node name prefix |
| `PROXY_IP` | — | Optional outbound proxy IP on the Worker |
| `CLEAN_IPS` | built-in list (`104.16.0.0`, `162.159.0.0`, `icook.hk`, `speed.cloudflare.com`, `visa.com`, `www.csgo.com.cn`) | Comma-separated clean IPs for routing |

The Worker is fail-closed and hard to fingerprint: `/` and every unknown
path redirect to the cover site (`https://4rsh14.github.io/`), the panel
only exists below the secret 8-character path behind a username/password
login (rate-limited, HttpOnly session cookie), subscription links carry
their own separate token, and the WebSocket path is derived from the
session secret. `npm run deploy:worker` generates all secrets on first
deploy and prints the panel path + credentials once in the console;
update deploys detect the existing secret bindings, keep them unchanged
and print nothing secret. The deployed bundle is minified with mangled
identifiers, no source map, and panel assets embedded gzip+base64.

## Project structure

```
index.js               # Generated standalone bundle (npm run build) — do not hand-edit
worker/
├── index.js           # Cloudflare Worker runtime (source)
└── assets.js          # Generated panel assets (npm run build:worker) — do not hand-edit
scripts/
├── bundle.js          # src/ → index.js standalone bundle
├── bundle-worker.js   # src/public/ → worker/assets.js (minified, gzip+base64)
├── build-worker-bundle.js # worker/ → dist/worker.js (minified, mangled, no source map)
└── deploy-worker.js   # First-deploy secret generation + wrangler deploy (npm run deploy:worker)
docs/                  # Published project site (GitHub Pages)
src/
├── boot.js              # Startup orchestrator
├── config.js            # Config loader & defaults
├── server.js            # Dev entry point
├── state.js             # Runtime state
├── ports.js             # Port allocator
├── cert.js              # Self-signed cert generator
├── tls-sni.js           # TLS ClientHello SNI parser
├── logger.js            # Console logger
├── binaries.js          # Engine binary downloader
├── assets.js            # Frontend asset loader
├── engines/
│   ├── singbox.js       # Sing-box config generator
│   ├── xray.js          # Xray config generator (XHTTP)
│   ├── argo.js          # Cloudflare Argo controller
│   └── mtproto.js       # Telegram MTProto (Fake-TLS / mtg) engine — this fork
├── mux/
│   └── tcp-router.js    # Single-port traffic router
├── panel/
│   ├── http-panel.js    # Express web app & API
│   ├── links.js         # Subscription & link generator
│   └── validator.js     # Config validator
└── public/
    ├── index.html
    ├── app.css
    ├── app.js
    └── logo.svg
```

## License

MIT — see [LICENSE](LICENSE). Original Mavis Panel © Arash Seyfi; fork additions © 4rsh14.

---

## Credits & Contributors

- **This fork (Simple_proxy_panel):** maintained by [4rsh14](https://github.com/4rsh14) —
  Telegram MTProto (Fake-TLS) proxy engine, Cloudflare Workers serverless edge deploy,
  dark-theme panel UI (2026-12).
  Site: <https://4rsh14.github.io/Simple_proxy_panel/> · Main page: <https://4rsh14.github.io/>
- **Upstream:** [ArashSeyfi/mavis-panel](https://github.com/ArashSeyfi/mavis-panel) by
  **Arash Seyfi** — original author & maintainer of Mavis Panel.
