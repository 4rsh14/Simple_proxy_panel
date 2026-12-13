# Simple_proxy_panel — Mavis Panel

**Simple_proxy_panel** is a fork of [ArashSeyfi/mavis-panel](https://github.com/ArashSeyfi/mavis-panel) maintained by [4rsh14](https://github.com/4rsh14). It keeps the **Mavis Panel** product name: a single-port proxy multiplexer with a web panel that routes TLS, HTTP, WebSocket, gRPC, and HTTPUpgrade through one TCP port, running sing-box and xray under the hood.

- Project site: https://4rsh14.github.io/Simple_proxy_panel/
- Maintainer's main page: https://4rsh14.github.io/

## What it does

- Multiplexes all proxy traffic through a single TCP port
- Supports VLESS, Trojan, VMess, Shadowsocks, WireGuard, Reality, and Telegram MTProto (Fake-TLS)
- Generates subscription links for v2rayNG, Hiddify, Clash Meta, Streisand, etc.
- Provides direct connection URIs with copy/QR
- Optional Cloudflare Argo tunnel integration
- Zero logs

## In this fork (4rsh14)

- **Telegram MTProto (Fake-TLS) engine** — `src/engines/mtproto.js` (MTG) alongside sing-box/xray
- **Cloudflare Workers serverless edge** — `worker/` edition (`npm run build:worker` / `deploy:worker`): VLESS over WebSocket, Base64/Clash Meta/Sing-box subscriptions, clean-IP routing
- **Dark-theme UI reskin (2026-12)** — 4rsh14 palette: `#0e1217` background, `#151a21` panels, `#303947` borders, cyan `#42ddf4` accent

## Quick start

```bash
npm install
npm run dev
```

Panel opens at `http://localhost:2705/mavis`

## Production build

The build script compiles all source files and frontend assets into a single standalone `index.js`:

```bash
npm run build
node index.js
```

## Docker

The Dockerfile exposes port `443` (`PORT=443` inside the container):

```bash
docker build -t mavis-panel .
docker run -p 443:443 mavis-panel
```

Or with docker-compose (host networking, `PORT=443`):

```bash
docker compose up -d
```

## Cloudflare Workers (Serverless Edge)

Deploy Mavis Panel directly to Cloudflare Workers with native VLESS over WebSocket, subscription generation (Base64, Clash Meta, Sing-box), and clean IP routing:

```bash
# 1. Setup credentials in .env
cp .env.example .env
# Set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID in .env

# 2. Bundle worker assets, then deploy to Cloudflare Workers
npm run build:worker
npm run deploy:worker
```


## Environment variables

Verified against `src/config.js` (server) and `.env.example` (Worker):

| Variable | Default | What it does |
|---|---|---|
| `PORT` (aliases: `SERVER_PORT`, `SB_PORT`) | `2705` | Ingress port |
| `PANEL_PATH` (alias: `SUB_PATH`) | `mavis` | Web panel URL path |
| `PANEL_TOKEN` | — | Auth token (optional) |
| `UUID` (alias: `SB_UUID`) | auto | Proxy user UUID |
| `DOMAIN` (alias: `SB_DOMAIN`) | — | Public domain |
| `FORCE_HOST` (alias: `CFIP`) | — | Override public hostname |
| `PUBLIC_BASE_URL` / `SUB_BASE_URL` / `SUB_BASE` | — | Override base URL used in subscription links |
| `NODE_PREFIX` | `Mavis • ` | Prefix for generated node names |
| `FORCE_HTTPS` | `false` | Force HTTPS in subscription URLs |
| `ENABLE_ARGO` | `false` | Enable Cloudflare Argo tunnel |
| `ARGO_AUTH` | — | Cloudflare Argo tunnel credentials |
| `ARGO_DOMAIN` | — | Argo tunnel domain |
| `ENABLE_MTPROTO` | `true` | Enable Telegram MTProto (Fake-TLS) engine (this fork) |
| `MTPROTO_SECRET` / `MTPROTO_SNI` | — / `www.google.com` | MTProto secret / SNI |
| `MAVIS_DATA_DIR` | `mavis-data/` | Runtime data directory (binaries, certs, state) |

Protocol switches are also available as `ENABLE_*` variables (e.g. `ENABLE_VLESS_WS`, `ENABLE_TROJAN_WS`, `ENABLE_SS`, `ENABLE_WIREGUARD`, `ENABLE_REALITY`, `ENABLE_VLESS_GRPC`, `ENABLE_HTTPUPGRADE`) — see `src/config.js` for the full list.

Cloudflare Worker deployment variables (see `.env.example`): `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, plus the Worker runtime's `UUID`, `PANEL_PATH`, `PANEL_TOKEN`, `NODE_PREFIX`, `PROXY_IP`, and `CLEAN_IPS`.

## Project structure

```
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
│   ├── xray.js          # Xray config generator
│   ├── mtproto.js       # Telegram MTProto (Fake-TLS) engine (this fork)
│   └── argo.js          # Cloudflare Argo controller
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
worker/                  # Cloudflare Workers edition (index.js + generated assets.js)
scripts/                 # bundle.js / bundle-worker.js / deploy-worker.js
docs/                    # Project site (GitHub Pages) + panel screenshot
```

## License

MIT

---

## Credits & Contributors

- **This fork:** maintained by [4rsh14](https://github.com/4rsh14) — dark-theme UI, Telegram MTProto proxy engine, Cloudflare Workers serverless edge
- **Upstream:** [ArashSeyfi/mavis-panel](https://github.com/ArashSeyfi/mavis-panel) by Arash Seyfi (original author & maintainer)
