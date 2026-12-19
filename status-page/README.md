# Tessera Status Page

A standalone, lightweight operational status dashboard for the Tessera platform.

Monitors:
- **Tessera REST API** — `https://api.tessera.finance`
- **Soroban Testnet RPC** — `https://soroban-testnet.stellar.org`
- **Tessera Documentation** — `https://tessera.finance`

## Features

- Real-time status probes every 60 seconds (auto-refresh)
- Per-service latency measurement
- 7-day, 30-day, and 90-day uptime percentage bars
- 90-day daily uptime history chart (color-coded: green/amber/red)
- Active incident banners
- Incident history log
- RSS/Atom incident feed at `/api/rss`
- Email & webhook subscription modal
- Fully dark-themed, accessible (WCAG 2.1 AA)

## Getting Started

```bash
cd status-page
npm install
cp .env.example .env.local   # fill in endpoint URLs
npm run dev                  # http://localhost:3001
```

## Environment Variables

Create a `.env.local` file:

```env
# Monitored endpoint URLs (defaults work for testnet)
TESSERA_API_URL=https://api.tessera.finance/health
SOROBAN_RPC_URL=https://soroban-testnet.stellar.org
TESSERA_DOCS_URL=https://tessera.finance

# Public base URL for RSS feed links
NEXT_PUBLIC_STATUS_URL=https://status.tessera.finance

# Multi-region probe quorum (see below)
STATUS_PROBE_INGEST_TOKEN=change-me
# STATUS_PROBE_REGIONS=us-east,eu-west,ap-southeast
# STATUS_PROBE_QUORUM=2
# STATUS_PROBE_CONFIRM_WINDOWS=2
# STATUS_PROBE_WINDOW_MS=300000
# STATUS_PROBE_STALE_MS=600000
# STATUS_PROBE_MAX_LEDGER_LAG=10
```

## Multi-region probe quorum

A single probe location can mistake its own ISP or egress problem for an
outage. To avoid false outage banners and alerts, the synthetic monitors in
`scripts/synthetic-monitor/` run in several regions (`us-east`, `eu-west`,
`ap-southeast`) and push their results to `POST /api/probes`, authenticated
with `Authorization: Bearer $STATUS_PROBE_INGEST_TOKEN`. Ingestion is off
(503) when the token is not set.

For each service the status page then applies these rules
(`src/lib/quorum.ts`):

- A service is `outage` only when **at least 2 of 3 regions** report `outage`
  in **2 consecutive probe windows**. Each region's latest report inside a
  window counts; a region that did not report does not count towards the
  outage.
- One failing region, or a quorum that has only held for one window, shows as
  `degraded`.
- Soroban RPC regions also report their latest ledger. A region more than
  `STATUS_PROBE_MAX_LEDGER_LAG` ledgers behind the cross-region median shows as
  `degraded`.
- Webhook subscribers (`WEBHOOK_SUBSCRIBERS`) receive one `status_changed`
  event when an outage is confirmed and one when it clears.
- Without fresh region telemetry the page falls back to its own probe, but
  never reports `outage` from it alone.

Each service card shows the latency and status reported by every region.

Tests: `npm test`.

## Build & Deploy

```bash
npm run build     # production build
npm start         # serve production build on :3001
```

### Deploy to Vercel

Import this subdirectory into Vercel:

- **Root Directory:** `status-page`
- **Framework Preset:** Next.js
- Set `NEXT_PUBLIC_STATUS_URL` to your deployed status page URL.

### Deploy to Docker

```bash
docker build -t tessera-status-page .
docker run -p 3001:3001 \
  -e TESSERA_API_URL=https://api.tessera.finance/health \
  -e SOROBAN_RPC_URL=https://soroban-testnet.stellar.org \
  tessera-status-page
```

## Architecture

```
status-page/
├── src/
│   ├── app/
│   │   ├── layout.tsx          Root layout (dark theme, RSS link)
│   │   ├── page.tsx            Main dashboard (client component, auto-refresh)
│   │   ├── globals.css         Tailwind base + custom animations
│   │   └── api/
│   │       ├── status/route.ts  Server-side probe endpoint (GET /api/status)
│   │       └── rss/route.ts     RSS 2.0 incident feed (GET /api/rss)
│   ├── components/
│   │   ├── StatusBadge.tsx     Status dot + overall banner
│   │   ├── UptimeGraph.tsx     90-day bar chart + uptime % pills
│   │   ├── IncidentBanner.tsx  Active incident alerts + history
│   │   └── SubscribeModal.tsx  Email/webhook subscription form
│   └── lib/
│       ├── monitor.ts          Probe logic, types, uptime calculation
│       └── notifications.ts   Webhook delivery, email formatting, RSS generation
├── package.json
├── tailwind.config.ts
└── next.config.mjs
```

## Integrating Notifications

### Webhooks

`POST /api/subscribe` (not yet implemented — stub in `SubscribeModal`) should
persist subscriber URLs and call `sendWebhookNotification` from `src/lib/notifications.ts`
when incidents are created or updated.

Webhook payload shape:

```json
{
  "event": "incident_created",
  "incident": { ... },
  "timestamp": "2026-09-28T00:00:00Z",
  "source": "tessera-status-page"
}
```

### Email

Pass a generated `EmailPayload` (from `generateEmailPayload()`) to your email provider
(SendGrid, AWS SES, Resend, etc.).

### RSS

Subscribe to the Atom-compatible RSS 2.0 feed at `/api/rss` in any feed reader.
Auto-discovered via `<link rel="alternate" ...>` in the page `<head>`.
