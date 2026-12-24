# Kintlora Card Testing Shield for WooCommerce

Stop WooCommerce card testing, Store API bots, and fake orders **before orders are created or payment gateways are called** — without forcing real shoppers through CAPTCHAs.

- **License:** GPLv2 or later
- **Requires:** WordPress 6.4+, PHP 8.0+, WooCommerce 8.0+ (HPOS compatible, tested up to WC 11.3)
- **External dependencies:** None (100% local-first by default; optional Slack/Discord webhook and optional Cloudflare Turnstile escalation)

## Key Features

1. **Store API & Classic Checkout Proof Layer (Cache & Express-Checkout Safe)**
   - Protects `POST /wp-json/wc/store/v1/checkout`, `/wc/store/checkout`, `/wc/store/v1/batch` (checkout sub-requests only), and classic `?wc-ajax=checkout`.
   - Zero tokens written into cacheable HTML; deferred JS fetches an uncached `HttpOnly; SameSite=Lax` HMAC-SHA256 cookie (`kcts_proof`), preserving full-page caching and Apple Pay / Google Pay / PayPal Express flows.
   - Configurable minimum dwell time (default `3s`) catches chained `curl /proof -> curl /checkout` scripts.
2. **Global Failure Velocity Circuit Breaker**
   - Tracks sliding-window payment failures per IP **and store-wide** (catching rotating residential-IP card-testing swarms).
   - Automatically triggers Emergency Shield and sends rate-limited email + optional HTTPS Slack/Discord webhook alerts.
3. **Hygiene & Readiness Check**
   - Built-in disposable email domain list + custom domain blocklist + accessible classic checkout honeypot.
   - **Checkout Security Readiness Check** card verifies WooCommerce's native `Rate limit Checkout` setting, operating mode, and alerts.
4. **Zero-Risk Monitor Mode & Local Attack Log**
   - Toggle between **Active Shield** and **Monitor Only (Dry-Run)** at any time.
   - Privacy-first local event log (`ip_hash` + email domain only) with retention cleanup and free CSV export.

## Tests

```bash
php -l kintlora-card-testing-shield.php includes/*.php admin/*.php uninstall.php
php tests/shield-regression.php
```
