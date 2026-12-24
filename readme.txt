=== Kintlora Card Testing Shield for WooCommerce ===
Contributors: kintlora
Tags: card testing, checkout, fraud, store api, bot protection
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 8.0
WC requires at least: 8.0
WC tested up to: 11.3
Stable tag: 0.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Stop WooCommerce card testing, Store API bots, and fake orders without CAPTCHAs. Cache-safe proof tokens, global failure circuit breaker, and alerts.

== Description ==

**Kintlora Card Testing Shield for WooCommerce** stops automated card testing, WooCommerce Store API bots, and fake orders **before WooCommerce creates an order or calls Stripe, PayPal, or WooPayments** — with zero CAPTCHAs for real shoppers, zero full-page cache conflicts, and zero external SaaS requirements.

= Built for live WooCommerce stores =

* **Stops direct Store API & Classic Checkout bots**: Protects `POST /wp-json/wc/store/v1/checkout`, `/wc/store/checkout`, `/wc/store/v1/batch` (checkout sub-requests only), and classic `?wc-ajax=checkout` submissions.
* **100% full-page cache & Express Checkout safe**: Never writes tokens or nonces into cacheable HTML. A tiny deferred script fetches an uncached `HttpOnly; SameSite=Lax` HMAC-SHA256 proof cookie so Apple Pay, Google Pay, Link, and PayPal Express buttons continue working seamlessly behind WP Rocket, LiteSpeed, or Cloudflare APO.
* **Global Failure Velocity Circuit Breaker**: Detects both single-IP bursts and distributed rotating residential-IP card-testing swarms by monitoring rolling failed-payment counts store-wide. Automatically activates Emergency Shield and alerts you before Stripe or PayPal flags your account.
* **Zero-risk Monitor Mode (Dry-Run)**: Switch between **Active Shield** (blocking bots) and **Monitor Only** (logging what would be blocked without rejecting any order) to verify compatibility on live stores.
* **Hygiene rules & Readiness Check**: Built-in disposable email domain blocking, classic checkout honeypot, custom domain blocklist, and a Readiness Check inspecting WooCommerce's native Rate Limit Checkout feature.
* **Privacy-first local audit log**: Stores only hashed IP digests and email domains locally with 30-day default retention and one-click free CSV export. Declares WooCommerce HPOS compatibility.

== Installation ==

1. Upload the `kintlora-card-testing-shield` folder to `/wp-content/plugins/` (or install from **Plugins → Add New**).
2. Activate the plugin (requires WooCommerce 8.0+).
3. Open **WooCommerce → Card Testing Shield** to review the **Checkout Security Readiness Check** and verify whether you want **Active Shield** or **Monitor Only** mode.
4. Optionally enable **Rate limit Checkout** under **WooCommerce → Settings → Advanced → Features** for an extra native WooCommerce layer.
5. Optionally enter a Slack/Discord HTTPS webhook URL or a Cloudflare Turnstile Secret Key (if your storefront passes Turnstile tokens) under **Rules & Alerts**.

== Frequently Asked Questions ==

= Does this plugin require a Kintlora account or paid subscription? =

No. Kintlora Card Testing Shield for WooCommerce runs 100% locally on your WordPress site with zero external API calls unless you optionally configure a webhook URL or a Cloudflare Turnstile Secret Key.

= Will it break Apple Pay, Google Pay, or full-page caching? =

No. No tokens or nonces are embedded in cached HTML. The proof cookie is fetched asynchronously from an uncached endpoint and sent automatically by the browser on same-origin checkout requests, including express wallet flows on product, cart, and checkout pages.

= Does it stop rotating residential-IP card-testing swarms? =

Yes. In addition to per-IP velocity limits and proof tokens with a minimum dwell time, the **Global Emergency Circuit Breaker** tracks store-wide payment failures inside a sliding window and automatically triggers Emergency Shield plus email/webhook alerts.

= How does Monitor Only mode work? =

In **Monitor Only** mode, Card Testing Shield logs every request that would have been blocked under `event_type = monitored` in **WooCommerce → Card Testing Shield → Attack Log** without rejecting any shopper checkout.

== External services ==

All external services are **optional** and **disabled by default**.

1. **Slack / Discord Webhook (Optional)**: Only used when you enter a public HTTPS webhook URL under **WooCommerce → Card Testing Shield → Rules & Alerts**. When Emergency Shield triggers during a payment-failure spike, WordPress sends a summary JSON payload (site name, failure count, shield duration, and admin log link — no customer PII or card data) to the webhook URL you configured.
2. **Cloudflare Turnstile (Optional)**: Only used when you enter a Turnstile Secret Key under **Rules & Alerts** and Emergency Shield is active (your storefront integration must supply the Turnstile response token via header or payload). WordPress validates challenge tokens via `https://challenges.cloudflare.com/turnstile/v0/siteverify` (sending secret, token, and resolved client IP).
   * Service: Cloudflare Turnstile (https://www.cloudflare.com/products/turnstile/)
   * Terms: https://www.cloudflare.com/website-terms/
   * Privacy: https://www.cloudflare.com/privacypolicy/

== Screenshots ==

1. WooCommerce -> Card Testing Shield overview with 30-day KPI strip (Blocked, Monitored, Failed Payments, Emergency Shield) and Checkout Security Readiness Check.
2. Shield & Circuit Breaker settings: Active Shield vs Monitor Only (Dry-Run) mode, Store API & Classic Checkout protection, minimum dwell time, per-IP velocity, and global Emergency Circuit Breaker.
3. Rules & Alerts settings: disposable email blocking, classic checkout honeypot, custom blocked domains, alert email, optional Slack/Discord HTTPS webhook, and optional Turnstile Secret Key.
4. Local privacy-first Attack Log with hashed IP digests, event reasons, free CSV export, and automatic retention cleanup.

== Changelog ==

= 0.1.0 =
* Initial release with Store API and classic checkout HMAC proof protection, minimum dwell enforcement, per-IP and global store-wide payment failure circuit breaker, Monitor Only mode, disposable email rules, honeypot, Checkout Security Readiness Check, local hashed event log, and free CSV export.
