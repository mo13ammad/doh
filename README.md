# DoH Worker 

This Cloudflare Worker proxies DNS-over-HTTPS requests to multiple providers and returns a blocked response if any
provider blocks the domain.

## Deploy on Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/mo13ammad/doh)

1. After Cloudflare creates your new repo, update `wrangler.toml` and `src/config.js` for your needs.
2. Optional: set `LOKI_USERNAME` and `LOKI_PASSWORD` secrets if you use Grafana Loki.
