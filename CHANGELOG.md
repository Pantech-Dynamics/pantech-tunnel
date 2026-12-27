# Changelog

## Unreleased

- `pantech-tunnel`: `login` (one-time code, credential or API key), `http`, `list`, `whoami`, `logout`, and `service install|uninstall|status` for systemd, launchd and Windows.
- `pantech-tunnel-edge`: TLS-only client port, HTTPS front with certificates from the Pantech API, per-tunnel and per-visitor rate limits, the browser warning page, usage reports, health and metrics.
- `pantech-tunnel-edge`: requests to the Pantech API use signature version 2 (`v=2`), which also covers the query string; version 1 is no longer sent or accepted.
