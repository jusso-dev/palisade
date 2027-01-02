# palisade-console

The pure-Rust server-rendered web console frontend, HTML builders, i18n catalogues, branding theme engine, and embedded content-hashed static assets (`console.css`, `console.js`).

Mounted on the `palisade-server` Admin listener with strict zero-inline CSP headers and CSRF double-submit protection.

## Allowed dependencies

`palisade-proto` and `palisade-policy`. The rules are enforced by `cargo xtask check-deps`.

## Platform support

All platforms.

## Feature flags

None yet.

## Stability

Unstable and not published. Anything may change.
