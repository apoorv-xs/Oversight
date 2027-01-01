# Third-Party Notices

This project incorporates or supports the following third-party datasets and open-source software:

## DB-IP City Lite
- Source: https://db-ip.com/db/download/ip-to-city-lite
- License: Creative Commons Attribution 4.0 International (CC BY 4.0)
- Note: The optional `assets/dbip-city-lite.mmdb` database is read locally at runtime via memory-mapping (`maxminddb`). When absent, the application falls back to its built-in static coordinate table.

## Natural Earth / world-atlas
- Source: https://github.com/topojson/world-atlas (derived from Natural Earth)
- License: Public Domain (CC0 / Natural Earth Terms of Use)
- Note: `world-atlas/countries-110m.json` is statically bundled via Vite and decoded offline with `topojson-client`.

## Key Rust & Web Dependencies
- `tauri` (MIT / Apache-2.0)
- `arc-swap` (MIT / Apache-2.0)
- `etherparse` (MIT / Apache-2.0)
- `wasm-bindgen` (MIT / Apache-2.0)
- `three` & `globe.gl` (MIT)
