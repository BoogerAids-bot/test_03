# Adaptive Firewall

Adaptive Firewall is an application-aware firewall platform project that is evolving from a prototype into a production-style architecture.

## Current Progress
The project has moved from a Python/CSV prototype to a Rust + PostgreSQL backend foundation.

### Completed so far
- Designed the large-scale adaptive firewall architecture
- Created PostgreSQL database `firewall`
- Added `policies` and `events` tables
- Inserted initial security policies
- Built a Rust backend service called `policy-service`
- Added API endpoints:
  - `GET /` health check
  - `POST /evaluate` evaluate an app event
  - `GET /events` fetch recent stored events
- Connected Rust backend to PostgreSQL using `sqlx`

## Current Stack
- Rust
- Axum
- PostgreSQL
- SQLx

## Folder Structure
```text
adaptive-firewall/
├── database/
│   └── init.sql
├── docs/
│   └── progress.md
└── services/
    └── policy-service/
        ├── Cargo.toml
        └── src/
            └── main.rs