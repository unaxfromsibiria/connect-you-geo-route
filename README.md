# connect-you-geo-route

## About

A simple network service with Geo IP that redirects TCP connections based on allowed cities. The service is written in `Rust` using [Tokio](https://docs.rs/tokio/latest/tokio/index.html) for connection handling. It allows you to specify a list of allowed cities and a target socket where all matching TCP connections will be forwarded. Connections from other locations can be redirected to an alternative socket.

The application is designed for efficient traffic throttling with filtering by IP addresses, subnets, and GeoIP data.

## CLI options

| Option | Description |
|--------|-------------|
| `--stat` | Print current statistics from the stats file as a table, then exit without starting the service |
| `--help` | Show help message with all available options and environment variables, then exit |

## Environment variables

Service code is `[a-zA-Z_-]+`. When omitted in a value, it applies to all services. Multiple entries are separated by `;`, values within an entry by `,`.

| Variable | Description | Default | Example |
|----------|-------------|---------|---------|
| `TCP_SOCKET_LISTEN` | Listen sockets per service (`code:ip:port`) | — | `web:0.0.0.0:8080;smb:0.0.0.0:445` |
| `TCP_SOCKET_TARGET` | Target socket for allowed connections | — | `web:10.1.1.10:8080;smb:10.1.1.20:9090` |
| `TCP_SOCKET_GUEST` | Guest socket for forbidden connections | — | `web:10.1.1.10:8000;smb:10.1.1.20:8000` |
| `IP_WHITE_LIST` | Semicolon-separated list of allowed IPs | — | `127.0.0.1;10.1.1.2` |
| `WHITE_SUBNETS` | Allowed subnets per service (`code:cidr`) | — | `web:10.10.1.0/24;10.10.0.0/16` |
| `BLACK_LIST_FILE` | Path to a file with blacklisted IPs/subnets (one per line); unset or empty disables the blacklist, whitelist has priority | disabled | `/etc/connect-you-geo/black.list` |
| `CITY_LIST` | Allowed cities per service (GeoIP, case-insensitive) | — | `web:London,Rome;smb:Beijing,Paris` |
| `BUFFER_SIZE` | Buffer size in bytes for traffic copy | `2048` | `4096` |
| `WORKERS` | Number of Tokio worker threads; 0 or unset = auto-detect CPU cores | auto | `4` |
| `STAT_SHOW_INTERVAL` | Interval in seconds between statistics dumps | `60` | `30` |
| `STAT_FILE` | Path to the stats file; empty or unset disables statistics | disabled | `/var/log/stats.txt` |
| `GEOIP_DB_PATH` | Path to GeoLite2-City.mmdb | `data/GeoLite2-City.mmdb` | `/opt/geoip/GeoLite2-City.mmdb` |
| `CHECK_IP` | Semicolon-separated IPs to look up at startup (debug) | — | `8.8.8.8;1.1.1.1` |

## Prerequisites

This service requires the MaxMind GeoLite2 City database file (`GeoLite2-City.mmdb`) to function correctly.

1. Download the `GeoLite2-City.mmdb` file (approx. 65MB) from [P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb).
2. Copy the downloaded file into the current directory where the service runs.

## Using

Edit the `docker-compose.yml` there is an example how to build and use the service.
