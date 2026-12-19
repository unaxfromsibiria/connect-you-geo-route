use std::process;

pub struct CliArgs {
    pub show_stat: bool,
}

const HELP_TEXT: &str = r#"connect-you-geo-route — TCP proxy with GeoIP-based routing.

Forwards incoming TCP connections to a target socket based on allowed cities,
subnets and IP whitelist. Connections from other locations are redirected to
a guest socket. Supports multiple named services in one process.

Usage: connect-you-geo-route [OPTIONS]

Options:
  --stat    Print current statistics (from file or memory) and exit
  --help    Show this help message and exit

Environment variables:
  TCP_SOCKET_LISTEN     Listen sockets per service, format: code:ip:port;code2:ip:port
                        Example: web:0.0.0.0:8080;smb:0.0.0.0:445
  TCP_SOCKET_TARGET     Target sockets for allowed connections, same format as above
                        Example: web:10.1.1.10:8080;smb:10.1.1.20:9090
  TCP_SOCKET_GUEST      Guest socket(s) for forbidden connections, same format
                        Example: web:10.1.1.10:8000;smb:10.1.1.20:8000
  IP_WHITE_LIST         Semicolon-separated list of allowed IPs
                        Example: 127.0.0.1;10.1.1.2
  WHITE_SUBNETS         Allowed subnets per service, format: code:cidr;code2:cidr
                        Example: web:10.10.1.0/24;10.10.0.0/16
  BLACK_LIST_FILE       Path to a file with blacklisted IPs/subnets, one per line; unset or empty disables the blacklist
                        Example: /etc/connect-you-geo/black.list
  CITY_LIST             Allowed cities per service (GeoIP), format: code:City1,City2;code2:City3,City4
                        Example: web:London,Rome;smb:Beijing,Paris
  BUFFER_SIZE           Buffer size in bytes for traffic copy (default: 2048)
  STAT_SHOW_INTERVAL    Interval in seconds between statistics dumps (default: 60)
  STAT_FILE             Path to the stats file; empty or unset disables statistics
                        Example: /var/log/stats.txt
  GEOIP_DB_PATH         Path to GeoLite2-City.mmdb (default: data/GeoLite2-City.mmdb)
  CHECK_IP              Semicolon-separated IPs to look up at startup for debugging
                        Example: 8.8.8.8;1.1.1.1
  WORKERS               Number of Tokio worker threads; 0 or unset = auto-detect CPU cores (default: auto)
                        Example: 4

Service code is [a-zA-Z_-]+. When omitted, the value applies to all services.
"#;

pub fn parse_args() -> Result<CliArgs, String> {
    let mut show_stat = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--help" => {
                println!("{}", HELP_TEXT);
                process::exit(0);
            }
            "--stat" => {
                show_stat = true;
            }
            other => return Err(format!("unknown argument: {}", other)),
        }
    }
    Ok(CliArgs { show_stat })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_help_text_contains_env_vars() {
        for var in [
            "TCP_SOCKET_LISTEN",
            "TCP_SOCKET_TARGET",
            "TCP_SOCKET_GUEST",
            "IP_WHITE_LIST",
            "WHITE_SUBNETS",
            "BLACK_LIST_FILE",
            "CITY_LIST",
            "BUFFER_SIZE",
            "STAT_SHOW_INTERVAL",
            "STAT_FILE",
            "GEOIP_DB_PATH",
            "CHECK_IP",
            "WORKERS",
        ] {
            assert!(HELP_TEXT.contains(var), "help text missing env var: {}", var);
        }
    }

    #[test]
    fn test_help_text_contains_cli_options() {
        assert!(HELP_TEXT.contains("--stat"));
        assert!(HELP_TEXT.contains("--help"));
    }
}
