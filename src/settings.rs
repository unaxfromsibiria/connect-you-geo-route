use std::env;
use std::fs;
use log::{info, warn};
use maxminddb::{geoip2, Reader};
use std::net::IpAddr;
use ipnetwork::{Ipv4Network, IpNetwork};
use std::collections::HashMap;
use regex::Regex;
use std::sync::LazyLock;

// env variables
const ENV_SOCKET_LISTEN: &str = "TCP_SOCKET_LISTEN";  // value eg: web:0.0.0.0:8080;smb:0.0.0.0:445
const ENV_TARGET_SOCKET: &str = "TCP_SOCKET_TARGET";  // value eg: web:10.1.1.10:8080;smb:10.1.1.20:9090
const ENV_GUEST_SOCKET: &str = "TCP_SOCKET_GUEST";  // value eg: web:10.1.1.10:8000;smb:10.1.1.20:8000
const ENV_WHITE_LIST: &str = "IP_WHITE_LIST"; // value eg: 127.0.0.1;10.1.1.2
const ENV_BUFFER_SIZE: &str = "BUFFER_SIZE";
const ENV_STAT_SHOW_INTERVAL: &str = "STAT_SHOW_INTERVAL";
const ENV_GEOIP_DB: &str = "GEOIP_DB_PATH";
const ENV_CITY_LIST: &str = "CITY_LIST";  // value eg: web:London,Rome;smb:Beijing,Paris
const ENV_CHECK_IP: &str = "CHECK_IP";
const ENV_SUBNETS: &str = "WHITE_SUBNETS"; // value eg: web:10.10.1.0/24;10.10.0.0/16
const ENV_BLACK_LIST_FILE: &str = "BLACK_LIST_FILE"; // path to a file with blacklisted IPs/subnets, one per line (unset/empty = no blacklist)
const ENV_STAT_FILE: &str = "STAT_FILE"; // value eg: /var/log/stats.txt (empty/unset disables statistics)
const ENV_WORKERS: &str = "WORKERS"; // value eg: 4 (0 or unset = auto-detect CPU cores)

// matches an optional service code prefix at the start of a segment, e.g. "web:" in "web:London"
static SERVICE_CODE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([a-zA-Z_-]+):(.*)$").unwrap());

#[derive(Clone)]
pub struct ServiceConfig {
    pub listen_socket: Option<(String, u16)>,
    pub target_socket: Option<(String, u16)>,
    pub guest_socket: Option<(String, u16)>,
}

#[derive(Clone)]
pub struct Settings {
    pub ip_addresses: Vec<String>,
    pub cities: HashMap<String, Vec<String>>,
    pub services: HashMap<String, ServiceConfig>,
    pub buffer_size: usize,
    pub stat_delay: usize,
    pub stat_file: String,
    pub workers: usize,
    pub file_path_mmdb: String,
    pub check_ip_list: Vec<String>,
    pub subnets: HashMap<String, Vec<IpNetwork>>,
    pub black_list: Vec<IpNetwork>,
}

pub trait DataValidator {
    fn is_allowed(&self, ip: &str) -> bool;
    fn is_city_allowed(&self, ip: &str, db: &Reader<Vec<u8>>, service_code: &str) -> bool;
    fn in_subnet(&self, ip: &str, service_code: &str) -> bool;
    fn in_black_list(&self, ip: &str) -> bool;
}

impl DataValidator for Settings {
    fn is_allowed(&self, ip: &str) -> bool {
        self.ip_addresses.contains(&ip.to_string())
    }

    fn is_city_allowed(&self, ip: &str, db: &Reader<Vec<u8>>, service_code: &str) -> bool {
        let ip_addr = match ip.parse::<IpAddr>() {
            Ok(addr) => addr,
            Err(_) => return false,
        };

        match db.lookup(ip_addr) {
            Ok(lookup_result) => {
                match lookup_result.decode::<geoip2::City>() {
                    Ok(city) => {
                        let city_info = match city {
                            Some(city_data) => city_data,
                            None => {
                                info!("No city for ip {}", ip);
                                return false
                            },
                        };
                        let name = city_info.city.names.english;
                        let name = match name {
                            Some(name_str) => name_str.to_lowercase(),
                            None => return false,
                        };
                        info!("City: {} with ip {}", name, ip);
                        // service-specific list first, then the global one (key "")
                        self.cities.get(service_code).map(|v| v.contains(&name)).unwrap_or(false)
                            || self.cities.get("").map(|v| v.contains(&name)).unwrap_or(false)
                    },
                    Err(_) => false
                }
            },
            Err(_) => false,
        }
    }

    fn in_subnet(&self, ip: &str, service_code: &str) -> bool {
        let ip_addr = match ip.parse::<IpAddr>() {
            Ok(addr) => addr,
            Err(_) => return false,
        };
        let in_list = |list: &[IpNetwork]| list.iter().any(|subnet| subnet.contains(ip_addr));
        // service-specific subnets first, then the global ones (key "")
        if let Some(list) = self.subnets.get(service_code) {
            if in_list(list) { return true; }
        }
        if let Some(list) = self.subnets.get("") {
            if in_list(list) { return true; }
        }
        false
    }

    fn in_black_list(&self, ip: &str) -> bool {
        let ip_addr = match ip.parse::<IpAddr>() {
            Ok(addr) => addr,
            Err(_) => return false,
        };
        self.black_list.iter().any(|net| net.contains(ip_addr))
    }
}

fn _validate_port(val: u32) -> bool {
    val > 0 && val <= 65535
}

fn _validate_socket(val: &str) -> Option<(String, u16)> {
    let parts: Vec<&str> = val.split(':').collect();
    if parts.len() != 2 {
        return None;
    }
    let ip = parts[0].to_string();
    let port = match parts[1].parse::<u32>() {
        Ok(port) => port,
        Err(_) => return None,
    };
    if ip.parse::<Ipv4Network>().is_err() || !_validate_port(port) {
        return None;
    }
    Some((ip, port as u16))
}

fn _validate_uint_size(val: &str) -> Option<usize> {
    val.parse::<usize>().ok()
}

// load blacklisted IPs/subnets from a file, one entry per line; missing/empty file gives an empty list
fn _load_black_list(path: &str) -> Vec<IpNetwork> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) => {
            warn!("Cannot read black list file '{}': {}", path, e);
            return Vec::new();
        }
    };
    content.lines().filter_map(|line| {
        let line = line.trim();
        if line.is_empty() {
            return None;
        }
        match line.parse::<IpNetwork>() {
            Ok(network) => Some(network),
            Err(e) => {
                warn!("Invalid black list entry '{}': {}", line, e);
                None
            }
        }
    }).collect()
}

// parse "code:v1,v2;code2:v3" into a map of service code ("" = all services) to values
fn _parse_service_list(val: &str) -> HashMap<String, Vec<String>> {
    let mut result: HashMap<String, Vec<String>> = HashMap::new();
    for segment in val.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let (code, values_str) = match SERVICE_CODE_RE.captures(segment) {
            Some(caps) => (caps[1].to_string(), caps[2].trim().to_string()),
            None => (String::new(), segment.to_string()),
        };
        let values: Vec<String> = values_str.split(',').map(
            |s| s.trim().to_string()
        ).filter(|s| !s.is_empty()).collect();
        result.entry(code).or_default().extend(values);
    }
    result
}

// parse "code:ip:port;code2:ip2:port2" into a map of service code ("" = all) to socket
fn _parse_service_sockets(val: &str) -> HashMap<String, (String, u16)> {
    let mut result: HashMap<String, (String, u16)> = HashMap::new();
    for segment in val.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let (code, socket_str) = match SERVICE_CODE_RE.captures(segment) {
            Some(caps) => (caps[1].to_string(), caps[2].trim().to_string()),
            None => (String::new(), segment.to_string()),
        };
        match _validate_socket(&socket_str) {
            Some(sock) => { result.insert(code, sock); }
            None => warn!("Invalid socket '{}' for service '{}'", socket_str, code),
        }
    }
    result
}

pub fn create_settings() -> Settings {
    let ip_list = match env::var(ENV_WHITE_LIST) {
        Ok(val) => val,
        Err(e) => {
            warn!("Error getting {}: {}", ENV_WHITE_LIST, e);
            "".to_string()
        },
    };
    let ip_addresses: Vec<String> = ip_list.split(';').map(
        |s| s.trim().to_string()
    ).filter(|s| !s.is_empty() && s.parse::<Ipv4Network>().is_ok()).collect();
    info!("Allow from: {:?}", ip_addresses);

    // merge listen/target/guest sockets by service code into per-service configs
    let listen_map = _parse_service_sockets(&env::var(ENV_SOCKET_LISTEN).unwrap_or_default());
    let target_map = _parse_service_sockets(&env::var(ENV_TARGET_SOCKET).unwrap_or_default());
    let guest_map = _parse_service_sockets(&env::var(ENV_GUEST_SOCKET).unwrap_or_default());

    let mut services: HashMap<String, ServiceConfig> = HashMap::new();
    for code in listen_map.keys().chain(target_map.keys()).chain(guest_map.keys()) {
        if services.contains_key(code) {
            continue;
        }
        info!(
            "Service '{}': listen {:?} target {:?} guest {:?}",
            code,
            listen_map.get(code),
            target_map.get(code),
            guest_map.get(code),
        );
        let config = ServiceConfig {
            listen_socket: listen_map.get(code).cloned(),
            target_socket: target_map.get(code).cloned(),
            guest_socket: guest_map.get(code).cloned(),
        };
        services.insert(code.clone(), config);
    }

    let buffer_size = match env::var(ENV_BUFFER_SIZE) {
        Ok(val) => _validate_uint_size(&val).unwrap_or(2048),
        Err(_) => 2048,
    };
    info!("Buffer size: {}", buffer_size);

    let stat_delay = match env::var(ENV_STAT_SHOW_INTERVAL) {
        Ok(val) => _validate_uint_size(&val).unwrap_or(60),
        Err(_) => 60,
    };

    let stat_file = env::var(ENV_STAT_FILE).unwrap_or_default();
    info!("Stat file: {}", stat_file);

    let workers = match env::var(ENV_WORKERS) {
        Ok(val) => _validate_uint_size(&val).unwrap_or(0),
        Err(_) => 0,
    };
    info!("Workers: {}", workers);

    let file_path_mmdb = match env::var(ENV_GEOIP_DB) {
        Ok(val) => val,
        Err(_) => {
            warn!("Using default value for {}: data/GeoLite2-City.mmdb", ENV_GEOIP_DB);
            "data/GeoLite2-City.mmdb".to_string()
        },
    };

    // cities per service code ("" = all), values lowercased
    let mut cities: HashMap<String, Vec<String>> = HashMap::new();
    for (code, names) in _parse_service_list(&env::var(ENV_CITY_LIST).unwrap_or_default()) {
        cities.insert(code, names.iter().map(|s| s.to_lowercase()).collect());
    }

    let ip_list = match env::var(ENV_CHECK_IP) {
        Ok(val) => val,
        Err(_) => "".to_string(),
    };
    let check_ip_list: Vec<String> = ip_list.split(';').map(
        |s| s.trim().to_string()
    ).filter(|s| !s.is_empty() && s.parse::<Ipv4Network>().is_ok()).collect();

    // subnets per service code ("" = all)
    let mut subnets: HashMap<String, Vec<IpNetwork>> = HashMap::new();
    for (code, values) in _parse_service_list(&env::var(ENV_SUBNETS).unwrap_or_default()) {
        let parsed: Vec<IpNetwork> = values.iter().filter_map(|s| {
            match s.parse::<IpNetwork>() {
                Ok(network) => Some(network),
                Err(e) => {
                    warn!("Invalid subnet '{}': {}", s, e);
                    None
                }
            }
        }).collect();
        subnets.insert(code, parsed);
    }

    // blacklisted IPs/subnets from a file (unset/empty path = no blacklist)
    let black_list = match env::var(ENV_BLACK_LIST_FILE) {
        Ok(path) if !path.trim().is_empty() => _load_black_list(&path),
        _ => Vec::new(),
    };
    info!("Black list entries: {}", black_list.len());

    Settings {
        cities,
        ip_addresses,
        services,
        buffer_size,
        stat_delay,
        stat_file,
        workers,
        file_path_mmdb,
        check_ip_list,
        subnets,
        black_list,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_port_valid() {
        assert!(_validate_port(80));
        assert!(_validate_port(443));
        assert!(_validate_port(65535));
    }

    #[test]
    fn test_validate_port_invalid() {
        assert!(!_validate_port(0));
        assert!(!_validate_port(65536));
    }

    #[test]
    fn test_validate_socket_valid() {
        let result = _validate_socket("127.0.0.1:80");
        assert!(result.is_some());
        assert_eq!(result.unwrap(), ("127.0.0.1".to_string(), 80));
    }

    #[test]
    fn test_validate_socket_invalid() {
        assert!(_validate_socket("invalid").is_none());
        assert!(_validate_socket("127.0.0.1:abc").is_none());
        assert!(_validate_socket("127.0.0.1:99999").is_none()); // Port too high
        assert!(_validate_socket("256.1.1.1:80").is_none());    // Invalid ip octet
    }

    #[test]
    fn test_parse_service_list_with_codes() {
        let result = _parse_service_list("web:London,Rome;smb:Beijing");
        assert_eq!(result.get("web"), Some(&vec!["London".to_string(), "Rome".to_string()]));
        assert_eq!(result.get("smb"), Some(&vec!["Beijing".to_string()]));
    }

    #[test]
    fn test_parse_service_list_global() {
        let result = _parse_service_list("London;Rome,Beijing");
        assert_eq!(result.get(""), Some(&vec!["London".to_string(), "Rome".to_string(), "Beijing".to_string()]));
    }

    #[test]
    fn test_parse_service_list_mixed() {
        let result = _parse_service_list("web:London;Rome;smb:Paris");
        assert_eq!(result.get("web"), Some(&vec!["London".to_string()]));
        assert_eq!(result.get(""), Some(&vec!["Rome".to_string()]));
        assert_eq!(result.get("smb"), Some(&vec!["Paris".to_string()]));
    }

    #[test]
    fn test_parse_service_list_empty_segments() {
        let result = _parse_service_list("web:London;;;");
        assert_eq!(result.len(), 1);
        assert_eq!(result.get("web"), Some(&vec!["London".to_string()]));
    }

    #[test]
    fn test_parse_service_sockets_with_codes() {
        let result = _parse_service_sockets("web:0.0.0.0:8080;smb:0.0.0.0:445");
        assert_eq!(result.get("web"), Some(&("0.0.0.0".to_string(), 8080)));
        assert_eq!(result.get("smb"), Some(&("0.0.0.0".to_string(), 445)));
    }

    #[test]
    fn test_parse_service_sockets_global() {
        let result = _parse_service_sockets("10.1.1.10:8080");
        assert_eq!(result.get(""), Some(&("10.1.1.10".to_string(), 8080)));
    }

    #[test]
    fn test_parse_service_sockets_mixed_and_invalid() {
        let result = _parse_service_sockets("web:0.0.0.0:8080;bad_socket;smb:10.2.3.4:90");
        assert_eq!(result.get("web"), Some(&("0.0.0.0".to_string(), 8080)));
        assert_eq!(result.get("smb"), Some(&("10.2.3.4".to_string(), 90)));
        assert!(!result.contains_key("bad_socket"));
    }

    #[test]
    fn test_settings_is_allowed() {
        let settings = Settings {
            ip_addresses: vec!["127.0.0.1".to_string(), "192.168.1.5".to_string()],
            cities: HashMap::new(),
            services: HashMap::new(),
            buffer_size: 1024,
            stat_delay: 60,
            stat_file: String::new(),
            workers: 0,
            file_path_mmdb: "".to_string(),
            check_ip_list: vec![],
            subnets: HashMap::new(),
            black_list: vec![],
        };

        assert!(settings.is_allowed("127.0.0.1"));
        assert!(settings.is_allowed("192.168.1.5"));
        assert!(!settings.is_allowed("10.0.0.1"));
    }

    #[test]
    fn test_settings_in_subnet() {
        let mut subnets: HashMap<String, Vec<IpNetwork>> = HashMap::new();
        subnets.insert(
            "".to_string(),
            vec!["192.168.1.0/24".parse().unwrap(), "10.0.0.0/8".parse().unwrap()],
        );

        let settings = Settings {
            ip_addresses: vec![],
            cities: HashMap::new(),
            services: HashMap::new(),
            buffer_size: 1024,
            stat_delay: 60,
            stat_file: String::new(),
            workers: 0,
            file_path_mmdb: "".to_string(),
            check_ip_list: vec![],
            subnets,
            black_list: vec![],
        };

        // global list applies to any service code
        assert!(settings.in_subnet("192.168.1.1", "web"));
        assert!(settings.in_subnet("192.168.1.254", ""));
        assert!(!settings.in_subnet("192.168.2.1", "web")); // Outside /24

        assert!(settings.in_subnet("10.255.255.255", "smb"));
        assert!(!settings.in_subnet("172.16.0.1", "web")); // Not in 10.x or 192.168.1.x
    }

    #[test]
    fn test_settings_in_subnet_service_specific() {
        let mut subnets: HashMap<String, Vec<IpNetwork>> = HashMap::new();
        subnets.insert("web".to_string(), vec!["172.16.0.0/16".parse().unwrap()]);
        subnets.insert("smb".to_string(), vec!["192.168.5.0/24".parse().unwrap()]);

        let settings = Settings {
            ip_addresses: vec![],
            cities: HashMap::new(),
            services: HashMap::new(),
            buffer_size: 1024,
            stat_delay: 60,
            stat_file: String::new(),
            workers: 0,
            file_path_mmdb: "".to_string(),
            check_ip_list: vec![],
            subnets,
            black_list: vec![],
        };

        // each service only matches its own subnet list
        assert!(settings.in_subnet("172.16.1.1", "web"));
        assert!(!settings.in_subnet("172.16.1.1", "smb"));
        assert!(settings.in_subnet("192.168.5.10", "smb"));
        assert!(!settings.in_subnet("192.168.5.10", "web"));
    }

    #[test]
    fn test_settings_is_city_allowed() {

        let db = match Reader::open_readfile("data/GeoLite2-City.mmdb") {
            Ok(r) => r,
            Err(_) => {
                warn!("Skipping city test due to missing DB");
                return; 
            }
        };

        let mut cities: HashMap<String, Vec<String>> = HashMap::new();
        cities.insert("web".to_string(), vec!["london".to_string()]);
        cities.insert("smb".to_string(), vec!["rome".to_string()]);

        let settings = Settings {
            ip_addresses: vec![],
            cities,
            services: HashMap::new(),
            buffer_size: 1024,
            stat_delay: 60,
            stat_file: String::new(),
            workers: 0,
            file_path_mmdb: "".to_string(),
            check_ip_list: vec![],
            subnets: HashMap::new(),
            black_list: vec![],
        };

        // 8.8.8.8 resolves to a city not in any list -> forbidden for every service
        assert!(!settings.is_city_allowed("8.8.8.8", &db, "web"));
        assert!(!settings.is_city_allowed("8.8.8.8", &db, "smb"));
    }

    #[test]
    fn test_settings_is_city_allowed_global() {
        let db = match Reader::open_readfile("data/GeoLite2-City.mmdb") {
            Ok(r) => r,
            Err(_) => {
                warn!("Skipping city test due to missing DB");
                return; 
            }
        };

        // global list (key "") applies to any service code
        let mut cities: HashMap<String, Vec<String>> = HashMap::new();
        cities.insert("".to_string(), vec!["london".to_string()]);

        let settings = Settings {
            ip_addresses: vec![],
            cities,
            services: HashMap::new(),
            buffer_size: 1024,
            stat_delay: 60,
            stat_file: String::new(),
            workers: 0,
            file_path_mmdb: "".to_string(),
            check_ip_list: vec![],
            subnets: HashMap::new(),
            black_list: vec![],
        };

        assert!(!settings.is_city_allowed("8.8.8.8", &db, "web"));
    }

    #[test]
    fn test_settings_in_black_list() {
        let settings = Settings {
            ip_addresses: vec![],
            cities: HashMap::new(),
            services: HashMap::new(),
            buffer_size: 1024,
            stat_delay: 60,
            stat_file: String::new(),
            workers: 0,
            file_path_mmdb: "".to_string(),
            check_ip_list: vec![],
            subnets: HashMap::new(),
            black_list: vec![
                "10.0.0.0/8".parse().unwrap(),
                "192.168.1.50".parse().unwrap(),
            ],
        };

        assert!(settings.in_black_list("10.1.2.3"));       // inside the subnet
        assert!(settings.in_black_list("192.168.1.50"));   // exact address
        assert!(!settings.in_black_list("192.168.1.51"));  // outside
        assert!(!settings.in_black_list("not-an-ip"));     // invalid input
    }

    #[test]
    fn test_load_black_list_missing_file() {
        assert!(_load_black_list("/nonexistent/path/black.list").is_empty());
    }
}
