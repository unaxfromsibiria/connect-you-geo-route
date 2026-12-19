use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::runtime::Builder;
use std::sync::Arc;
use tokio::sync::Mutex;
use std::collections::HashMap;
use maxminddb::{geoip2, Reader};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::copy_bidirectional_with_sizes;
use log::{info, warn, error, debug};

mod cli;
mod settings;
mod stat;
use settings::{create_settings, DataValidator, Settings};

// Metric key for a forbidden connection: lowercase GeoIP city name, or the IP itself when no city is found.
fn get_forbidden_metric_key(db: &Reader<Vec<u8>>, ip: &str) -> String {
    let Ok(ip_addr) = ip.parse::<IpAddr>() else { return ip.to_string() };
    match db.lookup(ip_addr) {
        Ok(result) => match result.decode::<geoip2::City>() {
            Ok(Some(city)) => city.city.names.english.map(|n| n.to_lowercase()).unwrap_or_else(|| ip.to_string()),
            _ => ip.to_string(),
        },
        Err(_) => ip.to_string(),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let cli_args = match cli::parse_args() {
        Ok(args) => args,
        Err(e) => return Err(e.into()),
    };
    let settings = create_settings();

    if cli_args.show_stat {
        if settings.stat_file.is_empty() {
            println!("Statistics are not configured (STAT_FILE is empty)");
        } else {
            stat::show_stat_table(&settings.stat_file);
        }
        return Ok(());
    }

    // Workers optional: 0/unset means tokio auto-detects CPU cores, otherwise the explicit count applies.
    let mut builder = Builder::new_multi_thread();
    builder.enable_all();
    if settings.workers > 0 {
        builder.worker_threads(settings.workers);
        info!("Tokio worker threads: {}", settings.workers);
    } else {
        info!("Tokio worker threads: default (auto-detected CPU cores)");
    }
    let rt = builder.build().expect("Failed to build Tokio runtime");

    rt.block_on(run(&settings))
}

async fn run(settings: &Settings) -> Result<(), Box<dyn std::error::Error>> {

    let ip_cache: Arc<Mutex<HashMap<String, bool>>> = Arc::new(Mutex::new(HashMap::new()));
    let reader = Reader::open_readfile(&settings.file_path_mmdb)?;
    if settings.check_ip_list.len() > 0 {
        for ip_a in &settings.check_ip_list {
            let ip_ad: IpAddr = ip_a.parse()?;
            let result = reader.lookup(ip_ad)?;
            if let Some(city) = result.decode::<geoip2::City>()? {
                info!("Ip {} country: {} city: {}", ip_a, city.country.iso_code.unwrap_or("N/A"), city.city.names.english.unwrap_or("N/A"));
            }
        }
    }
    let reader_arc = Arc::new(Mutex::new(reader));

    if settings.services.is_empty() {
        return Err("No services configured".into());
    }

    // validate that every service with a listen socket also has a target socket
    for (code, config) in &settings.services {
        if config.listen_socket.is_some() && config.target_socket.is_none() {
            return Err(format!(
                "Service '{}' has a listen socket but no target socket configured", code
            ).into());
        }
    }

    // spawn a separate accept-loop per service that has a listen socket
    let mut handles = Vec::new();
    for (service_code_ref, service_config) in &settings.services {
        let Some((listen_ip, listen_port)) = &service_config.listen_socket else {
            warn!("Service '{}' has no listen socket, skipping", service_code_ref);
            continue;
        };
        let listener = match TcpListener::bind(format!("{}:{}", listen_ip, listen_port)).await {
            Ok(listener) => listener,
            Err(e) => {
                error!("Service '{}' failed to bind {}: {}: {}", service_code_ref, listen_ip, listen_port, e);
                continue;
            }
        };
        info!("Service '{}' listening on {}:{}", service_code_ref, listen_ip, listen_port);

        let service_code = service_code_ref.clone();
        let local_settings = settings.clone();
        let ip_cache_clone = Arc::clone(&ip_cache);
        let reader_arc_clone = Arc::clone(&reader_arc);
        let target_socket = service_config.target_socket.clone();
        let guest_socket = service_config.guest_socket.clone();

        handles.push(tokio::spawn(async move {
            while let Ok((mut inbound, addr)) = listener.accept().await {
                let ip = addr.ip().to_string();
                let is_allow_ip = {
                    let cached = {
                        let guard = ip_cache_clone.lock().await;
                        guard.get(&ip).copied()
                    };
                    match cached {
                        Some(value) => {
                            info!("Ip {} from a cache", ip);
                            value
                        }
                        None => {
                            let mut allowed = local_settings.is_allowed(&ip) || local_settings.in_subnet(&ip, &service_code);
                            if !allowed {
                                let reader_guard = reader_arc_clone.lock().await;
                                allowed = local_settings.is_city_allowed(&ip, &reader_guard, &service_code);
                            }
                            let mut guard = ip_cache_clone.lock().await;
                            guard.insert(ip.clone(), allowed);
                            drop(guard);
                            allowed
                        }
                    }
                };
                if is_allow_ip {
                    info!("connection from {} to service '{}' allowed", ip, service_code);
                    stat::add_connection(&service_code).await;
                } else if local_settings.in_black_list(&ip) {
                    // whitelist has priority: only non-allowed connections reach this check
                    warn!("connection from {} to service '{}' blacklisted, dropping", ip, service_code);
                    continue;
                } else {
                    warn!("connection from {} to service '{}' forbidden", ip, service_code);
                    let key = {
                        let reader_guard = reader_arc_clone.lock().await;
                        get_forbidden_metric_key(&reader_guard, &ip)
                    };
                    stat::update_metric(&format!("forbidden:{}", key), 1, true).await;
                }
                let target_socket_config = if is_allow_ip {
                    target_socket.clone()
                } else {
                    guest_socket.clone()
                };
                let Some((target_ip, target_port)) = target_socket_config else {
                    error!("Service '{}' target socket configuration is missing", service_code);
                    continue;
                };
                let server_addr = format!("{}:{}", target_ip, target_port);
                let mut outbound = match TcpStream::connect(server_addr.as_str()).await {
                    Ok(stream) => stream,
                    Err(e) => {
                        error!("Service '{}' failed to connect to {}: {}", service_code, server_addr, e);
                        continue;
                    }
                };
                let b_s = local_settings.buffer_size;
                let conn_service = service_code.clone();
                tokio::spawn(async move {
                    let result = copy_bidirectional_with_sizes(
                        &mut inbound, &mut outbound, b_s, b_s
                    ).await;
                    match result {
                        Ok((to_server, from_server)) => {
                            debug!("Bytes sent from {}: {}, received: {}", ip, to_server, from_server);
                            stat::update_traffic_stats(&ip, to_server as usize, from_server as usize, 0).await;
                        }
                        Err(e) => {
                            error!("Error during bidirectional copy: {}", e);
                        }
                    }
                    stat::lost_connection(&conn_service).await;
                });
            }
        }));
    }

    if handles.is_empty() {
        return Err("No service has a listen socket".into());
    }

    if settings.stat_file.is_empty() {
        info!("Statistics disabled (STAT_FILE is empty)");
    } else {
        let stat_file = settings.stat_file.clone();
        let stat_delay = settings.stat_delay;
        tokio::spawn(async move {
            stat::periodic_dump(&stat_file, Duration::from_secs(stat_delay as u64)).await;
        });
    }

    for handle in handles {
        if let Err(e) = handle.await {
            error!("Service accept loop failed: {}", e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_forbidden_metric_key_fallback_to_ip() {
        let db = match Reader::open_readfile("data/GeoLite2-City.mmdb") {
            Ok(r) => r,
            Err(_) => return, // skip when the GeoIP DB is not present
        };
        // a private IP has no city in the DB -> key falls back to the ip itself
        assert_eq!(get_forbidden_metric_key(&db, "192.168.1.1"), "192.168.1.1");
    }

    #[test]
    fn test_forbidden_metric_key_city() {
        let db = match Reader::open_readfile("data/GeoLite2-City.mmdb") {
            Ok(r) => r,
            Err(_) => return, // skip when the GeoIP DB is not present
        };
        // for every candidate that resolves to a city, the key must be its lowercase name (not the ip)
        let candidates = ["52.94.236.248", "149.154.167.99", "203.116.5.1", "81.2.69.147"];
        for ip in candidates {
            let Ok(ip_addr) = ip.parse::<IpAddr>() else { continue };
            let Ok(result) = db.lookup(ip_addr) else { continue };
            let Ok(Some(city)) = result.decode::<geoip2::City>() else { continue };
            if let Some(name) = city.city.names.english {
                assert_eq!(get_forbidden_metric_key(&db, ip), name.to_lowercase());
            }
        }
    }
}
