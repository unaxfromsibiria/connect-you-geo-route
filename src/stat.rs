use log::{error, info};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::time::sleep;

struct Stat {
    // { key: (incoming_bytes, outgoing_bytes) }
    traffic: HashMap<String, (usize, usize)>,
    // { service_name: (total_connections, lost_connections) }
    connections: HashMap<String, (usize, usize)>,
    // { service_name: count }
    errors: HashMap<String, usize>,
    metrics: HashMap<String, usize>,
}

impl Stat {
    fn new() -> Self {
        Self {
            traffic: HashMap::new(),
            connections: HashMap::new(),
            errors: HashMap::new(),
            metrics: HashMap::new(),
        }
    }

    fn format_stats(&self) -> String {
        let mut output = String::from("traffic:\n");
        for (key, (in_value, out_value)) in &self.traffic {
            let print_value = |value: usize| -> (f64, &'static str) {
                let v = value as f64;
                if v >= 1024.0 * 1024.0 * 1024.0 * 1024.0 {
                    let tb = v / (1024.0 * 1024.0 * 1024.0 * 1024.0) * 10.0;
                    (tb.round() / 10.0, "tb")
                } else if v >= 1024.0 * 1024.0 * 1024.0 {
                    let gb = v / (1024.0 * 1024.0 * 1024.0) * 10.0;
                    (gb.round() / 10.0, "gb")
                } else if v >= 1024.0 * 1024.0 {
                    let mb = v / (1024.0 * 1024.0) * 10.0;
                    (mb.round() / 10.0, "mb")
                } else {
                    let kb = v / 1024.0 * 10.0;
                    (kb.round() / 10.0, "kb")
                }
            };
            let (in_val, in_unit) = print_value(*in_value);
            let (out_val, out_unit) = print_value(*out_value);
            output.push_str(&format!(
                "  target {} in: {:.1} {} out: {:.1} {}\n",
                key, in_val, in_unit, out_val, out_unit
            ));
        }

        output.push_str("connections:\n");
        for (key, (total, lost)) in &self.connections {
            output.push_str(&format!("  target {} total: {} lost: {}\n", key, total, lost));
        }

        output.push_str("errors:\n");
        for (key, error_count) in &self.errors {
            output.push_str(&format!("  target {} errors: {}\n", key, error_count));
        }

        output.push_str("metrics:\n");
        for (key, value) in &self.metrics {
            output.push_str(&format!("  target {} value: {}\n", key, value));
        }

        output
    }
}

static GLOBAL_STAT: LazyLock<RwLock<Stat>> = LazyLock::new(|| RwLock::new(Stat::new()));

pub async fn add_connection(service: &str) {
    let mut stat = GLOBAL_STAT.write().await;
    let entry = stat.connections.entry(service.to_string()).or_insert((0, 0));
    entry.0 += 1;
}

pub async fn lost_connection(service: &str) {
    let mut stat = GLOBAL_STAT.write().await;
    if let Some(conn) = stat.connections.get_mut(service) {
        conn.1 += 1;
    }
}

// Update a metric: replace the stored value (accumulate=false) or add to it.
pub async fn update_metric(service: &str, value: usize, accumulate: bool) {
    let mut stat = GLOBAL_STAT.write().await;
    match accumulate {
        true => *stat.metrics.entry(service.to_string()).or_insert(0) += value,
        false => { stat.metrics.insert(service.to_string(), value); }
    }
}

// Current in-memory metric value (0 when absent). Public stat API, not yet used by the service loop.
#[allow(dead_code)]
pub async fn get_metric(service: &str) -> usize {
    GLOBAL_STAT.read().await.metrics.get(service).copied().unwrap_or(0)
}

pub async fn update_traffic_stats(service: &str, in_bytes: usize, out_bytes: usize, errors: usize) {
    let mut stat = GLOBAL_STAT.write().await;
    let traffic_entry = stat.traffic.entry(service.to_string()).or_insert((0, 0));
    traffic_entry.0 += in_bytes;
    traffic_entry.1 += out_bytes;
    if errors > 0 {
        let error_count = stat.errors.entry(service.to_string()).or_insert(0);
        *error_count += errors;
    }
}

pub async fn show_stats(filepath: &str) {
    let stat = GLOBAL_STAT.read().await;
    let stats_content = stat.format_stats();
    match fs::write(filepath, stats_content.as_bytes()) {
        Ok(_) => info!("Statistics updated in file: {}", filepath),
        Err(e) => error!("Failed to write statistics to file {}: {}", filepath, e),
    }
}

// Periodic loop: record process memory/uptime metrics and dump statistics.
pub async fn periodic_dump(filepath: &str, interval: Duration) {
    let start_time = Instant::now();
    loop {
        sleep(interval).await;
        update_metric("uptime", (start_time.elapsed().as_secs() / 60) as usize, false).await;
        if let Some(usage) = memory_stats::memory_stats() {
            update_metric("physical_mem_kb", (usage.physical_mem / 1024) as usize, false).await;
            update_metric("virtual_mem_kb", (usage.virtual_mem / 1024) as usize, false).await;
        }
        show_stats(filepath).await;
    }
}

// One row of the stat table, keyed by service name. Missing fields render as "-".
#[derive(Default)]
struct StatRow {
    in_traffic: Option<String>,
    out_traffic: Option<String>,
    conn_total: Option<String>,
    conn_lost: Option<String>,
    errors: Option<String>,
    metric: Option<String>,
}

// Split body at the last occurrence of marker, returning (before, after).
fn split_marker<'a>(body: &'a str, marker: &str) -> Option<(&'a str, &'a str)> {
    let pos = body.rfind(marker)?;
    Some((&body[..pos], &body[pos + marker.len()..]))
}

// Parse the stat file format produced by Stat::format_stats into per-service rows.
fn parse_stat_content(content: &str) -> BTreeMap<String, StatRow> {
    let mut rows: BTreeMap<String, StatRow> = BTreeMap::new();

    enum Section { Traffic, Connections, Errors, Metrics }

    let mut section: Option<Section> = None;
    for line in content.lines() {
        if !line.starts_with(' ') {
            section = match line.trim() {
                "traffic:" => Some(Section::Traffic),
                "connections:" => Some(Section::Connections),
                "errors:" => Some(Section::Errors),
                "metrics:" => Some(Section::Metrics),
                _ => None,
            };
            continue;
        }
        let rest = line.trim();
        if !rest.starts_with("target ") {
            continue;
        }
        let body = &rest["target ".len()..];
        match section {
            Some(Section::Traffic) => {
                let Some((name, rest)) = split_marker(body, " in:") else { continue };
                let Some((in_val, out_val)) = split_marker(rest, " out:") else { continue };
                let row = rows.entry(name.trim().to_string()).or_default();
                row.in_traffic = Some(in_val.trim().to_string());
                row.out_traffic = Some(out_val.trim().to_string());
            }
            Some(Section::Connections) => {
                let Some((name, rest)) = split_marker(body, " total:") else { continue };
                let Some((total, lost)) = split_marker(rest, " lost:") else { continue };
                let row = rows.entry(name.trim().to_string()).or_default();
                row.conn_total = Some(total.trim().to_string());
                row.conn_lost = Some(lost.trim().to_string());
            }
            Some(Section::Errors) => {
                let Some((name, count)) = split_marker(body, " errors:") else { continue };
                rows.entry(name.trim().to_string()).or_default().errors = Some(count.trim().to_string());
            }
            Some(Section::Metrics) => {
                let Some((name, value)) = split_marker(body, " value:") else { continue };
                rows.entry(name.trim().to_string()).or_default().metric = Some(value.trim().to_string());
            }
            None => {}
        }
    }
    rows
}

// Build an aligned table from the stat file content. Empty input yields a placeholder.
fn build_stat_table(content: &str) -> String {
    let rows = parse_stat_content(content);
    if rows.is_empty() {
        return "(no statistics recorded)".to_string();
    }
    const HEADERS: [&str; 7] = ["service", "in", "out", "total conns", "lost conns", "errors", "metric"];

    let data: Vec<Vec<String>> = rows.iter().map(|(name, row)| {
        vec![
            name.clone(),
            cell(&row.in_traffic),
            cell(&row.out_traffic),
            cell(&row.conn_total),
            cell(&row.conn_lost),
            cell(&row.errors),
            cell(&row.metric),
        ]
    }).collect();

    let mut widths: Vec<usize> = HEADERS.iter().map(|h| h.chars().count()).collect();
    for r in &data {
        for (i, c) in r.iter().enumerate() {
            widths[i] = widths[i].max(c.chars().count());
        }
    }

    let mut out = String::new();
    out.push_str(&HEADERS.iter().enumerate().map(
        |(i, h)| format!("{:<w$}", h, w = widths[i])
    ).collect::<Vec<_>>().join("  "));
    out.push('\n');
    out.push_str(&widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>().join("  "));
    for r in &data {
        out.push('\n');
        out.push_str(&r.iter().enumerate().map(
            |(i, c)| format!("{:<w$}", c, w = widths[i])
        ).collect::<Vec<_>>().join("  "));
    }
    out
}

fn cell(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "-".to_string())
}

// Read the stat file and print it as a table; missing or empty file prints a placeholder.
pub fn show_stat_table(filepath: &str) {
    let content = fs::read_to_string(filepath).unwrap_or_default();
    println!("{}", build_stat_table(&content));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_update_metric_accumulate() {
        update_metric("t_counter", 5, true).await;
        update_metric("t_counter", 3, true).await;
        assert_eq!(get_metric("t_counter").await, 8);
    }

    #[tokio::test]
    async fn test_update_metric_replace() {
        update_metric("t_gauge", 10, false).await;
        update_metric("t_gauge", 20, false).await;
        assert_eq!(get_metric("t_gauge").await, 20);
    }

    #[test]
    fn test_format_stats() {
        let mut stat = Stat::new();
        stat.traffic.insert("web".to_string(), (2 * 1024 * 1024, 1536));
        stat.connections.insert("web".to_string(), (3, 1));
        stat.errors.insert("web".to_string(), 2);
        stat.metrics.insert("forbidden:london".to_string(), 7);

        let output = stat.format_stats();
        assert!(output.starts_with("traffic:\n"));
        assert!(output.contains("connections:"));
        assert!(output.contains("errors:"));
        assert!(output.contains("metrics:"));
        // 2 MiB in -> "2.0 mb", 1536 B out -> "1.5 kb"
        assert!(output.contains("target web in: 2.0 mb out: 1.5 kb"));
        assert!(output.contains("target web total: 3 lost: 1"));
        assert!(output.contains("target web errors: 2"));
        assert!(output.contains("target forbidden:london value: 7"));
    }

    const SAMPLE: &str = "\
traffic:
  target db in: 123.4 kb out: 567.8 mb
  target api in: 10.0 kb out: 2.5 kb
connections:
  target db total: 12 lost: 1
errors:
  target db errors: 7
metrics:
  target api value: 99
";

    #[test]
    fn test_parse_stat_content_sorted() {
        let rows = parse_stat_content(SAMPLE);
        assert_eq!(rows.keys().collect::<Vec<_>>(), vec!["api", "db"]);
        assert_eq!(rows.get("db").unwrap().in_traffic.as_deref(), Some("123.4 kb"));
        assert_eq!(rows.get("db").unwrap().out_traffic.as_deref(), Some("567.8 mb"));
        assert_eq!(rows.get("db").unwrap().conn_total.as_deref(), Some("12"));
        assert_eq!(rows.get("api").unwrap().metric.as_deref(), Some("99"));
    }

    #[test]
    fn test_build_stat_table() {
        let table = build_stat_table(SAMPLE);
        assert!(table.contains("service"));
        assert!(table.contains("-----"));
        assert!(table.contains("123.4 kb"));
        assert!(table.contains("567.8 mb"));
    }

    #[test]
    fn test_build_stat_table_empty() {
        assert_eq!(build_stat_table(""), "(no statistics recorded)");
    }
}
