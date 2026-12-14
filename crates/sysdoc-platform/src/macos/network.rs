//! Unprivileged macOS network enrichment (`resolv.conf` / `scutil` / `route`) and `lsof -F` + `netstat -an` socket collector.

use std::fs;

use sysdoc_core::{
    filter_sort_and_count_connections, validate_network_connections_query, AvailabilityNote,
    CoreError, NetworkConnectionsQuery, NetworkConnectionsReport,
};

use crate::common::{collect_pid_process_names, OsNetworkEnrichment};
use crate::macos::hardware::run_fixed_macos_binary;
use crate::telemetry_parsers::{
    merge_macos_lsof_and_netstat, parse_macos_lsof_sockets, parse_macos_netstat_an,
    parse_macos_route_default_gateway, parse_macos_scutil_dns, parse_resolv_conf_dns,
};

const BIN_LSOF: &str = "/usr/sbin/lsof";
const BIN_NETSTAT: &str = "/usr/sbin/netstat";
const BIN_ROUTE: &str = "/sbin/route";
const BIN_SCUTIL: &str = "/usr/sbin/scutil";

pub(crate) fn collect_macos_network_enrichment() -> OsNetworkEnrichment {
    let mut dns_servers = fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf_dns(&s))
        .unwrap_or_default();
    if dns_servers.is_empty() {
        dns_servers = run_fixed_macos_binary(BIN_SCUTIL, &["--dns"], true)
            .map(|out| parse_macos_scutil_dns(&String::from_utf8_lossy(&out)))
            .unwrap_or_default();
    }

    let default_gateway = run_fixed_macos_binary(BIN_ROUTE, &["-n", "get", "default"], true)
        .and_then(|bytes| {
            let text = String::from_utf8_lossy(&bytes);
            parse_macos_route_default_gateway(&text)
        });

    OsNetworkEnrichment {
        dns_servers,
        default_gateway,
        interface_hints: Default::default(),
        extra_notes: Vec::new(),
    }
}

pub(crate) fn collect_macos_network_connections(
    query: &NetworkConnectionsQuery,
) -> Result<NetworkConnectionsReport, CoreError> {
    validate_network_connections_query(query)?;

    // `lsof` commonly exits with code 1 when some filter classes have no matches while still emitting
    // valid owned-process sockets on stdout; `preserve_partial_stdout = true` retains those sockets.
    let lsof_entries = run_fixed_macos_binary(
        BIN_LSOF,
        &["-n", "-P", "-iTCP", "-iUDP", "-F", "pcnPtT"],
        true,
    )
    .map(|bytes| {
        let text = String::from_utf8_lossy(&bytes);
        parse_macos_lsof_sockets(&text)
    })
    .unwrap_or_default();

    let netstat_entries = run_fixed_macos_binary(BIN_NETSTAT, &["-a", "-n"], true)
        .map(|bytes| {
            let text = String::from_utf8_lossy(&bytes);
            parse_macos_netstat_an(&text)
        })
        .unwrap_or_default();

    let (mut all_entries, any_foreign_without_pid) =
        merge_macos_lsof_and_netstat(lsof_entries, netstat_entries);

    let pid_names = collect_pid_process_names();
    for entry in &mut all_entries {
        if let Some(full_name) = entry.pid.and_then(|pid| pid_names.get(&pid)) {
            entry.process_name = Some(full_name.clone());
        }
    }

    let total_connection_count = all_entries.len() as u32;
    let (connections, matched_connection_count) =
        filter_sort_and_count_connections(all_entries, query);
    let returned_connection_count = connections.len() as u32;

    let mut availability_notes = Vec::new();
    if any_foreign_without_pid {
        availability_notes.push(AvailabilityNote {
            field: "connections[].pid|process_name".to_string(),
            reason: "restricted_foreign_process_unprivileged".to_string(),
        });
    }

    Ok(NetworkConnectionsReport {
        total_connection_count,
        matched_connection_count,
        returned_connection_count,
        connections,
        availability_notes,
    })
}
