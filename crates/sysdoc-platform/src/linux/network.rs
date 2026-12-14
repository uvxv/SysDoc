//! Unprivileged pure-Rust Linux network enrichment and `/proc/net/{tcp*,udp*}` socket resolver.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use sysdoc_core::{
    filter_sort_and_count_connections, validate_network_connections_query, AvailabilityNote,
    CoreError, NetworkConnectionEntry, NetworkConnectionsQuery, NetworkConnectionsReport,
    SocketProtocol,
};

use crate::common::{collect_pid_process_names, OsInterfaceHint, OsNetworkEnrichment};
use crate::telemetry_parsers::{
    parse_linux_proc_net_route_gateway, parse_linux_proc_net_table, parse_resolv_conf_dns,
    ParsedProcNetSocket,
};

pub(crate) fn collect_linux_network_enrichment() -> OsNetworkEnrichment {
    let dns_servers = fs::read_to_string("/etc/resolv.conf")
        .map(|s| parse_resolv_conf_dns(&s))
        .unwrap_or_default();
    let default_gateway = fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|s| parse_linux_proc_net_route_gateway(&s));

    let mut interface_hints = HashMap::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let iface = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if path.join("wireless").exists() || path.join("phy80211").exists() {
                interface_hints.insert(
                    iface,
                    OsInterfaceHint {
                        interface_type: Some("wifi".to_string()),
                        wifi_ssid: None,
                        wifi_link_speed_mbps: None,
                    },
                );
            } else if fs::read_to_string(path.join("type"))
                .ok()
                .is_some_and(|t| t.trim() == "772")
            {
                interface_hints.insert(
                    iface,
                    OsInterfaceHint {
                        interface_type: Some("loopback".to_string()),
                        wifi_ssid: None,
                        wifi_link_speed_mbps: None,
                    },
                );
            }
        }
    }

    OsNetworkEnrichment {
        dns_servers,
        default_gateway,
        interface_hints,
        extra_notes: Vec::new(),
    }
}

pub(crate) fn collect_linux_network_connections(
    query: &NetworkConnectionsQuery,
) -> Result<NetworkConnectionsReport, CoreError> {
    validate_network_connections_query(query)?;

    let mut parsed_sockets: Vec<ParsedProcNetSocket> = Vec::new();
    let include_tcp = matches!(query.protocol, None | Some(SocketProtocol::Tcp));
    let include_udp = matches!(query.protocol, None | Some(SocketProtocol::Udp));

    if include_tcp {
        if let Ok(tcp4) = fs::read_to_string("/proc/net/tcp") {
            parsed_sockets.extend(parse_linux_proc_net_table(&tcp4, SocketProtocol::Tcp, 4));
        }
        if let Ok(tcp6) = fs::read_to_string("/proc/net/tcp6") {
            parsed_sockets.extend(parse_linux_proc_net_table(&tcp6, SocketProtocol::Tcp, 6));
        }
    }
    if include_udp {
        if let Ok(udp4) = fs::read_to_string("/proc/net/udp") {
            parsed_sockets.extend(parse_linux_proc_net_table(&udp4, SocketProtocol::Udp, 4));
        }
        if let Ok(udp6) = fs::read_to_string("/proc/net/udp6") {
            parsed_sockets.extend(parse_linux_proc_net_table(&udp6, SocketProtocol::Udp, 6));
        }
    }

    let inode_to_pid = map_accessible_socket_inodes_to_pids();
    let pid_names = collect_pid_process_names();

    let mut any_restricted_pid = false;
    let all_entries: Vec<NetworkConnectionEntry> = parsed_sockets
        .into_iter()
        .map(|mut item| {
            if item.inode > 0 {
                if let Some(&pid) = inode_to_pid.get(&item.inode) {
                    item.entry.pid = Some(pid);
                    item.entry.process_name = pid_names.get(&pid).cloned();
                } else {
                    any_restricted_pid = true;
                }
            }
            item.entry
        })
        .collect();

    let total_connection_count = all_entries.len() as u32;
    let (connections, matched_connection_count) =
        filter_sort_and_count_connections(all_entries, query);
    let returned_connection_count = connections.len() as u32;

    let mut availability_notes = Vec::new();
    if any_restricted_pid {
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

fn map_accessible_socket_inodes_to_pids() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(proc_dir) = fs::read_dir(Path::new("/proc")) else {
        return map;
    };
    for entry in proc_dir.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd_entry in fds.flatten() {
            let Ok(target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let target_str = target.to_string_lossy();
            if let Some(inode) = target_str
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            {
                map.entry(inode).or_insert(pid);
            }
        }
    }
    map
}
