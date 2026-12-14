//! Unprivileged Windows network enrichment (`winreg` DNS/gateway) and active socket table (`netstat2`).

use std::collections::BTreeSet;
use std::net::IpAddr;

use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use sysdoc_core::{
    filter_sort_and_count_connections, validate_network_connections_query, AvailabilityNote,
    CoreError, NetworkConnectionEntry, NetworkConnectionsQuery, NetworkConnectionsReport,
    SocketProtocol,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::common::{collect_pid_process_names, OsNetworkEnrichment};

const TCPIP_PARAMS_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
const TCPIP_INTERFACES_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";

pub(crate) fn collect_windows_network_enrichment() -> OsNetworkEnrichment {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut dns_seen = BTreeSet::new();
    let mut dns_servers = Vec::new();
    let mut default_gateway: Option<String> = None;

    if let Ok(params) = hklm.open_subkey_with_flags(TCPIP_PARAMS_SUBKEY, KEY_READ) {
        collect_dns_from_reg(&params, "NameServer", &mut dns_seen, &mut dns_servers);
        collect_dns_from_reg(&params, "DhcpNameServer", &mut dns_seen, &mut dns_servers);
    }

    if let Ok(ifaces_root) = hklm.open_subkey_with_flags(TCPIP_INTERFACES_SUBKEY, KEY_READ) {
        for sub_name in ifaces_root.enum_keys().flatten() {
            let Ok(iface_key) = ifaces_root.open_subkey_with_flags(&sub_name, KEY_READ) else {
                continue;
            };
            collect_dns_from_reg(&iface_key, "NameServer", &mut dns_seen, &mut dns_servers);
            collect_dns_from_reg(
                &iface_key,
                "DhcpNameServer",
                &mut dns_seen,
                &mut dns_servers,
            );
            if default_gateway.is_none() {
                default_gateway = extract_first_valid_ip(&iface_key, "DefaultGateway")
                    .or_else(|| extract_first_valid_ip(&iface_key, "DhcpDefaultGateway"));
            }
        }
    }

    OsNetworkEnrichment {
        dns_servers,
        default_gateway,
        interface_hints: Default::default(),
        extra_notes: Vec::new(),
    }
}

pub(crate) fn collect_windows_network_connections(
    query: &NetworkConnectionsQuery,
) -> Result<NetworkConnectionsReport, CoreError> {
    validate_network_connections_query(query)?;

    let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto_flags = match query.protocol {
        Some(SocketProtocol::Tcp) => ProtocolFlags::TCP,
        Some(SocketProtocol::Udp) => ProtocolFlags::UDP,
        None => ProtocolFlags::TCP | ProtocolFlags::UDP,
    };

    let raw_sockets = get_sockets_info(af_flags, proto_flags).map_err(|err| {
        CoreError::ProviderFailure(format!("failed to query Windows socket tables: {err}"))
    })?;

    let pid_names = collect_pid_process_names();
    let mut all_entries: Vec<NetworkConnectionEntry> = Vec::with_capacity(raw_sockets.len());
    let mut any_missing_process_name = false;

    for sock in raw_sockets {
        // PID 0 represents System Idle / kernel time-wait sockets without a user process.
        let pid = sock.associated_pids.into_iter().find(|&p| p > 0);
        let process_name = match pid {
            Some(p) => {
                let name = pid_names.get(&p).cloned();
                if name.is_none() {
                    any_missing_process_name = true;
                }
                name
            }
            None => None,
        };

        match sock.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                let ip_version = match tcp.local_addr {
                    IpAddr::V4(_) => 4,
                    IpAddr::V6(_) => 6,
                };
                let state = map_windows_tcp_state(tcp.state).to_string();
                let (remote_addr, remote_port) = if state == "listen"
                    || (tcp.remote_port == 0 && tcp.remote_addr.is_unspecified())
                {
                    (None, None)
                } else {
                    (Some(tcp.remote_addr.to_string()), Some(tcp.remote_port))
                };

                all_entries.push(NetworkConnectionEntry {
                    protocol: SocketProtocol::Tcp,
                    ip_version,
                    local_addr: tcp.local_addr.to_string(),
                    local_port: tcp.local_port,
                    remote_addr,
                    remote_port,
                    state,
                    pid,
                    process_name,
                });
            }
            ProtocolSocketInfo::Udp(udp) => {
                let ip_version = match udp.local_addr {
                    IpAddr::V4(_) => 4,
                    IpAddr::V6(_) => 6,
                };
                all_entries.push(NetworkConnectionEntry {
                    protocol: SocketProtocol::Udp,
                    ip_version,
                    local_addr: udp.local_addr.to_string(),
                    local_port: udp.local_port,
                    remote_addr: None,
                    remote_port: None,
                    state: "unconnected".to_string(),
                    pid,
                    process_name,
                });
            }
        }
    }

    let total_connection_count = all_entries.len() as u32;
    let (connections, matched_connection_count) =
        filter_sort_and_count_connections(all_entries, query);
    let returned_connection_count = connections.len() as u32;

    let mut availability_notes = Vec::new();
    if any_missing_process_name {
        availability_notes.push(AvailabilityNote {
            field: "connections[].process_name".to_string(),
            reason: "system_or_restricted_process_unprivileged".to_string(),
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

fn map_windows_tcp_state(state: TcpState) -> &'static str {
    match state {
        TcpState::Closed => "close",
        TcpState::Listen => "listen",
        TcpState::SynSent => "syn_sent",
        TcpState::SynReceived => "syn_recv",
        TcpState::Established => "established",
        TcpState::FinWait1 => "fin_wait_1",
        TcpState::FinWait2 => "fin_wait_2",
        TcpState::CloseWait => "close_wait",
        TcpState::Closing => "closing",
        TcpState::LastAck => "last_ack",
        TcpState::TimeWait => "time_wait",
        TcpState::DeleteTcb => "delete_tcb",
        TcpState::Unknown => "unknown",
    }
}

fn collect_dns_from_reg(
    key: &RegKey,
    value_name: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    if let Ok(raw) = key.get_value::<String, _>(value_name) {
        for token in raw.split([',', ';', ' ', '\t']) {
            let trimmed = token.trim();
            if !trimmed.is_empty()
                && trimmed.parse::<IpAddr>().is_ok()
                && seen.insert(trimmed.to_string())
            {
                out.push(trimmed.to_string());
            }
        }
    }
}

fn extract_first_valid_ip(key: &RegKey, value_name: &str) -> Option<String> {
    if let Ok(multi) = key.get_value::<Vec<String>, _>(value_name) {
        for item in multi {
            let trimmed = item.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                if !ip.is_unspecified() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    if let Ok(single) = key.get_value::<String, _>(value_name) {
        for token in single.split([',', ';', ' ', '\t']) {
            let trimmed = token.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                if !ip.is_unspecified() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}
