//! Platform-independent pure-Rust parsers for OS telemetry formats (Phase 5A).
//!
//! Contains zero target-OS conditional compilation attributes so Linux (`/proc/net/*`, `/etc/resolv.conf`),
//! macOS (`lsof -F`, BSD `netstat -an`, `route -n get default`, `scutil --dns`, `ioreg` XML `plist`),
//! and Windows (`powercfg /lastwake`) parsers compile, pass `clippy -D warnings`, and run unit tests
//! across all host operating systems.

use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sysdoc_core::{
    LogEventCategory, LogEventEntry, NetworkConnectionEntry, PowerSource, SocketProtocol,
    WakeEventEntry,
};

/// Socket entry parsed from Linux `/proc/net/{tcp,tcp6,udp,udp6}` alongside its kernel socket inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProcNetSocket {
    pub entry: NetworkConnectionEntry,
    pub inode: u64,
}

/// Battery and AC metadata parsed from macOS `/usr/sbin/ioreg -rc AppleSmartBattery -a` XML plist.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedMacSmartBattery {
    pub external_connected: Option<bool>,
    pub battery_installed: bool,
    pub is_charging: Option<bool>,
    pub fully_charged: Option<bool>,
    pub current_capacity_raw: Option<u64>,
    pub max_capacity_raw: Option<u64>,
    pub design_capacity_raw: Option<u64>,
    pub voltage_mv: Option<u64>,
    pub cycle_count: Option<u32>,
    pub time_remaining_minutes: Option<u64>,
    pub device_name: Option<String>,
    pub manufacturer: Option<String>,
}

/// Extracts deduplicated DNS server IP addresses from `/etc/resolv.conf` text.
pub fn parse_resolv_conf_dns(contents: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(raw_ip) = parts.next() {
                let clean = strip_ipv6_zone(raw_ip);
                if clean.parse::<IpAddr>().is_ok() && seen.insert(clean.to_string()) {
                    out.push(clean.to_string());
                }
            }
        }
    }
    out
}

/// Extracts the IPv4 default gateway from Linux `/proc/net/route` (`Destination == 00000000`).
pub fn parse_linux_proc_net_route_gateway(contents: &str) -> Option<String> {
    for line in contents.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest = cols[1];
        let gateway_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).ok()?;
        // RTF_UP (0x1) | RTF_GATEWAY (0x2) == 0x3
        if dest == "00000000" && (flags & 0x0003) == 0x0003 {
            if let Some(ip) = parse_linux_proc_net_ipv4(gateway_hex) {
                if !ip.is_unspecified() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

/// Parses a Linux `/proc/net/{tcp,udp}` 8-hex-char host-endian IPv4 word.
pub fn parse_linux_proc_net_ipv4(hex_word: &str) -> Option<Ipv4Addr> {
    if hex_word.len() != 8 {
        return None;
    }
    let word = u32::from_str_radix(hex_word, 16).ok()?;
    // Linux formats IPv4 `in_addr.s_addr` as `%08X` of the 32-bit integer in host byte order
    // (little-endian on x86_64/aarch64). Using `to_le_bytes()` matches Linux little-endian `/proc`
    // output deterministically across all unit-test hosts.
    Some(Ipv4Addr::from(word.to_le_bytes()))
}

/// Parses a Linux `/proc/net/{tcp6,udp6}` 32-hex-char IPv6 address encoded as four host-endian 32-bit words.
pub fn parse_linux_proc_net_ipv6(hex_addr: &str) -> Option<Ipv6Addr> {
    if hex_addr.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..4 {
        let chunk = &hex_addr[i * 8..(i + 1) * 8];
        let word = u32::from_str_radix(chunk, 16).ok()?;
        octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    Some(Ipv6Addr::from(octets))
}

/// Parses a Linux `/proc/net/{tcp,tcp6,udp,udp6}` table into normalized socket entries + inodes.
pub fn parse_linux_proc_net_table(
    contents: &str,
    protocol: SocketProtocol,
    ip_version: u8,
) -> Vec<ParsedProcNetSocket> {
    let mut out = Vec::new();
    for line in contents.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip_str, local_port, local_unspec)) =
            parse_proc_endpoint(cols[1], ip_version)
        else {
            continue;
        };
        let _ = local_unspec;
        let Some((rem_ip_str, rem_port, rem_unspec)) = parse_proc_endpoint(cols[2], ip_version)
        else {
            continue;
        };
        let state_hex = cols[3];
        let inode = cols[9].parse::<u64>().unwrap_or(0);

        let state = match protocol {
            SocketProtocol::Tcp => map_linux_tcp_state(state_hex).to_string(),
            SocketProtocol::Udp => {
                if rem_port == 0 && rem_unspec {
                    "unconnected".to_string()
                } else {
                    "connected".to_string()
                }
            }
        };

        let (remote_addr, remote_port) = if rem_port == 0
            && (rem_unspec || state == "listen" || protocol == SocketProtocol::Udp)
        {
            (None, None)
        } else {
            (Some(rem_ip_str), Some(rem_port))
        };

        out.push(ParsedProcNetSocket {
            entry: NetworkConnectionEntry {
                protocol,
                ip_version,
                local_addr: local_ip_str,
                local_port,
                remote_addr,
                remote_port,
                state,
                pid: None,
                process_name: None,
            },
            inode,
        });
    }
    out
}

fn parse_proc_endpoint(raw: &str, ip_version: u8) -> Option<(String, u16, bool)> {
    let (addr_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    match ip_version {
        4 => {
            let ip = parse_linux_proc_net_ipv4(addr_hex)?;
            Some((ip.to_string(), port, ip.is_unspecified()))
        }
        6 => {
            let ip = parse_linux_proc_net_ipv6(addr_hex)?;
            Some((ip.to_string(), port, ip.is_unspecified()))
        }
        _ => None,
    }
}

fn map_linux_tcp_state(hex_code: &str) -> &'static str {
    match hex_code.to_ascii_uppercase().as_str() {
        "01" => "established",
        "02" => "syn_sent",
        "03" => "syn_recv",
        "04" => "fin_wait_1",
        "05" => "fin_wait_2",
        "06" => "time_wait",
        "07" => "close",
        "08" => "close_wait",
        "09" => "last_ack",
        "0A" => "listen",
        "0B" => "closing",
        "0C" => "new_syn_recv",
        _ => "unknown",
    }
}

/// Parses macOS `/usr/sbin/lsof -n -P -iTCP -iUDP -F pcnPtT` field output into owned sockets.
pub fn parse_macos_lsof_sockets(output: &str) -> Vec<NetworkConnectionEntry> {
    #[derive(Default)]
    struct PendingFd {
        proto: Option<SocketProtocol>,
        ip_version: Option<u8>,
        name: Option<String>,
        tcp_state: Option<String>,
    }

    fn flush_fd(
        fd: &mut PendingFd,
        pid: Option<u32>,
        cmd: Option<&str>,
        out: &mut Vec<NetworkConnectionEntry>,
    ) {
        let Some(protocol) = fd.proto.take() else {
            *fd = PendingFd::default();
            return;
        };
        let Some(raw_name) = fd.name.take() else {
            *fd = PendingFd::default();
            return;
        };
        let hint_v6 = fd.ip_version == Some(6);
        let tcp_st = fd.tcp_state.take();
        *fd = PendingFd::default();

        let (local_part, remote_part) = match raw_name.split_once("->") {
            Some((l, r)) => (l.trim(), Some(r.trim())),
            None => (raw_name.trim(), None),
        };

        let Some((local_addr, Some(local_port), inferred_v)) =
            parse_lsof_endpoint(local_part, hint_v6)
        else {
            return;
        };

        let (remote_addr, remote_port) = match remote_part {
            Some(rem) => match parse_lsof_endpoint(rem, inferred_v == 6) {
                Some((r_ip, Some(r_port), _)) if r_port > 0 => (Some(r_ip), Some(r_port)),
                _ => (None, None),
            },
            None => (None, None),
        };

        let state = match protocol {
            SocketProtocol::Tcp => tcp_st
                .as_deref()
                .map(normalize_tcp_state_token)
                .unwrap_or_else(|| {
                    if remote_port.is_some() {
                        "established"
                    } else {
                        "closed"
                    }
                })
                .to_string(),
            SocketProtocol::Udp => {
                if remote_port.is_none() {
                    "unconnected".to_string()
                } else {
                    "connected".to_string()
                }
            }
        };

        let (final_rem_addr, final_rem_port) =
            if state == "listen" || (protocol == SocketProtocol::Udp && remote_port.is_none()) {
                (None, None)
            } else {
                (remote_addr, remote_port)
            };

        out.push(NetworkConnectionEntry {
            protocol,
            ip_version: inferred_v,
            local_addr,
            local_port,
            remote_addr: final_rem_addr,
            remote_port: final_rem_port,
            state,
            pid,
            process_name: cmd.map(str::to_string),
        });
    }

    let mut out = Vec::new();
    let mut current_pid: Option<u32> = None;
    let mut current_cmd: Option<String> = None;
    let mut current_fd = PendingFd::default();

    for raw_line in output.lines() {
        if raw_line.is_empty() {
            continue;
        }
        let mut chars = raw_line.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let rest = chars.as_str();
        match tag {
            'p' => {
                flush_fd(
                    &mut current_fd,
                    current_pid,
                    current_cmd.as_deref(),
                    &mut out,
                );
                current_pid = rest.trim().parse::<u32>().ok();
                current_cmd = None;
            }
            'c' => {
                if !rest.trim().is_empty() {
                    current_cmd = Some(rest.trim().to_string());
                }
            }
            'f' => {
                flush_fd(
                    &mut current_fd,
                    current_pid,
                    current_cmd.as_deref(),
                    &mut out,
                );
            }
            't' => match rest.trim() {
                "IPv6" => current_fd.ip_version = Some(6),
                "IPv4" => current_fd.ip_version = Some(4),
                _ => {}
            },
            'P' => match rest.trim().to_ascii_uppercase().as_str() {
                "TCP" => current_fd.proto = Some(SocketProtocol::Tcp),
                "UDP" => current_fd.proto = Some(SocketProtocol::Udp),
                _ => {}
            },
            'n' => {
                current_fd.name = Some(rest.trim().to_string());
            }
            'T' => {
                if let Some(st) = rest.trim().strip_prefix("ST=") {
                    current_fd.tcp_state = Some(st.to_string());
                }
            }
            _ => {}
        }
    }

    flush_fd(
        &mut current_fd,
        current_pid,
        current_cmd.as_deref(),
        &mut out,
    );
    out
}

fn parse_lsof_endpoint(raw: &str, hint_v6: bool) -> Option<(String, Option<u16>, u8)> {
    if raw == "*:*" {
        let addr = if hint_v6 { "::" } else { "0.0.0.0" };
        let ver = if hint_v6 { 6 } else { 4 };
        return Some((addr.to_string(), None, ver));
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (inside, after) = rest.split_once("]:")?;
        let clean_ip = strip_ipv6_zone(inside);
        let port = if after == "*" {
            None
        } else {
            Some(after.parse::<u16>().ok()?)
        };
        return Some((clean_ip.to_string(), port, 6));
    }
    let (host, port_str) = raw.rsplit_once(':')?;
    let port = if port_str == "*" {
        None
    } else {
        Some(port_str.parse::<u16>().ok()?)
    };
    if host == "*" {
        if hint_v6 {
            Some(("::".to_string(), port, 6))
        } else {
            Some(("0.0.0.0".to_string(), port, 4))
        }
    } else {
        let clean_ip = strip_ipv6_zone(host);
        let ver = if clean_ip.contains(':') { 6 } else { 4 };
        Some((clean_ip.to_string(), port, ver))
    }
}

/// Parses BSD `/usr/sbin/netstat -an` output on macOS (dot-separated ports & `tcp4`/`tcp6`/`tcp46`/`udp4`/`udp6`/`udp46`).
pub fn parse_macos_netstat_an(output: &str) -> Vec<NetworkConnectionEntry> {
    let mut out = Vec::new();
    for raw_line in output.lines() {
        let cols: Vec<&str> = raw_line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto_tok = cols[0].to_ascii_lowercase();
        let (protocol, default_ip_ver) = match proto_tok.as_str() {
            "tcp4" => (SocketProtocol::Tcp, 4u8),
            "tcp6" | "tcp46" => (SocketProtocol::Tcp, 6u8),
            "tcp" => (SocketProtocol::Tcp, 4u8),
            "udp4" => (SocketProtocol::Udp, 4u8),
            "udp6" | "udp46" => (SocketProtocol::Udp, 6u8),
            "udp" => (SocketProtocol::Udp, 4u8),
            _ => continue,
        };

        // Columns: Proto Recv-Q Send-Q Local_Address Foreign_Address (state)
        let Some((local_addr, Some(local_port), ip_version)) =
            parse_bsd_dot_endpoint(cols[3], default_ip_ver)
        else {
            continue;
        };

        let (rem_opt_addr, rem_opt_port) = match parse_bsd_dot_endpoint(cols[4], ip_version) {
            Some((r_addr, Some(r_port), _)) if r_port > 0 => (Some(r_addr), Some(r_port)),
            _ => (None, None),
        };

        let state = match protocol {
            SocketProtocol::Tcp => {
                if cols.len() >= 6 {
                    normalize_tcp_state_token(cols[5]).to_string()
                } else {
                    "unknown".to_string()
                }
            }
            SocketProtocol::Udp => {
                if rem_opt_port.is_none() {
                    "unconnected".to_string()
                } else {
                    "connected".to_string()
                }
            }
        };

        let (remote_addr, remote_port) =
            if state == "listen" || (protocol == SocketProtocol::Udp && rem_opt_port.is_none()) {
                (None, None)
            } else {
                (rem_opt_addr, rem_opt_port)
            };

        out.push(NetworkConnectionEntry {
            protocol,
            ip_version,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            pid: None,
            process_name: None,
        });
    }
    out
}

fn parse_bsd_dot_endpoint(raw: &str, default_ver: u8) -> Option<(String, Option<u16>, u8)> {
    if raw == "*.*" {
        let addr = if default_ver == 6 { "::" } else { "0.0.0.0" };
        return Some((addr.to_string(), None, default_ver));
    }
    let (host_part, port_part) = raw.rsplit_once('.')?;
    let port = if port_part == "*" {
        None
    } else {
        Some(port_part.parse::<u16>().ok()?)
    };

    if host_part == "*" {
        let addr = if default_ver == 6 { "::" } else { "0.0.0.0" };
        return Some((addr.to_string(), port, default_ver));
    }

    let clean_host = strip_ipv6_zone(host_part);
    let ip_ver = if clean_host.contains(':') {
        6
    } else if clean_host.parse::<Ipv4Addr>().is_ok() {
        4
    } else {
        default_ver
    };
    Some((clean_host.to_string(), port, ip_ver))
}

/// Normalizes OS TCP state tokens (`LISTEN`, `LISTENING`, `ESTABLISHED`, `SYN_RCVD`, etc.) to canonical snake_case.
pub fn normalize_tcp_state_token(raw: &str) -> &'static str {
    let cleaned = raw
        .trim()
        .trim_matches(|c| c == '(' || c == ')')
        .to_ascii_uppercase();
    match cleaned.as_str() {
        "LISTEN" | "LISTENING" => "listen",
        "ESTABLISHED" => "established",
        "SYN_SENT" | "SYNSENT" => "syn_sent",
        "SYN_RCVD" | "SYN_RECV" | "SYNRCVD" => "syn_recv",
        "FIN_WAIT_1" | "FIN_WAIT1" | "FINWAIT1" => "fin_wait_1",
        "FIN_WAIT_2" | "FIN_WAIT2" | "FINWAIT2" => "fin_wait_2",
        "TIME_WAIT" | "TIMEWAIT" => "time_wait",
        "CLOSED" | "CLOSE" => "close",
        "CLOSE_WAIT" | "CLOSEWAIT" => "close_wait",
        "LAST_ACK" | "LASTACK" => "last_ack",
        "CLOSING" => "closing",
        "DELETE_TCB" | "DELETETCB" => "delete_tcb",
        _ => "unknown",
    }
}

/// Merges macOS `lsof -F` PID-attributed sockets with BSD `netstat -an` system-wide sockets.
///
/// Any socket in `netstat` matching `(protocol, local_port, remote_port)` and compatible local address
/// inherits `pid` and `process_name` from `lsof`; unowned foreign sockets remain with `pid: None`.
pub fn merge_macos_lsof_and_netstat(
    lsof_entries: Vec<NetworkConnectionEntry>,
    netstat_entries: Vec<NetworkConnectionEntry>,
) -> (Vec<NetworkConnectionEntry>, bool) {
    if netstat_entries.is_empty() {
        let any_unowned = lsof_entries.iter().any(|e| e.pid.is_none());
        return (lsof_entries, any_unowned);
    }

    let mut merged: Vec<NetworkConnectionEntry> = Vec::with_capacity(netstat_entries.len());
    let mut any_foreign_without_pid = false;

    for mut ns in netstat_entries {
        if let Some(owned) = lsof_entries.iter().find(|ls| {
            ls.protocol == ns.protocol
                && ls.local_port == ns.local_port
                && ls.remote_port == ns.remote_port
                && (ls.local_addr == ns.local_addr
                    || ls.ip_version == ns.ip_version
                        && (is_wildcard_ip(&ls.local_addr) || is_wildcard_ip(&ns.local_addr)))
        }) {
            ns.pid = owned.pid;
            ns.process_name = owned.process_name.clone();
        } else {
            any_foreign_without_pid = true;
        }
        merged.push(ns);
    }

    // Include any lsof-discovered socket that hadn't appeared in the netstat snapshot race window.
    for ls in lsof_entries {
        let already = merged.iter().any(|m| {
            m.protocol == ls.protocol
                && m.local_port == ls.local_port
                && m.local_addr == ls.local_addr
                && m.remote_port == ls.remote_port
        });
        if !already {
            merged.push(ls);
        }
    }

    (merged, any_foreign_without_pid)
}

fn is_wildcard_ip(addr: &str) -> bool {
    addr == "0.0.0.0" || addr == "::" || addr == "*"
}

fn strip_ipv6_zone(raw: &str) -> &str {
    raw.split('%').next().unwrap_or(raw)
}

/// Extracts `gateway: <ip>` from macOS `/sbin/route -n get default`.
pub fn parse_macos_route_default_gateway(output: &str) -> Option<String> {
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let candidate = strip_ipv6_zone(rest.trim());
            if candidate.parse::<IpAddr>().is_ok() {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

/// Extracts deduplicated DNS servers from macOS `/usr/sbin/scutil --dns`.
pub fn parse_macos_scutil_dns(output: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("nameserver[") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let candidate = strip_ipv6_zone(rhs.trim());
                if candidate.parse::<IpAddr>().is_ok() && seen.insert(candidate.to_string()) {
                    out.push(candidate.to_string());
                }
            }
        }
    }
    out
}

/// Parses power source (`ac` / `battery`) from macOS `/usr/bin/pmset -g batt` output.
pub fn parse_macos_pmset_power_source(output: &str) -> PowerSource {
    let lower = output.to_ascii_lowercase();
    if lower.contains("'ac power'") || lower.contains("\"ac power\"") {
        PowerSource::Ac
    } else if lower.contains("'battery power'") || lower.contains("\"battery power\"") {
        PowerSource::Battery
    } else {
        PowerSource::Unknown
    }
}

/// Parses active power mode summary from macOS `/usr/bin/pmset -g` output.
pub fn parse_macos_pmset_active_plan(output: &str) -> Option<String> {
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next() else {
            continue;
        };
        if key.eq_ignore_ascii_case("lowpowermode") {
            return if val == "1" {
                Some("Low Power Mode".to_string())
            } else {
                Some("Standard".to_string())
            };
        }
        if key.eq_ignore_ascii_case("powermode") {
            return match val {
                "1" => Some("Low Power Mode".to_string()),
                "2" => Some("High Power Mode".to_string()),
                _ => Some("Automatic".to_string()),
            };
        }
    }
    if output.contains("System-wide power settings") {
        Some("Standard".to_string())
    } else {
        None
    }
}

/// Parses macOS `/usr/sbin/ioreg -rc AppleSmartBattery -a` XML plist output via `plist`.
pub fn parse_macos_ioreg_smart_battery_plist(xml_bytes: &[u8]) -> Option<ParsedMacSmartBattery> {
    if xml_bytes.is_empty() {
        return None;
    }
    let val = plist::Value::from_reader(Cursor::new(xml_bytes)).ok()?;
    let dict = find_plist_dict_with_key(&val, "ExternalConnected")
        .or_else(|| find_plist_dict_with_key(&val, "BatteryInstalled"))?;

    let external_connected = dict
        .get("ExternalConnected")
        .and_then(plist::Value::as_boolean);
    let battery_installed = dict
        .get("BatteryInstalled")
        .and_then(plist::Value::as_boolean)
        .unwrap_or(false);
    let is_charging = dict.get("IsCharging").and_then(plist::Value::as_boolean);
    let fully_charged = dict.get("FullyCharged").and_then(plist::Value::as_boolean);

    let current_capacity_raw = plist_u64(dict.get("AppleRawCurrentCapacity"))
        .or_else(|| plist_u64(dict.get("CurrentCapacity")));
    let max_capacity_raw = plist_u64(dict.get("AppleRawMaxCapacity"))
        .or_else(|| plist_u64(dict.get("NominalChargeCapacity")))
        .or_else(|| plist_u64(dict.get("MaxCapacity")));
    let design_capacity_raw = plist_u64(dict.get("DesignCapacity"));
    let voltage_mv = plist_u64(dict.get("Voltage"));
    let cycle_count = plist_u64(dict.get("CycleCount")).and_then(|v| u32::try_from(v).ok());
    let time_remaining_minutes = plist_u64(dict.get("TimeRemaining")).filter(|&m| m < 65_535);
    let device_name = dict
        .get("DeviceName")
        .and_then(plist::Value::as_string)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let manufacturer = dict
        .get("Manufacturer")
        .and_then(plist::Value::as_string)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);

    Some(ParsedMacSmartBattery {
        external_connected,
        battery_installed,
        is_charging,
        fully_charged,
        current_capacity_raw,
        max_capacity_raw,
        design_capacity_raw,
        voltage_mv,
        cycle_count,
        time_remaining_minutes,
        device_name,
        manufacturer,
    })
}

/// Parses macOS `/usr/sbin/ioreg -rc IOPMrootDomain -a` XML plist output for recent wake reason/type.
pub fn parse_macos_ioreg_wake_events_plist(xml_bytes: &[u8]) -> Vec<WakeEventEntry> {
    if xml_bytes.is_empty() {
        return Vec::new();
    }
    let Ok(val) = plist::Value::from_reader(Cursor::new(xml_bytes)) else {
        return Vec::new();
    };
    let Some(dict) = find_plist_dict_with_key(&val, "Wake Reason")
        .or_else(|| find_plist_dict_with_key(&val, "Wake Type"))
    else {
        return Vec::new();
    };

    let wake_reason = dict
        .get("Wake Reason")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let wake_type = dict
        .get("Wake Type")
        .and_then(plist::Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    match (wake_reason, wake_type) {
        (Some(reason), wtype) => vec![WakeEventEntry {
            timestamp: None,
            wake_type: wtype,
            reason: reason.to_string(),
            source: "macos_ioreg_iopm_root_domain".to_string(),
        }],
        (None, Some(wtype)) => vec![WakeEventEntry {
            timestamp: None,
            wake_type: Some(wtype.clone()),
            reason: wtype,
            source: "macos_ioreg_iopm_root_domain".to_string(),
        }],
        (None, None) => Vec::new(),
    }
}

fn find_plist_dict_with_key<'a>(
    value: &'a plist::Value,
    wanted_key: &str,
) -> Option<&'a plist::Dictionary> {
    match value {
        plist::Value::Dictionary(dict) => {
            if dict.contains_key(wanted_key) {
                return Some(dict);
            }
            for child in dict.values() {
                if let Some(found) = find_plist_dict_with_key(child, wanted_key) {
                    return Some(found);
                }
            }
            None
        }
        plist::Value::Array(arr) => {
            for item in arr {
                if let Some(found) = find_plist_dict_with_key(item, wanted_key) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn plist_u64(val: Option<&plist::Value>) -> Option<u64> {
    val?.as_unsigned_integer()
}

/// Best-effort parser for Windows `powercfg.exe /lastwake` stdout (degrades to empty list on zero/localized output).
pub fn parse_windows_powercfg_lastwake(output: &str) -> Vec<WakeEventEntry> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Vec::new();
    }

    // Check first colon-separated count line (e.g. "Wake History Count - 0" or "Wake History Count - 1").
    if let Some(first) = lines.first() {
        if let Some((_, rhs)) = first.rsplit_once('-').or_else(|| first.rsplit_once(':')) {
            if rhs.trim() == "0" {
                return Vec::new();
            }
        }
    }

    let mut wake_type: Option<String> = None;
    let mut friendly_or_desc: Option<String> = None;
    for line in &lines {
        if let Some((k, v)) = line.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            if key_lower.contains("type") && wake_type.is_none() {
                wake_type = Some(val.to_string());
            } else if (key_lower.contains("friendly name")
                || key_lower.contains("instance path")
                || key_lower.contains("description")
                || key_lower.contains("owner"))
                && friendly_or_desc.is_none()
            {
                friendly_or_desc = Some(val.to_string());
            }
        }
    }

    if let Some(reason) = friendly_or_desc.or_else(|| wake_type.clone()) {
        vec![WakeEventEntry {
            timestamp: None,
            wake_type,
            reason,
            source: "windows_powercfg_lastwake".to_string(),
        }]
    } else {
        Vec::new()
    }
}

// --- Cross-OS Log, Crash Report, and UTC Timestamp Parsers (`logs.recent`) ---

const MAX_LOG_SUMMARY_CHARS: usize = 240;
const MAX_LOG_DETAILS_CHARS: usize = 2048;

/// Formats Unix epoch milliseconds into canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn epoch_ms_to_iso8601_utc(epoch_ms: u64) -> String {
    let total_secs = (epoch_ms / 1000) as i64;
    let millis = epoch_ms % 1000;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Parses ISO-8601 and macOS diagnostic timestamps (`T` or space separator, fractional seconds,
/// `Z`, `+HHMM`, `-HHMM`, `+HH:MM`, or `-HH:MM` offsets) into Unix epoch milliseconds.
pub fn parse_timestamp_to_epoch_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.len() < 19 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }

    let year: i32 = trimmed[0..4].parse().ok()?;
    let month: u32 = trimmed[5..7].parse().ok()?;
    let day: u32 = trimmed[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=max_days_in_month(year, month)).contains(&day) {
        return None;
    }

    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let hour: u32 = trimmed[11..13].parse().ok()?;
    let minute: u32 = trimmed[14..16].parse().ok()?;
    let second: u32 = trimmed[17..19].parse().ok()?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let clamped_sec = second.min(59);

    let mut rest = &trimmed[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.').or_else(|| rest.strip_prefix(',')) {
        let digit_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digit_len == 0 {
            return None;
        }
        let frac = &after_dot[..digit_len];
        millis = match digit_len {
            1 => i64::from(frac.parse::<u32>().ok()?) * 100,
            2 => i64::from(frac.parse::<u32>().ok()?) * 10,
            _ => i64::from(frac[..3].parse::<u32>().ok()?),
        };
        rest = &after_dot[digit_len..];
    }

    let rest_trimmed = rest.trim();
    let offset_ms: i64 = if rest_trimmed.is_empty()
        || rest_trimmed.eq_ignore_ascii_case("z")
        || rest_trimmed.eq_ignore_ascii_case("utc")
        || rest_trimmed.eq_ignore_ascii_case("gmt")
    {
        0
    } else {
        // Strip any trailing timezone abbreviation after numeric offset (e.g. "+0000 UTC")
        let token = rest_trimmed
            .split_whitespace()
            .next()
            .unwrap_or(rest_trimmed);
        parse_tz_offset_ms(token)?
    };

    let days = days_from_civil(year, month, day);
    let utc_ms = days
        .checked_mul(86_400_000)?
        .checked_add(i64::from(hour) * 3_600_000)?
        .checked_add(i64::from(minute) * 60_000)?
        .checked_add(i64::from(clamped_sec) * 1_000)?
        .checked_add(millis)?
        .checked_sub(offset_ms)?;

    u64::try_from(utc_ms).ok()
}

/// Parses concatenated Windows `wevtutil.exe` `<Event>...</Event>` XML blocks (`RenderedXml` or `xml`)
/// without requiring a root wrapper element.
pub fn parse_windows_wevtutil_xml(xml: &str) -> Vec<LogEventEntry> {
    let mut out = Vec::new();
    let mut cursor = xml;

    while let Some(start_idx) = find_tag_open(cursor, "Event") {
        let after_start = &cursor[start_idx..];
        let Some(end_rel) = after_start.find("</Event>") else {
            break;
        };
        let event_block = &after_start[..end_rel + "</Event>".len()];
        cursor = &after_start[end_rel + "</Event>".len()..];

        if let Some(entry) = parse_single_wevtutil_event(event_block) {
            out.push(entry);
        }
    }

    out
}

/// Parses Linux `journalctl -o json` NDJSON lines into normalized `LogEventEntry` items.
pub fn parse_linux_journalctl_jsonl(jsonl: &str) -> Vec<LogEventEntry> {
    let mut out = Vec::new();
    for raw_line in jsonl.lines() {
        let line = raw_line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(map) = obj.as_object() else {
            continue;
        };

        let Some(timestamp_epoch_ms) = extract_journal_timestamp_ms(map) else {
            continue;
        };
        let prio = extract_journal_u8(map.get("PRIORITY")).unwrap_or(6);
        let severity = match prio {
            0..=2 => "critical",
            3 => "error",
            4 => "warning",
            _ => "info",
        }
        .to_string();

        let source = first_non_empty_json_str(
            map,
            &[
                "SYSLOG_IDENTIFIER",
                "_SYSTEMD_UNIT",
                "_SYSTEMD_USER_UNIT",
                "_COMM",
            ],
        )
        .unwrap_or_else(|| "journal".to_string());

        let event_id = first_non_empty_json_str(map, &["MESSAGE_ID", "ERRNO"]);
        let raw_msg = extract_journal_message(map.get("MESSAGE"))
            .unwrap_or_else(|| format!("{source} priority {prio} journal event"));
        let summary = normalize_log_summary(&raw_msg);
        if summary.is_empty() {
            continue;
        }
        let details = normalize_log_details(&raw_msg);
        let transport = map
            .get("_TRANSPORT")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let category = classify_linux_log_category(&source, transport, &summary);

        out.push(LogEventEntry {
            timestamp_epoch_ms,
            timestamp_iso: epoch_ms_to_iso8601_utc(timestamp_epoch_ms),
            severity,
            source,
            event_id,
            category,
            summary,
            details,
            artifact_path: None,
        });
    }
    out
}

/// Parses a macOS DiagnosticReports `.ips` report from a bounded UTF-8 prefix.
///
/// Strictly parses line 1 (compact JSON header) via `serde_json` and extracts body fields
/// (`procPath`, `exception`, `termination`, `asi`) best-effort even when the `64 KiB` prefix
/// truncates a multi-megabyte stack dump body.
pub fn parse_macos_ips_report(
    prefix_text: &str,
    artifact_path: Option<&str>,
    fallback_epoch_ms: Option<u64>,
) -> Option<LogEventEntry> {
    let trimmed = prefix_text.trim_start_matches('\u{feff}').trim_start();
    let (header_line, body_rest) = match trimmed.split_once('\n') {
        Some((h, rest)) => (h.trim(), rest.trim_start()),
        None => (trimmed.trim(), ""),
    };
    if !header_line.starts_with('{') {
        return None;
    }

    let header_val: serde_json::Value = serde_json::from_str(header_line).ok()?;
    let header_obj = header_val.as_object()?;

    let bug_type = header_obj
        .get("bug_type")
        .and_then(|v| match v {
            serde_json::Value::String(s) => Some(s.trim().to_string()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.is_empty());

    let app_name = first_non_empty_json_str(header_obj, &["app_name", "name", "procName"])
        .or_else(|| {
            artifact_path.and_then(|p| {
                std::path::Path::new(p)
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
            })
        })
        .unwrap_or_else(|| "macos_diagnostic".to_string());

    let timestamp_epoch_ms = header_obj
        .get("timestamp")
        .and_then(|v| v.as_str())
        .and_then(parse_timestamp_to_epoch_ms)
        .or(fallback_epoch_ms)?;

    let is_kernel_or_panic = matches!(bug_type.as_deref(), Some("210" | "110" | "288" | "115"));
    let category = if is_kernel_or_panic {
        LogEventCategory::BootWarning
    } else {
        LogEventCategory::CrashDump
    };
    let severity = if is_kernel_or_panic {
        "critical"
    } else {
        "error"
    }
    .to_string();

    let (exc_summary, proc_path, extra_detail) = extract_ips_body_details(body_rest);
    let headline = match (&exc_summary, is_kernel_or_panic) {
        (Some(exc), true) => format!("macOS panic/watchdog report for {app_name} ({exc})"),
        (Some(exc), false) => format!("{app_name} crashed ({exc})"),
        (None, true) => format!("macOS panic/watchdog report for {app_name}"),
        (None, false) => format!("{app_name} crash report (.ips)"),
    };

    let mut detail_parts = Vec::new();
    detail_parts.push(headline.clone());
    if let Some(bt) = &bug_type {
        detail_parts.push(format!("bug_type={bt}"));
    }
    if let Some(pp) = proc_path {
        detail_parts.push(format!("procPath={pp}"));
    }
    if let Some(ed) = extra_detail {
        detail_parts.push(ed);
    }

    Some(LogEventEntry {
        timestamp_epoch_ms,
        timestamp_iso: epoch_ms_to_iso8601_utc(timestamp_epoch_ms),
        severity,
        source: app_name,
        event_id: bug_type,
        category,
        summary: normalize_log_summary(&headline),
        details: normalize_log_details(&detail_parts.join("; ")),
        artifact_path: artifact_path.map(ToString::to_string),
    })
}

/// Parses a legacy plain-text macOS `.crash` / `.panic` report header.
pub fn parse_macos_crash_report(
    prefix_text: &str,
    artifact_path: Option<&str>,
    fallback_epoch_ms: Option<u64>,
) -> Option<LogEventEntry> {
    let mut process: Option<String> = None;
    let mut proc_path: Option<String> = None;
    let mut date_time: Option<String> = None;
    let mut exception_type: Option<String> = None;
    let mut termination_reason: Option<String> = None;
    let mut is_panic = false;

    for raw_line in prefix_text.lines().take(120) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("panic(cpu ") || line.contains("Kernel Extensions in backtrace") {
            is_panic = true;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "Process" if process.is_none() => {
                let clean = val.split('[').next().unwrap_or(val).trim();
                if !clean.is_empty() {
                    process = Some(clean.to_string());
                }
            }
            "Path" if proc_path.is_none() => proc_path = Some(val.to_string()),
            "Date/Time" if date_time.is_none() => date_time = Some(val.to_string()),
            "Exception Type" if exception_type.is_none() => exception_type = Some(val.to_string()),
            "Termination Reason" if termination_reason.is_none() => {
                termination_reason = Some(val.to_string())
            }
            _ => {}
        }
    }

    if process.is_none() && exception_type.is_none() && date_time.is_none() && !is_panic {
        return None;
    }

    let timestamp_epoch_ms = date_time
        .as_deref()
        .and_then(parse_timestamp_to_epoch_ms)
        .or(fallback_epoch_ms)?;

    let source = process
        .or_else(|| {
            if is_panic {
                Some("kernel_panic".to_string())
            } else {
                artifact_path.and_then(|p| {
                    std::path::Path::new(p)
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                })
            }
        })
        .unwrap_or_else(|| "macos_crash".to_string());

    let category = if is_panic {
        LogEventCategory::BootWarning
    } else {
        LogEventCategory::CrashDump
    };
    let severity = if is_panic { "critical" } else { "error" }.to_string();

    let reason_label = match (&exception_type, &termination_reason) {
        (Some(e), Some(t)) => format!("{e}; {t}"),
        (Some(e), None) => e.clone(),
        (None, Some(t)) => t.clone(),
        (None, None) => "crash diagnostic report".to_string(),
    };
    let headline = if is_panic {
        format!("macOS kernel panic ({reason_label})")
    } else {
        format!("{source} crashed ({reason_label})")
    };

    let mut details = headline.clone();
    if let Some(pp) = proc_path {
        details.push_str(&format!("; Path={pp}"));
    }

    Some(LogEventEntry {
        timestamp_epoch_ms,
        timestamp_iso: epoch_ms_to_iso8601_utc(timestamp_epoch_ms),
        severity,
        source,
        event_id: None,
        category,
        summary: normalize_log_summary(&headline),
        details: normalize_log_details(&details),
        artifact_path: artifact_path.map(ToString::to_string),
    })
}

fn parse_single_wevtutil_event(event_xml: &str) -> Option<LogEventEntry> {
    let system_block = extract_xml_tag_body(event_xml, "System")?;
    let provider = extract_xml_tag_attr(system_block, "Provider", "Name")
        .map(|s| unescape_xml(&s))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "WindowsEventLog".to_string());

    let event_id = extract_xml_tag_body(system_block, "EventID")
        .map(|s| unescape_xml(s.trim()))
        .filter(|s| !s.is_empty());

    let level_num: u8 = extract_xml_tag_body(system_block, "Level")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(4);
    let severity = match level_num {
        1 => "critical",
        2 => "error",
        3 => "warning",
        _ => "info",
    }
    .to_string();

    let sys_time = extract_xml_tag_attr(system_block, "TimeCreated", "SystemTime")?;
    let timestamp_epoch_ms = parse_timestamp_to_epoch_ms(&sys_time)?;
    let channel = extract_xml_tag_body(system_block, "Channel")
        .map(|s| unescape_xml(s.trim()))
        .unwrap_or_default();

    let rendered_msg = extract_xml_tag_body(event_xml, "RenderingInfo")
        .and_then(|ri| extract_xml_tag_body(ri, "Message"))
        .map(unescape_xml)
        .filter(|s| !s.trim().is_empty());

    let fallback_data = if rendered_msg.is_none() {
        extract_xml_tag_body(event_xml, "EventData").map(collect_event_data_text)
    } else {
        None
    };

    let full_text = rendered_msg
        .or_else(|| fallback_data.filter(|s| !s.is_empty()))
        .unwrap_or_else(|| match &event_id {
            Some(id) => format!("{provider} EventID {id} ({channel})"),
            None => format!("{provider} event ({channel})"),
        });

    let category = classify_windows_event_category(&provider, event_id.as_deref(), &channel);
    let summary = normalize_log_summary(&full_text);
    if summary.is_empty() {
        return None;
    }

    Some(LogEventEntry {
        timestamp_epoch_ms,
        timestamp_iso: epoch_ms_to_iso8601_utc(timestamp_epoch_ms),
        severity,
        source: provider,
        event_id,
        category,
        summary,
        details: normalize_log_details(&full_text),
        artifact_path: None,
    })
}

fn classify_windows_event_category(
    provider: &str,
    event_id: Option<&str>,
    channel: &str,
) -> LogEventCategory {
    let p_lower = provider.to_ascii_lowercase();
    if p_lower.contains("kernel-power")
        || p_lower.contains("kernel-boot")
        || p_lower.contains("whea-logger")
        || p_lower.contains("bugcheck")
        || p_lower.contains("wer-systemerrorreporting")
    {
        return LogEventCategory::BootWarning;
    }
    if channel.eq_ignore_ascii_case("System")
        && matches!(
            event_id,
            Some("41" | "1001" | "1074" | "6005" | "6006" | "6008")
        )
    {
        return LogEventCategory::BootWarning;
    }
    LogEventCategory::OsError
}

fn classify_linux_log_category(source: &str, transport: &str, summary: &str) -> LogEventCategory {
    let src_lower = source.to_ascii_lowercase();
    let sum_lower = summary.to_ascii_lowercase();
    if transport.eq_ignore_ascii_case("kernel")
        || src_lower == "kernel"
        || src_lower.starts_with("systemd-boot")
        || src_lower.starts_with("systemd-fsck")
        || src_lower.starts_with("systemd-modules-load")
        || sum_lower.contains("unclean shutdown")
        || sum_lower.contains("acpi bios error")
    {
        LogEventCategory::BootWarning
    } else {
        LogEventCategory::OsError
    }
}

fn find_tag_open(haystack: &str, tag_name: &str) -> Option<usize> {
    let needle = format!("<{tag_name}");
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(&needle) {
        let abs = offset + pos;
        let next_byte = haystack.as_bytes().get(abs + needle.len()).copied();
        if matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            return Some(abs);
        }
        offset = abs + needle.len();
    }
    None
}

fn extract_xml_tag_body<'a>(xml: &'a str, tag_name: &str) -> Option<&'a str> {
    let start = find_tag_open(xml, tag_name)?;
    let after_open = &xml[start + 1 + tag_name.len()..];
    let gt_pos = after_open.find('>')?;
    let tag_head = &after_open[..gt_pos];
    if tag_head.trim_end().ends_with('/') {
        return None;
    }
    let content_start = &after_open[gt_pos + 1..];
    let close_tag = format!("</{tag_name}>");
    let end_pos = content_start.find(&close_tag)?;
    Some(&content_start[..end_pos])
}

fn extract_xml_tag_attr(xml: &str, tag_name: &str, attr_name: &str) -> Option<String> {
    let start = find_tag_open(xml, tag_name)?;
    let after_open = &xml[start + 1 + tag_name.len()..];
    let gt_pos = after_open.find('>')?;
    let attrs = &after_open[..gt_pos];
    extract_attr_from_fragment(attrs, attr_name)
}

fn extract_attr_from_fragment(attrs: &str, attr_name: &str) -> Option<String> {
    let mut rest = attrs;
    while !rest.is_empty() {
        rest = rest.trim_start();
        let eq_pos = rest.find('=')?;
        let key = rest[..eq_pos].trim();
        let after_eq = rest[eq_pos + 1..].trim_start();
        let quote = after_eq.as_bytes().first().copied()?;
        if quote != b'\'' && quote != b'"' {
            return None;
        }
        let val_slice = &after_eq[1..];
        let end_q = val_slice.find(quote as char)?;
        if key.eq_ignore_ascii_case(attr_name) {
            return Some(val_slice[..end_q].to_string());
        }
        rest = &val_slice[end_q + 1..];
    }
    None
}

fn collect_event_data_text(event_data_xml: &str) -> String {
    let mut items = Vec::new();
    let mut rest = event_data_xml;
    while let Some(pos) = find_tag_open(rest, "Data") {
        let after = &rest[pos + 5..];
        let Some(gt) = after.find('>') else {
            break;
        };
        let head = &after[..gt];
        if head.trim_end().ends_with('/') {
            rest = &after[gt + 1..];
            continue;
        }
        let body_and_more = &after[gt + 1..];
        let Some(end) = body_and_more.find("</Data>") else {
            break;
        };
        let val = unescape_xml(body_and_more[..end].trim());
        if !val.is_empty() {
            if let Some(name) = extract_attr_from_fragment(head, "Name") {
                items.push(format!("{name}={val}"));
            } else {
                items.push(val);
            }
        }
        rest = &body_and_more[end + "</Data>".len()..];
    }
    items.join(", ")
}

fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        if let Some(semi) = after_amp.find(';') {
            let entity = &after_amp[..semi];
            let decoded = match entity {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after_amp[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

fn extract_journal_timestamp_ms(map: &serde_json::Map<String, serde_json::Value>) -> Option<u64> {
    let val = map
        .get("__REALTIME_TIMESTAMP")
        .or_else(|| map.get("_SOURCE_REALTIME_TIMESTAMP"))?;
    let usec: u64 = match val {
        serde_json::Value::String(s) => s.trim().parse().ok()?,
        serde_json::Value::Number(n) => n.as_u64()?,
        _ => return None,
    };
    Some(usec / 1000)
}

fn extract_journal_u8(val: Option<&serde_json::Value>) -> Option<u8> {
    match val? {
        serde_json::Value::String(s) => s.trim().parse().ok(),
        serde_json::Value::Number(n) => n.as_u64().and_then(|v| u8::try_from(v).ok()),
        _ => None,
    }
}

fn extract_journal_message(val: Option<&serde_json::Value>) -> Option<String> {
    match val? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(arr) => {
            let mut bytes = Vec::with_capacity(arr.len());
            for item in arr {
                let b = u8::try_from(item.as_u64()?).ok()?;
                bytes.push(b);
            }
            Some(String::from_utf8_lossy(&bytes).into_owned())
        }
        _ => None,
    }
}

fn first_non_empty_json_str(
    map: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<String> {
    for key in keys {
        if let Some(s) = map.get(*key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_ips_body_details(body_rest: &str) -> (Option<String>, Option<String>, Option<String>) {
    if body_rest.is_empty() {
        return (None, None, None);
    }

    // Fast path: full JSON body fits within the bounded read buffer.
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body_rest)
    {
        let proc_path = first_non_empty_json_str(&map, &["procPath"]);
        let exc = map.get("exception").and_then(format_ips_exception_obj);
        let term = map.get("termination").and_then(format_ips_termination_obj);
        let combined_exc = combine_opt_parts(exc, term);
        let asi = map.get("asi").and_then(format_ips_asi_obj);
        return (combined_exc, proc_path, asi);
    }

    // Truncated body fallback: extract balanced JSON sub-objects / string values from the prefix.
    let proc_path = extract_json_string_field_best_effort(body_rest, "procPath");
    let exc = extract_json_subobject_best_effort(body_rest, "exception")
        .and_then(|v| format_ips_exception_obj(&v));
    let term = extract_json_subobject_best_effort(body_rest, "termination")
        .and_then(|v| format_ips_termination_obj(&v));
    let asi =
        extract_json_subobject_best_effort(body_rest, "asi").and_then(|v| format_ips_asi_obj(&v));
    (combine_opt_parts(exc, term), proc_path, asi)
}

fn combine_opt_parts(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (Some(x), Some(y)) => Some(format!("{x}; {y}")),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn format_ips_exception_obj(val: &serde_json::Value) -> Option<String> {
    let obj = val.as_object()?;
    let exc_type = first_non_empty_json_str(obj, &["type"]);
    let signal = first_non_empty_json_str(obj, &["signal"]);
    let subtype = first_non_empty_json_str(obj, &["subtype"]);
    let mut parts = Vec::new();
    if let Some(t) = exc_type {
        parts.push(t);
    }
    if let Some(sig) = signal {
        parts.push(sig);
    }
    if let Some(sub) = subtype {
        parts.push(sub);
    }
    (!parts.is_empty()).then(|| parts.join(" / "))
}

fn format_ips_termination_obj(val: &serde_json::Value) -> Option<String> {
    let obj = val.as_object()?;
    let indicator = first_non_empty_json_str(obj, &["indicator", "reasons"]);
    let namespace = first_non_empty_json_str(obj, &["namespace"]);
    let code = obj.get("code").and_then(|v| match v {
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    });
    match (indicator, namespace, code) {
        (Some(ind), _, _) => Some(ind),
        (None, Some(ns), Some(c)) => Some(format!("{ns} code {c}")),
        (None, Some(ns), None) => Some(ns),
        _ => None,
    }
}

fn format_ips_asi_obj(val: &serde_json::Value) -> Option<String> {
    let obj = val.as_object()?;
    for (_k, arr_val) in obj {
        if let Some(arr) = arr_val.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

fn find_json_field_value_start<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search = text;
    while let Some(idx) = search.find(&needle) {
        let after_key = search[idx + needle.len()..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            return Some(after_colon.trim_start());
        }
        search = &search[idx + needle.len()..];
    }
    None
}

fn extract_json_string_field_best_effort(text: &str, key: &str) -> Option<String> {
    let val_start = find_json_field_value_start(text, key)?;
    if !val_start.starts_with('"') {
        return None;
    }
    let bytes = val_start.as_bytes();
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return serde_json::from_str::<String>(&val_start[..=idx]).ok();
        }
    }
    None
}

fn extract_json_subobject_best_effort(text: &str, key: &str) -> Option<serde_json::Value> {
    let val_start = find_json_field_value_start(text, key)?;
    if !val_start.starts_with('{') {
        return None;
    }
    let bytes = val_start.as_bytes();
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return serde_json::from_str(&val_start[..=idx]).ok();
                }
            }
            _ => {}
        }
    }
    None
}

fn normalize_log_summary(raw: &str) -> String {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_unicode_chars(&collapsed, MAX_LOG_SUMMARY_CHARS)
}

fn normalize_log_details(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(truncate_unicode_chars(trimmed, MAX_LOG_DETAILS_CHARS))
    }
}

fn truncate_unicode_chars(input: &str, max_chars: usize) -> String {
    let mut chars = input.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let mut short: String = collected
            .chars()
            .take(max_chars.saturating_sub(3))
            .collect();
        short.push_str("...");
        short
    } else {
        collected
    }
}

fn parse_tz_offset_ms(token: &str) -> Option<i64> {
    let bytes = token.as_bytes();
    let sign: i64 = match bytes.first().copied()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest = &token[1..];
    let (hh_str, mm_str) = if let Some((h, m)) = rest.split_once(':') {
        (h, m)
    } else if rest.len() == 4 {
        (&rest[0..2], &rest[2..4])
    } else if rest.len() == 2 {
        (rest, "00")
    } else {
        return None;
    };
    if hh_str.len() != 2 || mm_str.len() != 2 {
        return None;
    }
    let hh: u32 = hh_str.parse().ok()?;
    let mm: u32 = mm_str.parse().ok()?;
    if hh > 23 || mm > 59 {
        return None;
    }
    Some(sign * (i64::from(hh) * 3_600_000 + i64::from(mm) * 60_000))
}

fn max_days_in_month(year: i32, month: u32) -> u32 {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's proleptic Gregorian `days_from_civil` (days relative to 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Howard Hinnant's proleptic Gregorian `civil_from_days` (`1970-01-01` == `0`).
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_net_ipv6_host_endian_words_for_loopback_and_link_local() {
        // Adjustment #2 test vectors: ::1 and fe80::1
        let lo = parse_linux_proc_net_ipv6("00000000000000000000000001000000")
            .expect("should parse ::1");
        assert_eq!(lo, Ipv6Addr::LOCALHOST);
        assert_eq!(lo.to_string(), "::1");

        let link_local = parse_linux_proc_net_ipv6("000080FE000000000000000001000000")
            .expect("should parse fe80::1");
        assert_eq!(link_local.to_string(), "fe80::1");

        let tcp6_sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 424242 1 0000000000000000 100 0 0 10 0
   1: 000080FE000000000000000001000000:D385 000080FE000000000000000002000000:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 424243 1 0000000000000000 20 4 30 10 -1
";
        let rows = parse_linux_proc_net_table(tcp6_sample, SocketProtocol::Tcp, 6);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].entry.local_addr, "::1");
        assert_eq!(rows[0].entry.local_port, 8080);
        assert_eq!(rows[0].entry.remote_addr, None);
        assert_eq!(rows[0].entry.remote_port, None);
        assert_eq!(rows[0].entry.state, "listen");
        assert_eq!(rows[0].inode, 424_242);

        assert_eq!(rows[1].entry.local_addr, "fe80::1");
        assert_eq!(rows[1].entry.local_port, 0xD385);
        assert_eq!(rows[1].entry.remote_addr.as_deref(), Some("fe80::2"));
        assert_eq!(rows[1].entry.remote_port, Some(443));
        assert_eq!(rows[1].entry.state, "established");
    }

    #[test]
    fn parses_linux_proc_net_ipv4_tcp_udp_and_route_gateway() {
        let tcp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0
";
        let tcp_rows = parse_linux_proc_net_table(tcp4, SocketProtocol::Tcp, 4);
        assert_eq!(tcp_rows.len(), 1);
        assert_eq!(tcp_rows[0].entry.local_addr, "127.0.0.1");
        assert_eq!(tcp_rows[0].entry.local_port, 8080);
        assert_eq!(tcp_rows[0].entry.state, "listen");

        let udp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 22222 2 0000000000000000 0
";
        let udp_rows = parse_linux_proc_net_table(udp4, SocketProtocol::Udp, 4);
        assert_eq!(udp_rows.len(), 1);
        assert_eq!(udp_rows[0].entry.local_addr, "0.0.0.0");
        assert_eq!(udp_rows[0].entry.local_port, 5353);
        assert_eq!(udp_rows[0].entry.remote_port, None);
        assert_eq!(udp_rows[0].entry.state, "unconnected");

        let route = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
";
        assert_eq!(
            parse_linux_proc_net_route_gateway(route).as_deref(),
            Some("192.168.1.1")
        );
    }

    #[test]
    fn parses_macos_bsd_netstat_dot_ports_dual_stack_and_lsof_merge() {
        // Adjustment #3: BSD dot-separated ports & dual-stack tcp4/tcp6/tcp46/udp4/udp6/udp46
        let netstat_sample = "\
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.8080         *.*                    LISTEN
tcp6       0      0  ::1.8080               *.*                    LISTEN
tcp46      0      0  *.9090                 *.*                    LISTEN
tcp4       0      0  127.0.0.1.54321        127.0.0.1.8080         ESTABLISHED
udp4       0      0  *.8080                 *.*
udp6       0      0  fe80::1%lo0.5353       *.*
udp46      0      0  *.5353                 *.*
";
        let ns_entries = parse_macos_netstat_an(netstat_sample);
        assert_eq!(ns_entries.len(), 7);

        assert_eq!(ns_entries[0].protocol, SocketProtocol::Tcp);
        assert_eq!(ns_entries[0].ip_version, 4);
        assert_eq!(ns_entries[0].local_addr, "127.0.0.1");
        assert_eq!(ns_entries[0].local_port, 8080);
        assert_eq!(ns_entries[0].remote_port, None);
        assert_eq!(ns_entries[0].state, "listen");

        assert_eq!(ns_entries[1].ip_version, 6);
        assert_eq!(ns_entries[1].local_addr, "::1");
        assert_eq!(ns_entries[1].local_port, 8080);
        assert_eq!(ns_entries[1].state, "listen");

        assert_eq!(ns_entries[2].ip_version, 6);
        assert_eq!(ns_entries[2].local_addr, "::");
        assert_eq!(ns_entries[2].local_port, 9090);
        assert_eq!(ns_entries[2].state, "listen");

        assert_eq!(ns_entries[3].local_port, 54321);
        assert_eq!(ns_entries[3].remote_addr.as_deref(), Some("127.0.0.1"));
        assert_eq!(ns_entries[3].remote_port, Some(8080));
        assert_eq!(ns_entries[3].state, "established");

        assert_eq!(ns_entries[4].protocol, SocketProtocol::Udp);
        assert_eq!(ns_entries[4].local_addr, "0.0.0.0");
        assert_eq!(ns_entries[4].local_port, 8080);
        assert_eq!(ns_entries[4].remote_port, None);
        assert_eq!(ns_entries[4].state, "unconnected");

        assert_eq!(ns_entries[5].ip_version, 6);
        assert_eq!(ns_entries[5].local_addr, "fe80::1");
        assert_eq!(ns_entries[5].local_port, 5353);
        assert_eq!(ns_entries[5].remote_port, None);

        assert_eq!(ns_entries[6].ip_version, 6);
        assert_eq!(ns_entries[6].local_addr, "::");
        assert_eq!(ns_entries[6].local_port, 5353);

        let lsof_sample = "\
p4321
cpython3.12
f4
tIPv4
PTCP
n127.0.0.1:8080
TST=LISTEN
f5
tIPv6
PUDP
n[fe80::1%lo0]:5353
";
        let lsof_entries = parse_macos_lsof_sockets(lsof_sample);
        assert_eq!(lsof_entries.len(), 2);
        assert_eq!(lsof_entries[0].pid, Some(4321));
        assert_eq!(lsof_entries[0].process_name.as_deref(), Some("python3.12"));
        assert_eq!(lsof_entries[0].local_port, 8080);
        assert_eq!(lsof_entries[1].local_addr, "fe80::1");
        assert_eq!(lsof_entries[1].local_port, 5353);

        let (merged, has_foreign) = merge_macos_lsof_and_netstat(lsof_entries, ns_entries);
        assert!(has_foreign);
        let owned_tcp = merged
            .iter()
            .find(|e| {
                e.protocol == SocketProtocol::Tcp
                    && e.local_addr == "127.0.0.1"
                    && e.local_port == 8080
            })
            .expect("merged listening tcp4");
        assert_eq!(owned_tcp.pid, Some(4321));
        assert_eq!(owned_tcp.process_name.as_deref(), Some("python3.12"));
    }

    #[test]
    fn parses_macos_ioreg_plists_resolv_conf_and_windows_lastwake() {
        let battery_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
  <dict>
    <key>ExternalConnected</key>
    <true/>
    <key>BatteryInstalled</key>
    <true/>
    <key>IsCharging</key>
    <false/>
    <key>FullyCharged</key>
    <true/>
    <key>AppleRawCurrentCapacity</key>
    <integer>4500</integer>
    <key>AppleRawMaxCapacity</key>
    <integer>4500</integer>
    <key>DesignCapacity</key>
    <integer>5000</integer>
    <key>Voltage</key>
    <integer>12000</integer>
    <key>CycleCount</key>
    <integer>145</integer>
    <key>DeviceName</key>
    <string>bq20z451</string>
  </dict>
</array>
</plist>"#;
        let bat = parse_macos_ioreg_smart_battery_plist(battery_xml).expect("valid battery plist");
        assert_eq!(bat.external_connected, Some(true));
        assert!(bat.battery_installed);
        assert_eq!(bat.cycle_count, Some(145));
        assert_eq!(bat.design_capacity_raw, Some(5000));
        assert_eq!(bat.voltage_mv, Some(12000));

        let wake_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
  <dict>
    <key>Wake Reason</key>
    <string>EC.LidOpen (User)</string>
    <key>Wake Type</key>
    <string>UserActivity Assertion</string>
  </dict>
</array>
</plist>"#;
        let wakes = parse_macos_ioreg_wake_events_plist(wake_xml);
        assert_eq!(wakes.len(), 1);
        assert_eq!(wakes[0].reason, "EC.LidOpen (User)");
        assert_eq!(
            wakes[0].wake_type.as_deref(),
            Some("UserActivity Assertion")
        );

        let resolv = "# comment\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 1.1.1.1\n";
        assert_eq!(parse_resolv_conf_dns(resolv), vec!["1.1.1.1", "8.8.8.8"]);

        let lastwake_zero = "Wake History Count - 0\r\n";
        assert!(parse_windows_powercfg_lastwake(lastwake_zero).is_empty());

        let lastwake_one = "\
Wake History Count - 1
Wake History [0]
  Wake Source Count - 1
  Wake Source [0]
    Type: Device
    Instance Path: ACPI\\PNP0C0C\\2&daba3ff&0
    Friendly Name: ACPI Power Button
";
        let parsed_wakes = parse_windows_powercfg_lastwake(lastwake_one);
        assert_eq!(parsed_wakes.len(), 1);
        assert_eq!(parsed_wakes[0].wake_type.as_deref(), Some("Device"));
        assert!(parsed_wakes[0].reason.contains("ACPI"));

        let route_macos = "   route to: default\ndestination: default\n    gateway: 192.168.1.254\n  interface: en0\n";
        assert_eq!(
            parse_macos_route_default_gateway(route_macos).as_deref(),
            Some("192.168.1.254")
        );
        let scutil_sample = "resolver #1\n  nameserver[0] : 9.9.9.9\n  nameserver[1] : 1.1.1.1\n";
        assert_eq!(
            parse_macos_scutil_dns(scutil_sample),
            vec!["9.9.9.9", "1.1.1.1"]
        );
        assert_eq!(
            parse_macos_pmset_power_source("Now drawing from 'AC Power'\n"),
            PowerSource::Ac
        );
        assert_eq!(
            parse_macos_pmset_power_source("Now drawing from 'Battery Power'\n"),
            PowerSource::Battery
        );
        assert_eq!(
            parse_macos_pmset_active_plan("System-wide power settings:\n lowpowermode         1\n")
                .as_deref(),
            Some("Low Power Mode")
        );
    }

    #[test]
    fn parses_timestamps_across_iso_space_separators_and_timezone_offsets() {
        assert_eq!(epoch_ms_to_iso8601_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            parse_timestamp_to_epoch_ms("1970-01-01T00:00:00.000Z"),
            Some(0)
        );
        // Leap day 2024-02-29
        let leap = parse_timestamp_to_epoch_ms("2024-02-29T12:34:56.7891234Z")
            .expect("leap day timestamp");
        assert_eq!(epoch_ms_to_iso8601_utc(leap), "2024-02-29T12:34:56.789Z");

        // macOS space separator + +0000 / -0500 / +05:30 offsets
        let utc_ref = parse_timestamp_to_epoch_ms("2026-12-14T10:00:00.250Z").unwrap();
        assert_eq!(
            parse_timestamp_to_epoch_ms("2026-12-14 10:00:00.25 +0000"),
            Some(utc_ref)
        );
        assert_eq!(
            parse_timestamp_to_epoch_ms("2026-12-14 15:30:00.250 +05:30"),
            Some(utc_ref)
        );
        assert_eq!(
            parse_timestamp_to_epoch_ms("2026-12-14 05:00:00.250 -0500"),
            Some(utc_ref)
        );
        // Invalid calendar day rejected
        assert_eq!(parse_timestamp_to_epoch_ms("2025-02-29T00:00:00Z"), None);
    }

    #[test]
    fn parses_windows_wevtutil_concatenated_events_and_linux_journal_jsonl() {
        let wevt_sample = "\
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-Power' Guid='{331C3B3A}'/><EventID>41</EventID><Level>1</Level><TimeCreated SystemTime='2026-12-14T14:00:00.5000000Z'/><Channel>System</Channel></System><RenderingInfo Culture='en-US'><Message>The system has rebooted without cleanly shutting down first &amp; power was lost.</Message></RenderingInfo></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name=\"Application Error\"/><EventID Qualifiers='0'>1000</EventID><Level>2</Level><TimeCreated SystemTime=\"2026-12-14T15:00:00.000Z\"/><Channel>Application</Channel></System><EventData><Data Name='AppName'>worker.exe</Data><Data Name='ExceptionCode'>c0000005</Data></EventData></Event>";

        let events = parse_windows_wevtutil_xml(wevt_sample);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].severity, "critical");
        assert_eq!(events[0].category, LogEventCategory::BootWarning);
        assert_eq!(events[0].event_id.as_deref(), Some("41"));
        assert!(events[0].summary.contains("& power was lost"));

        assert_eq!(events[1].severity, "error");
        assert_eq!(events[1].category, LogEventCategory::OsError);
        assert_eq!(events[1].source, "Application Error");
        assert!(events[1].summary.contains("AppName=worker.exe"));

        let journal_sample = "\
-- Logs begin at Sun 2026-12-14 --
{\"__REALTIME_TIMESTAMP\":\"1797339200123000\",\"PRIORITY\":\"3\",\"SYSLOG_IDENTIFIER\":\"sshd\",\"MESSAGE\":\"Failed bind on port 22\"}
{\"__REALTIME_TIMESTAMP\":\"1797339205000000\",\"PRIORITY\":\"4\",\"_TRANSPORT\":\"kernel\",\"SYSLOG_IDENTIFIER\":\"kernel\",\"MESSAGE\":[65,67,80,73,32,66,73,79,83,32,69,114,114,111,114]}
";
        let j_events = parse_linux_journalctl_jsonl(journal_sample);
        assert_eq!(j_events.len(), 2);
        assert_eq!(j_events[0].severity, "error");
        assert_eq!(j_events[0].category, LogEventCategory::OsError);
        assert_eq!(j_events[0].source, "sshd");
        assert_eq!(j_events[0].timestamp_epoch_ms, 1_797_339_200_123);

        assert_eq!(j_events[1].severity, "warning");
        assert_eq!(j_events[1].category, LogEventCategory::BootWarning);
        assert_eq!(j_events[1].summary, "ACPI BIOS Error");
    }

    #[test]
    fn parses_macos_ips_with_truncated_64k_body_and_legacy_crash_files() {
        // Adjustment #2: header on line 1 + truncated huge body on line 2+
        let padding = "x".repeat(70_000);
        let truncated_ips = format!(
            "{{\"app_name\":\"RenderStudio\",\"timestamp\":\"2026-12-14 15:30:00.00 -0500\",\"bug_type\":\"309\",\"os_version\":\"macOS 15.2\"}}\n\
{{\"procPath\":\"/Applications/RenderStudio.app/Contents/MacOS/RenderStudio\",\"exception\":{{\"type\":\"EXC_BAD_ACCESS\",\"signal\":\"SIGSEGV\",\"subtype\":\"KERN_INVALID_ADDRESS\"}},\"termination\":{{\"namespace\":\"SIGNAL\",\"code\":11,\"indicator\":\"Segmentation fault: 11\"}},\"threads\":[{{\"frames\":[\"{padding}"
        );
        let prefix_64k = &truncated_ips[..65_536];
        let parsed = parse_macos_ips_report(
            prefix_64k,
            Some("/Users/dev/Library/Logs/DiagnosticReports/RenderStudio.ips"),
            None,
        )
        .expect("should parse line-1 header and best-effort body fields despite 64K truncation");

        assert_eq!(parsed.source, "RenderStudio");
        assert_eq!(parsed.category, LogEventCategory::CrashDump);
        assert_eq!(parsed.severity, "error");
        assert_eq!(parsed.event_id.as_deref(), Some("309"));
        assert!(parsed.summary.contains("EXC_BAD_ACCESS"));
        assert!(parsed.summary.contains("SIGSEGV"));
        assert!(parsed.summary.contains("Segmentation fault: 11"));
        assert!(parsed
            .details
            .as_deref()
            .unwrap()
            .contains("/Applications/RenderStudio.app"));

        let legacy_crash = "\
Process:               AudioEngine [9821]
Path:                  /usr/local/bin/AudioEngine
Date/Time:             2026-12-14 12:15:30.500 +0000
Exception Type:        EXC_CRASH (SIGABRT)
Termination Reason:    Namespace DYLD, Code 1 Library missing
";
        let crash_entry = parse_macos_crash_report(
            legacy_crash,
            Some("/Users/dev/Library/Logs/DiagnosticReports/AudioEngine.crash"),
            None,
        )
        .expect("should parse legacy .crash header");
        assert_eq!(crash_entry.source, "AudioEngine");
        assert_eq!(crash_entry.category, LogEventCategory::CrashDump);
        assert!(crash_entry.summary.contains("EXC_CRASH (SIGABRT)"));
    }
}
