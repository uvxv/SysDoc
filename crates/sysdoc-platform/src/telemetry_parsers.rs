//! Platform-independent pure-Rust parsers for OS telemetry formats (Phase 5A).
//!
//! Contains zero target-OS conditional compilation attributes so Linux (`/proc/net/*`, `/etc/resolv.conf`),
//! macOS (`lsof -F`, BSD `netstat -an`, `route -n get default`, `scutil --dns`, `ioreg` XML `plist`),
//! and Windows (`powercfg /lastwake`) parsers compile, pass `clippy -D warnings`, and run unit tests
//! across all host operating systems.

use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sysdoc_core::{NetworkConnectionEntry, PowerSource, SocketProtocol, WakeEventEntry};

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
}
