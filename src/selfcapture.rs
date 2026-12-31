//! Self-capture routing mitigation (SELFCAPTURE-ROUTE-001, closing the
//! original overlay self-capture bug, renamed `TUN-CAPTURE-001`).
//!
//! Every tetron node's TUN device installs an OS subnet route (e.g.
//! `10.88.0.0/24 -> tetron-4888f52f`) that iroh does not know is virtual, so it can
//! offer a peer's own overlay IP as a direct-dial candidate; any peer
//! sharing that same subnet route locally swallows the resulting packet
//! into its own kernel/tetron forwarder instead of ever reaching the real
//! remote host. The fix routes iroh's own outbound traffic -- identified by
//! its one fixed source port, daemon-wide since one shared `Endpoint` serves
//! every joined network -- around every overlay subnet route, regardless of
//! how many networks are joined.
//!
//! Applied once, daemon-wide, at daemon startup (`bootstrap::run_daemon`),
//! not at `tetron install` -- `ip rule`/`pf` state is runtime kernel state
//! that does not survive a reboot. Idempotent and fail-open: a missing tool
//! or failed command logs a warning and the daemon starts normally
//! regardless, since this is a best-effort mitigation, not a correctness
//! requirement. Torn down only at `tetron uninstall` (see [`teardown`]).

/// Apply the mitigation for the current listen port. Called once at daemon
/// startup, before any TUN device exists. `enabled` is the resolved
/// `tetron config` `selfcapture-mitigation` value (default `true`); when
/// `false`, any previously-applied rule/anchor from an earlier run is torn
/// down instead -- disabling the setting must fully undo it, not just stop
/// re-applying it, or a user who turns it off after running with it on would
/// be stuck with a stale rule they can no longer see reflected in config.
pub fn apply(listen_port: u16, enabled: bool) {
    if !enabled {
        tracing::debug!(
            "self-capture routing mitigation disabled by config; removing any existing state"
        );
        imp::teardown_inner();
        return;
    }
    if let Err(e) = imp::apply_inner(listen_port) {
        tracing::warn!(
            error = %e,
            "self-capture routing mitigation failed to apply; continuing without it"
        );
    } else {
        tracing::debug!(listen_port, "self-capture routing mitigation applied");
    }
}

/// Remove the mitigation entirely. Called only from `tetron uninstall`, not
/// on ordinary `tetron stop`/restart (mirrors TUN devices themselves, which
/// are likewise not torn down except on actual network leave/nuke).
pub fn teardown() {
    imp::teardown_inner();
}

/// Keep tetron's own socket off `subnet`, the overlay range of a network whose
/// TUN just came up (SELFCAPTURE-ROUTE-002). Does nothing when the mitigation
/// is disabled; a failure is logged, never returned.
pub fn shield(subnet: crate::membership::Subnet) {
    if !crate::config::selfcapture_mitigation_enabled() {
        return;
    }
    if let Err(e) = imp::shield_inner(subnet) {
        tracing::warn!(error = %e, "could not keep tetron's own traffic off the overlay subnet; continuing");
    }
}

/// Undo [`shield`] when the network goes on standby or is left.
pub fn unshield(subnet: crate::membership::Subnet) {
    imp::unshield_inner(subnet);
}

#[cfg(target_os = "linux")]
mod imp {
    use std::process::Command;

    use anyhow::{Context, Result, bail};

    use crate::membership::Subnet;

    /// Tetron's own routing table: one `unreachable` route per active overlay
    /// subnet. Distinct from the reserved local/main/default tables
    /// (255/254/253) and high enough to be unlikely to collide with another
    /// tool. Nothing but tetron writes to it, so a rule that looks it up is
    /// always one of ours.
    const TABLE: &str = "52369";

    pub(super) fn apply_inner(listen_port: u16) -> Result<()> {
        // Start clean: a rule may be left from an earlier run with another
        // port, or from a version that used another priority.
        teardown_inner();
        // Just before main, so that main's overlay route can not match first.
        let priority = main_rule_priority(&rule_list()?).saturating_sub(1);
        run_ip(&[
            "rule",
            "add",
            "ipproto",
            "udp",
            "sport",
            &listen_port.to_string(),
            "table",
            TABLE,
            "priority",
            &priority.to_string(),
        ])
    }

    pub(super) fn teardown_inner() {
        let count = rule_list().map(|l| own_rule_count(&l)).unwrap_or(0);
        // Each `del` removes the first rule that matches.
        for _ in 0..count {
            let _ = run_ip(&["rule", "del", "table", TABLE]);
        }
        // Fails when the table does not exist, which is just as well.
        let _ = Command::new("ip")
            .args(["route", "flush", "table", TABLE])
            .output();
    }

    pub(super) fn shield_inner((base, prefix): Subnet) -> Result<()> {
        // `replace` instead of `add`: a repeated activation is fine.
        run_ip(&[
            "route",
            "replace",
            "unreachable",
            &format!("{base}/{prefix}"),
            "table",
            TABLE,
        ])
    }

    pub(super) fn unshield_inner((base, prefix): Subnet) {
        // Absent when the mitigation is off or the network was on standby.
        let _ = Command::new("ip")
            .args(["route", "del", "unreachable", &format!("{base}/{prefix}")])
            .args(["table", TABLE])
            .output();
    }

    fn rule_list() -> Result<String> {
        let out = Command::new("ip")
            .args(["rule", "list"])
            .output()
            .context("run `ip rule list`")?;
        anyhow::ensure!(out.status.success(), "`ip rule list` failed");
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The priority of the first rule that sends everything to the main table.
    /// 32766 is the kernel's default, used if there is no such rule.
    pub(super) fn main_rule_priority(rules: &str) -> u32 {
        rules
            .lines()
            .filter_map(|line| line.split_once(':'))
            // Exactly this: a rule with a selector or an option (for example
            // `suppress_prefixlength`) does not cover all traffic.
            .filter(|(_, rule)| rule.trim() == "from all lookup main")
            .filter_map(|(priority, _)| priority.trim().parse().ok())
            .min()
            .unwrap_or(32766)
    }

    /// How many rules look up tetron's table, whatever their priority or port.
    pub(super) fn own_rule_count(rules: &str) -> usize {
        rules
            .lines()
            .filter(|line| {
                let mut words = line.split_whitespace();
                words.any(|w| w == "lookup") && words.next() == Some(TABLE)
            })
            .count()
    }

    fn run_ip(args: &[&str]) -> Result<()> {
        // `output`, not `status`: the error text belongs in our log.
        let out = Command::new("ip")
            .args(args)
            .output()
            .with_context(|| format!("run `ip {}`", args.join(" ")))?;
        if !out.status.success() {
            bail!(
                "`ip {}` exited with {}: {}",
                args.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use anyhow::{Context, Result, bail};

    /// Sub-anchor under the stock `nat-anchor "com.apple/*"` every macOS
    /// install already ships -- matching upstream's own already-proven
    /// `pfctl` integration in its exit-node feature. Loading a ruleset into
    /// a named anchor replaces its prior contents, so re-applying on every
    /// daemon start is naturally idempotent without a separate check-first
    /// step. Assumes `pf` itself is active, true by default on a stock,
    /// untinkered-with macOS (Apple's own built-in facilities depend on it)
    /// -- if a user has deliberately disabled `pf` globally, this load
    /// still succeeds but filters nothing until `pf` is re-enabled; tetron
    /// does not force-enable `pf` itself, since that is a much broader,
    /// system-wide action this mitigation has no business taking
    /// unilaterally.
    const ANCHOR_NAME: &str = "com.apple/tetron_selfcapture";

    pub(super) fn apply_inner(listen_port: u16) -> Result<()> {
        let (gw, dev) = default_route()?;
        let rule =
            format!("pass out proto udp from any port {listen_port} route-to ({dev} {gw})\n");
        let mut child = Command::new("pfctl")
            .args(["-a", ANCHOR_NAME, "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn pfctl")?;
        child
            .stdin
            .take()
            .context("pfctl stdin unavailable")?
            .write_all(rule.as_bytes())
            .context("write pfctl ruleset")?;
        let output = child.wait_with_output().context("wait for pfctl")?;
        if !output.status.success() {
            bail!(
                "pfctl failed to load self-capture anchor: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(())
    }

    pub(super) fn teardown_inner() {
        let _ = Command::new("pfctl")
            .args(["-a", ANCHOR_NAME, "-F", "all"])
            .status();
    }

    // The anchor covers every destination, so there is nothing per network.
    pub(super) fn shield_inner(_subnet: crate::membership::Subnet) -> Result<()> {
        Ok(())
    }

    pub(super) fn unshield_inner(_subnet: crate::membership::Subnet) {}

    /// Parses `route -n get default`'s `gateway:`/`interface:` lines.
    fn default_route() -> Result<(String, String)> {
        let out = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .context("run `route -n get default`")?;
        anyhow::ensure!(out.status.success(), "`route -n get default` failed");
        let text = String::from_utf8_lossy(&out.stdout);
        let (mut gw, mut dev) = (None, None);
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("gateway: ") {
                gw = Some(v.to_string());
            }
            if let Some(v) = line.strip_prefix("interface: ") {
                dev = Some(v.to_string());
            }
        }
        Ok((
            gw.context("no default gateway found")?,
            dev.context("no default interface found")?,
        ))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use anyhow::Result;

    // No mitigation on other platforms (e.g. Android, where the packet
    // interface is a VpnService fd with no equivalent self-capture path).
    pub(super) fn apply_inner(_listen_port: u16) -> Result<()> {
        Ok(())
    }

    pub(super) fn teardown_inner() {}

    pub(super) fn shield_inner(_subnet: crate::membership::Subnet) -> Result<()> {
        Ok(())
    }

    pub(super) fn unshield_inner(_subnet: crate::membership::Subnet) {}
}

/// SELFCAPTURE-ADVERTISE-001: true when `ip` is this node's own overlay
/// address on one of `nets` (`(my_ip, network_key)` per joined network):
/// its exact IPv4, or any IPv6 inside the network's `/56`. iroh calls this
/// (via `Builder::exclude_local_ips`, vendored Patch 8) to keep TUN
/// addresses out of the direct-address candidates it advertises.
pub fn is_own_overlay_ip<'a>(
    ip: std::net::IpAddr,
    nets: impl IntoIterator<Item = (std::net::Ipv4Addr, &'a iroh::EndpointId)>,
) -> bool {
    nets.into_iter().any(|(my_ip, key)| match ip {
        std::net::IpAddr::V4(v4) => v4 == my_ip,
        std::net::IpAddr::V6(v6) => crate::addressing::ipv6_in_network(v6, key),
    })
}

#[cfg(test)]
mod tests {
    use super::is_own_overlay_ip;
    use crate::addressing::derive_ipv6;
    use std::net::{IpAddr, Ipv4Addr};

    fn id(seed: u8) -> iroh::EndpointId {
        iroh::SecretKey::from([seed; 32]).public()
    }

    #[test]
    fn own_overlay_v4_excluded_others_kept() {
        let net = id(1);
        let nets = [(Ipv4Addr::new(10, 77, 0, 85), &net)];
        assert!(is_own_overlay_ip(
            IpAddr::V4(Ipv4Addr::new(10, 77, 0, 85)),
            nets
        ));
        // another member's overlay IP, a real LAN IP, a public IP
        for ip in [[10, 77, 0, 86], [192, 168, 1, 20], [8, 8, 8, 8]] {
            assert!(!is_own_overlay_ip(IpAddr::V4(Ipv4Addr::from(ip)), nets));
        }
    }

    #[test]
    fn overlay_v6_in_network_prefix_excluded() {
        let (net, other) = (id(1), id(2));
        let nets = [(Ipv4Addr::new(10, 77, 0, 85), &net)];
        assert!(is_own_overlay_ip(
            IpAddr::V6(derive_ipv6(&id(3), &net)),
            nets
        ));
        assert!(!is_own_overlay_ip(
            IpAddr::V6(derive_ipv6(&id(3), &other)),
            nets
        ));
        assert!(!is_own_overlay_ip("2001:db8::1".parse().unwrap(), nets));
    }

    // SELFCAPTURE-ROUTE-002: ahead of main, wherever main is.
    #[cfg(target_os = "linux")]
    #[test]
    fn main_rule_priority_is_read_from_the_system() {
        use super::imp::main_rule_priority;
        let stock = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n";
        assert_eq!(main_rule_priority(stock), 32766);
        let router = "0:\tfrom all lookup local\n32000:\tfrom all lookup main\n32766:\tfrom all lookup main\n";
        assert_eq!(main_rule_priority(router), 32000);
        // Rules that cover only part of the traffic do not count.
        let vpn = "0:\tfrom all lookup local\n5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n32764:\tfrom all lookup main suppress_prefixlength 0\n32766:\tfrom all lookup main\n";
        assert_eq!(main_rule_priority(vpn), 32766);
        assert_eq!(main_rule_priority(""), 32766);
    }

    // SELFCAPTURE-ROUTE-002: a rule left by an older version is found too.
    #[cfg(target_os = "linux")]
    #[test]
    fn own_rules_are_counted_at_any_priority() {
        use super::imp::own_rule_count;
        let rules = "0:\tfrom all lookup local\n5270:\tfrom all lookup 52\n32765:\tfrom all ipproto udp sport 43737 lookup 52369\n32766:\tfrom all lookup main\n52369:\tfrom all ipproto udp sport 43737 lookup 52369\n";
        assert_eq!(own_rule_count(rules), 2);
        assert_eq!(own_rule_count("1:\tfrom all lookup 523690\n"), 0);
    }

    #[test]
    fn no_networks_excludes_nothing() {
        assert!(!is_own_overlay_ip(
            IpAddr::V4(Ipv4Addr::new(10, 77, 0, 85)),
            []
        ));
    }
}
