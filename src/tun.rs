//! TUN device creation and I/O.
//!
//! The device is immediately split into [`TunReader`] and [`TunWriter`] halves
//! so that reads and writes can happen concurrently without locking.

// These support the desktop TUN setup (address/route/link configuration via
// `ifconfig`/`ip`/netlink) and the CGNAT preflight, none of which compile on
// Android where the packet interface is a `VpnService` fd.
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(not(target_os = "android"))]
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
#[cfg(not(any(target_os = "android", windows)))]
use std::process::Command;
#[cfg(target_os = "linux")]
use tokio::io::{Interest, unix::AsyncFd};

#[cfg(not(target_os = "android"))]
use anyhow::Context;
#[cfg(not(target_os = "android"))]
use anyhow::{Result, bail};
// The desktop TUN device (the `tun` crate) and its async I/O helpers only exist
// off Android, where the packet interface is a `VpnService` fd instead.
#[cfg(not(target_os = "android"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(not(target_os = "android"))]
use tun::Configuration;
#[cfg(not(target_os = "android"))]
use tun::{DeviceReader, DeviceWriter};

/// Read side of a packet interface. Fills the spare capacity of `buf` with one
/// IP packet and returns the number of bytes read. Abstracts the concrete TUN
/// device so the forwarding loop can run over any packet source: the desktop
/// TUN, an Android `VpnService` fd, an iOS `NEPacketTunnelFlow`, or an in-memory
/// fake in tests. Reading into caller-owned spare capacity keeps the forward
/// loop's zero-copy `split_to(n).freeze()` hand-off.
///
/// Contract: `Ok(0)` means "no packet this time, retry" — the forwarding loop
/// treats it as a spurious wakeup and loops again. End-of-stream (e.g. an
/// Android `VpnService` fd whose descriptor is revoked/closed) MUST surface as
/// `Err`, never as a perpetual `Ok(0)`, or `run_mesh` would busy-spin at 100%
/// CPU. The desktop TUN never returns 0, so this only binds future impls.
pub trait TunRead: Send + 'static {
    fn read_into(
        &mut self,
        buf: &mut bytes::BytesMut,
    ) -> impl core::future::Future<Output = anyhow::Result<usize>> + Send;
}

/// Write side of a packet interface. Writes one IP packet to the device.
pub trait TunWrite: Send + 'static {
    fn write_packet(
        &mut self,
        packet: &[u8],
    ) -> impl core::future::Future<Output = anyhow::Result<()>> + Send;
}

/// MTU for the TUN device. IPv6 mandates a minimum link MTU of 1280 bytes
/// (RFC 8200 §5); Linux refuses to enable IPv6 on a device with a smaller MTU,
/// which silently breaks IPv6 address/route installation (`configure_ipv6` /
/// `route_peer_range` fail with `EINVAL`). 1280 is also the value WireGuard and
/// Tailscale use for their TUN interfaces for the same reason, and it still
/// fits within QUIC datagram limits.
#[cfg(not(target_os = "android"))]
const TUN_MTU: u16 = 1280;

/// Read half of the TUN device. Owned by [`forward::run_mesh`].
#[cfg(not(target_os = "android"))]
pub struct TunReader {
    reader: DeviceReader,
    /// TUN-LOSS-001: reports the device's removal, which never makes it
    /// readable.
    #[cfg(target_os = "linux")]
    removed: AsyncFd<OwnedFd>,
}

/// Write half of the TUN device. Owned by [`forward::spawn_tun_writer`].
#[cfg(not(target_os = "android"))]
pub struct TunWriter {
    writer: DeviceWriter,
}

/// Refuse to start if `subnet` overlaps an existing local IPv4 interface, so the
/// overlay never hijacks the host's own routing (SUBNET-012). This is the
/// subnet-aware replacement for the removed hardcoded CGNAT check: it fires only
/// on a genuine overlap between the *chosen* overlay subnet and a real local
/// network, so it does not block the Tailscale-coexistence case. Fail-open: if
/// interfaces can't be enumerated it allows startup rather than blocking on a
/// missing tool.
#[cfg(not(target_os = "android"))]
pub fn check_subnet_overlap(subnet: crate::membership::Subnet) -> Result<()> {
    let (base, prefix) = subnet;
    if let Some((iface, addr, plen)) = find_physical_interface_collision(subnet) {
        bail!(
            "overlay subnet {base}/{prefix} overlaps interface {iface} ({addr}/{plen}); \
             pick a different range with `tetron config set subnet <cidr>` and restart"
        );
    }
    Ok(())
}

/// Returns the first local physical interface (name, address, prefix) whose
/// address falls in `subnet`, or `None` if there is no collision
/// (SUBNET-COLLISION-002). Pure detection, shared by `check_subnet_overlap`
/// (the daemon-boot-time check against the node-wide default, SUBNET-012) and
/// the create/join-time check against a specific network's resolved subnet
/// -- each builds its own context-specific message and `--force` handling
/// around this.
#[cfg(not(target_os = "android"))]
pub(crate) fn find_physical_interface_collision(
    subnet: crate::membership::Subnet,
) -> Option<(String, Ipv4Addr, u8)> {
    local_ipv4_interfaces()
        .into_iter()
        .find(|&(_, addr, plen)| crate::membership::subnets_overlap((addr, plen), subnet))
}

/// Enumerate local IPv4 `(interface, address, prefix)`, skipping loopback.
/// Returns empty (fail-open) if the platform's enumeration tool is
/// unavailable or fails -- callers must never block startup on a missing tool.
#[cfg(target_os = "linux")]
pub(crate) fn local_ipv4_interfaces() -> Vec<(String, Ipv4Addr, u8)> {
    let out = match Command::new("ip")
        .args(["-o", "-4", "addr", "show"])
        .output()
    {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out);
    let mut result = Vec::new();
    // Each line: "<idx>: <iface>    inet <A.B.C.D>/<prefix> [brd ...] scope ..."
    for line in text.lines() {
        let mut toks = line.split_whitespace();
        let _idx = toks.next();
        let iface = match toks.next() {
            Some(s) => s.to_string(),
            None => continue,
        };
        if iface == "lo" {
            continue;
        }
        // Advance to the token after "inet" and parse its CIDR.
        while let Some(t) = toks.next() {
            if t == "inet"
                && let Some(cidr) = toks.next()
                && let Some((a, p)) = cidr.split_once('/')
                && let (Ok(addr), Ok(plen)) = (a.parse::<Ipv4Addr>(), p.parse::<u8>())
            {
                result.push((iface.clone(), addr, plen));
                break;
            }
        }
    }
    result
}

/// macOS has no `ip` binary -- enumerate via `ifconfig`'s own output shape
/// instead (SUBNET-COLLISION-002; previously missing entirely, so this check
/// silently did nothing on macOS despite SUBNET-012 claiming to apply
/// platform-wide). Interface names are unindented lines ending in `:`;
/// address lines are indented `inet <addr> netmask 0x<hex>` underneath.
#[cfg(target_os = "macos")]
pub(crate) fn local_ipv4_interfaces() -> Vec<(String, Ipv4Addr, u8)> {
    let out = match Command::new("ifconfig").output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out);
    let mut result = Vec::new();
    let mut current_iface: Option<String> = None;
    for line in text.lines() {
        if let Some(name) = line.split(':').next()
            && !line.starts_with([' ', '\t'])
        {
            current_iface = Some(name.to_string());
            continue;
        }
        let Some(iface) = current_iface.as_deref() else {
            continue;
        };
        if iface == "lo0" {
            continue;
        }
        let mut toks = line.split_whitespace();
        let mut addr = None;
        let mut plen = None;
        while let Some(t) = toks.next() {
            match t {
                "inet" => addr = toks.next().and_then(|a| a.parse::<Ipv4Addr>().ok()),
                "netmask" => {
                    plen = toks.next().and_then(|m| {
                        u32::from_str_radix(m.trim_start_matches("0x"), 16)
                            .ok()
                            .map(|bits| bits.count_ones() as u8)
                    });
                }
                _ => {}
            }
        }
        if let (Some(a), Some(p)) = (addr, plen) {
            result.push((iface.to_string(), a, p));
        }
    }
    result
}

/// Windows (WIN-043): every IPv4 unicast address from IP Helper, loopback
/// skipped; empty on failure, the same fail-open as a missing tool elsewhere.
#[cfg(windows)]
pub(crate) fn local_ipv4_interfaces() -> Vec<(String, Ipv4Addr, u8)> {
    win::local_ipv4_interfaces()
}

#[cfg(windows)]
mod win;

/// Wintun adapter name and GUID for a network (WIN-040), from the node's
/// overlay IPv6 address: bytes 1..7 are the network's own /56 prefix
/// (`derive_ipv6` takes them from `blake3(network key)`), so both are stable
/// per network and the same after a restart, which lets Windows reuse the
/// adapter and its network profile.
#[cfg(any(windows, test))]
pub fn adapter_identity(v6: Ipv6Addr) -> (String, u128) {
    let net = &v6.octets()[1..7];
    let name = format!("tetron-{}", hex::encode(net));
    let mut input = b"tetron wintun adapter guid ".to_vec();
    input.extend_from_slice(net);
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&blake3::hash(&input).as_bytes()[..16]);
    // RFC 9562 version 8 (custom) and variant bits, so it reads as a GUID.
    guid[6] = (guid[6] & 0x0f) | 0x80;
    guid[8] = (guid[8] & 0x3f) | 0x80;
    (name, u128::from_be_bytes(guid))
}

/// Linux interface name for a network (TUN-NAME-001), from the node's overlay
/// IPv6 address: the first four bytes of the network's prefix hash, so it is
/// the same on every member and after a restart. Exactly 15 characters, the
/// Linux maximum. A label, not a security check: 32 bits can be matched on
/// purpose.
#[cfg(any(target_os = "linux", test))]
pub fn interface_name(v6: Ipv6Addr) -> String {
    format!("tetron-{}", hex::encode(&v6.octets()[1..5]))
}

/// The automatic Linux interface name: the kernel replaces `%d` with the lowest
/// free number. Keeps the prefix, so a firewall rule on `tetron*` still matches.
#[cfg(any(target_os = "linux", test))]
const AUTOMATIC_INTERFACE_NAME: &str = "tetron%d";

/// Runs `open` with `name`, and once more with an automatic name if that fails
/// (TUN-NAME-002): the name can be in use, and a network must not end up
/// without an interface for that reason.
#[cfg(any(target_os = "linux", test))]
fn with_name_fallback<T, E: std::fmt::Display>(
    name: &str,
    mut open: impl FnMut(&str) -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    open(name).or_else(|e| {
        tracing::warn!(tun = %name, error = %e, "could not create the TUN device under its own name; using an automatic interface name");
        open(AUTOMATIC_INTERFACE_NAME)
    })
}

/// A packet reader gated by its network's `active` flag (WIN-044). On Windows
/// standby leaves the Wintun adapter up (disabling it would end the session),
/// so packets the host sends into the adapter while the network is on standby
/// are read and dropped here, the outbound counterpart of the writer's gate.
/// `Ok(0)` is the `TunRead` "retry" result.
#[cfg(any(windows, test))]
pub struct GatedReader<R> {
    inner: R,
    active: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(any(windows, test))]
impl<R> GatedReader<R> {
    pub fn new(inner: R, active: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self { inner, active }
    }
}

#[cfg(any(windows, test))]
impl<R: TunRead> TunRead for GatedReader<R> {
    async fn read_into(&mut self, buf: &mut bytes::BytesMut) -> anyhow::Result<usize> {
        let n = self.inner.read_into(buf).await?;
        if n > 0 && !self.active.load(std::sync::atomic::Ordering::Relaxed) {
            buf.truncate(buf.len() - n);
            return Ok(0);
        }
        Ok(n)
    }
}

/// Creates a TUN device with the given virtual IPs and splits it into
/// independent read/write halves. IPv4 gets the configured overlay subnet's
/// netmask (derived from its prefix length) so the kernel installs the connected
/// route for the whole peer range; IPv6 gets a /7 prefix (`200::/7`) the same way.
#[cfg(not(any(target_os = "android", windows)))]
pub async fn create(
    v4: Ipv4Addr,
    v6: Ipv6Addr,
    subnet: crate::membership::Subnet,
) -> Result<(TunReader, TunWriter, String)> {
    let (_, prefix) = subnet;
    let gateway = crate::membership::subnet_gateway(subnet);
    let nm = crate::membership::subnet_netmask(prefix).octets();
    let mut config = Configuration::default();
    config
        .address(v4)
        .destination(gateway)
        .netmask((nm[0], nm[1], nm[2], nm[3]))
        .mtu(TUN_MTU)
        .up();

    #[cfg(target_os = "linux")]
    let device = {
        config.platform_config(|p| {
            p.ensure_root_privileges(true);
        });
        with_name_fallback(&interface_name(v6), |name| {
            tun::create_as_async(config.tun_name(name))
        })?
    };
    // macOS accepts only `utunN` names, so it keeps the automatic one.
    #[cfg(not(target_os = "linux"))]
    let device = tun::create_as_async(&config)?;
    let tun_name = device
        .as_ref()
        .tun_name()
        .unwrap_or_else(|_| "unknown".to_string());
    tracing::info!(addr = %v4, ipv6 = %v6, tun = %tun_name, "TUN device created");

    if let Err(e) = configure_ipv6(&tun_name, v6).await {
        tracing::warn!(error = %e, "failed to configure IPv6 on TUN (IPv6 routing will not work)");
    }

    #[cfg(target_os = "linux")]
    let removed = {
        // SAFETY: `device` owns the descriptor and outlives this borrow.
        let fd = unsafe { BorrowedFd::borrow_raw(device.as_raw_fd()) };
        AsyncFd::with_interest(fd.try_clone_to_owned()?, Interest::ERROR)?
    };

    let (writer, reader) = device.split()?;
    let reader = TunReader {
        reader,
        #[cfg(target_os = "linux")]
        removed,
    };
    Ok((reader, TunWriter { writer }, tun_name))
}

/// Interface metric of a tetron adapter (WIN-048), both families.
#[cfg(windows)]
const WINDOWS_ADAPTER_METRIC: u16 = 10;

/// `wintun.dll` next to `tetron.exe`, by absolute path (WIN-040): never a bare
/// name, which would search the working directory (`System32` for a service).
#[cfg(windows)]
fn wintun_path() -> Result<std::path::PathBuf> {
    let exe = std::env::current_exe().context("locating tetron.exe")?;
    let dll = exe
        .parent()
        .context("tetron.exe has no parent directory")?
        .join("wintun.dll");
    anyhow::ensure!(
        dll.is_file(),
        "{} is missing; put the amd64 wintun.dll from wintun.net next to tetron.exe",
        dll.display()
    );
    Ok(dll)
}

/// Windows: one Wintun adapter per network (WIN-040..048).
///
/// No `destination`: on Windows the `tun` crate turns an IPv4 destination into
/// a `0.0.0.0/0` route through the adapter, which would pull all of the host's
/// IPv4 traffic into the mesh. The overlay routes come from the addresses'
/// on-link prefix lengths only.
#[cfg(windows)]
pub async fn create(
    v4: Ipv4Addr,
    v6: Ipv6Addr,
    subnet: crate::membership::Subnet,
) -> Result<(TunReader, TunWriter, String)> {
    let (_, prefix) = subnet;
    let nm = crate::membership::subnet_netmask(prefix).octets();
    let (name, guid) = adapter_identity(v6);
    let dll = wintun_path()?;
    let mut config = Configuration::default();
    config
        .tun_name(&name)
        .address(v4)
        .netmask((nm[0], nm[1], nm[2], nm[3]))
        .mtu(TUN_MTU)
        .metric(WINDOWS_ADAPTER_METRIC)
        .up();
    config.platform_config(|p| {
        p.device_guid(guid);
        p.wintun_file(dll.as_os_str());
    });
    let device =
        tun::create_as_async(&config).with_context(|| format!("creating Wintun adapter {name}"))?;
    let luid = win::luid_of(&name)?;
    win::assign_addresses(luid, v4, v6, crate::membership::IPV6_NETWORK_PREFIX_LEN)?;
    if let Err(e) = win::install_echo_rules(&name, v4, v6) {
        tracing::warn!(adapter = %name, error = %e, "firewall echo rules not installed; inbound ping will not work");
    }
    tracing::info!(addr = %v4, ipv6 = %v6, tun = %name, "TUN device created");
    let (writer, reader) = device.split()?;
    Ok((TunReader { reader }, TunWriter { writer }, name))
}

/// Assigns the TUN's own IPv6 address. The `200::/7` peer range is routed into
/// the TUN separately by [`route_peer_range`], which must run *after* the link
/// is up — assigning the address here at creation time (link still down) is not
/// enough on Linux, where the kernel does not reliably install the connected
/// route until the interface comes up.
#[cfg(target_os = "linux")]
async fn configure_ipv6(tun_name: &str, addr: Ipv6Addr) -> Result<()> {
    use futures::TryStreamExt;
    use std::net::IpAddr;

    let (connection, handle, _) = rtnetlink::new_connection().context("open netlink socket")?;
    // The connection future must be polled while we use the handle; abort it
    // once configuration is done.
    let conn = tokio::spawn(connection);

    let result = async {
        let index = handle
            .link()
            .get()
            .match_name(tun_name.to_owned())
            .execute()
            .try_next()
            .await
            .context("query TUN link")?
            .with_context(|| format!("TUN link {tun_name} not found"))?
            .header
            .index;

        // /128: just our own address. The peer-range route is added explicitly
        // after link-up in `route_peer_range`. `replace()` keeps it idempotent
        // across daemon restarts.
        handle
            .address()
            .add(index, IpAddr::V6(addr), 128)
            .replace()
            .execute()
            .await
            .context("add IPv6 address via netlink")?;

        Ok(())
    }
    .await;

    conn.abort();
    result
}

#[cfg(target_os = "macos")]
async fn configure_ipv6(tun_name: &str, addr: Ipv6Addr) -> Result<()> {
    // macOS has no netlink; assign the address via the BSD tools. The peer-range
    // route is added separately by `route_peer_range` after link-up.
    let status = Command::new("ifconfig")
        .args([tun_name, "inet6", &addr.to_string(), "prefixlen", "128"])
        .status()
        .context("run ifconfig")?;
    anyhow::ensure!(status.success(), "ifconfig inet6 failed with {status}");
    Ok(())
}

/// Routes the peer range into the TUN. Must be called *after* the interface is
/// up (see [`set_link_up`]). On Linux only the IPv6 route needs adding: the
/// kernel does not reliably install an IPv6 connected route while the link is
/// down (peer traffic would otherwise leak out the host's default IPv6 route),
/// whereas it re-installs the network's own IPv4 connected route from the
/// interface's own netmask automatically on link-up. On macOS the
/// point-to-point utun installs neither range reliably, so *both* the
/// network's own IPv4 subnet and its IPv6 range are added explicitly.
/// Idempotent — safe to call on every `up` cycle.
///
/// `network_prefix`/`prefix_len` (IPV6-003) is that network's own `/56` block
/// (`membership::ipv6_network_prefix`, `IPV6_NETWORK_PREFIX_LEN`) rather than
/// one system-wide `200::/7` — every joined network gets its own disjoint
/// route into its own TUN device, closing the "IPv6 works on one segment
/// only" limitation MULTISEG-003 left open. `subnet` is that same network's
/// own IPv4 subnet — only consumed on macOS (MACOS-001), where the IPv4
/// route must be installed explicitly; Linux's kernel handles it via the
/// interface's own address/netmask, so it's unused there.
#[cfg(target_os = "linux")]
pub async fn route_peer_range(
    tun_name: &str,
    _subnet: crate::membership::Subnet,
    network_prefix: Ipv6Addr,
    prefix_len: u8,
) -> Result<()> {
    use futures::TryStreamExt;
    use rtnetlink::RouteMessageBuilder;

    let (connection, handle, _) = rtnetlink::new_connection().context("open netlink socket")?;
    let conn = tokio::spawn(connection);

    let result = async {
        let index = handle
            .link()
            .get()
            .match_name(tun_name.to_owned())
            .execute()
            .try_next()
            .await
            .context("query TUN link")?
            .with_context(|| format!("TUN link {tun_name} not found"))?
            .header
            .index;

        let route = RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(network_prefix, prefix_len)
            .output_interface(index)
            .build();
        handle
            .route()
            .add(route)
            .replace()
            .execute()
            .await
            .with_context(|| format!("add {network_prefix}/{prefix_len} route via netlink"))?;

        Ok(())
    }
    .await;

    conn.abort();
    result
}

#[cfg(target_os = "macos")]
pub async fn route_peer_range(
    tun_name: &str,
    subnet: crate::membership::Subnet,
    network_prefix: Ipv6Addr,
    prefix_len: u8,
) -> Result<()> {
    // utun is point-to-point, so the address prefix alone does not reliably
    // create the range route — we add both families explicitly. The IPv4
    // range is only installed implicitly by the `tun` crate at device
    // creation and macOS drops it across an `up`/`down` cycle, so (like the
    // IPv6 range) we re-add it on every activate or peers become unreachable
    // over IPv4 while IPv6 still works. `route add` fails if the route
    // already exists (e.g. an earlier `up`), so delete any stale entry first
    // and ignore its result.
    //
    // MACOS-001: this used to hardcode the pre-fork `100.64.0.0/10` CGNAT
    // range regardless of the network's actual configured subnet, silently
    // misrouting IPv4 on any network whose subnet differed from that literal
    // (which is every network by default, since tetron's own default is
    // `10.88.0.0/24` — found 2026-07-17, fixed 2026-07-18, same bug shape as
    // MULTISEG-007's join-side IP derivation). Now takes the network's own
    // subnet and formats its real CIDR instead.
    // MACOS-002: route(8)'s exit code alone doesn't say enough to debug a
    // route that silently doesn't take effect (found live 2026-07-18
    // diagnosing MACOS-001: the identical `route add` invoked manually as
    // root worked, but the daemon's own execution of it reported success
    // with no route resulting — `.status()` alone can't distinguish "really
    // succeeded" from "exited 0 but the OS didn't actually do what we
    // asked"). Both delete and add now use `.output()` and log the real
    // stdout/stderr, not just the exit code.
    let (base, prefix) = subnet;
    let v4_net = format!("{base}/{prefix}");
    let v6_net = format!("{network_prefix}/{prefix_len}");
    for (family, net) in [("-inet", v4_net.as_str()), ("-inet6", v6_net.as_str())] {
        let del = Command::new("route")
            .args(["-n", "delete", family, "-net", net, "-interface", tun_name])
            .output();
        match del {
            Ok(out) => tracing::debug!(
                family,
                net,
                status = %out.status,
                stdout = %String::from_utf8_lossy(&out.stdout).trim(),
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "route delete (pre-add cleanup, failure here is normal)"
            ),
            Err(e) => tracing::debug!(family, net, error = %e, "route delete failed to spawn"),
        }

        let add = Command::new("route")
            .args(["-n", "add", family, "-net", net, "-interface", tun_name])
            .output()
            .with_context(|| format!("spawn route add {family} {net}"))?;
        let add_stdout = String::from_utf8_lossy(&add.stdout).trim().to_string();
        let add_stderr = String::from_utf8_lossy(&add.stderr).trim().to_string();
        if add.status.success() {
            tracing::debug!(family, net, stdout = %add_stdout, "route add succeeded");
        } else {
            tracing::warn!(
                family,
                net,
                status = %add.status,
                stdout = %add_stdout,
                stderr = %add_stderr,
                "route add reported failure"
            );
            anyhow::bail!(
                "route add {family} {net} failed with {}: {add_stderr}",
                add.status
            );
        }
    }
    Ok(())
}

/// Install host routes for our *own* dual-stack addresses via the loopback
/// interface so traffic to ourselves (e.g. `ping dario.field.ray` resolving to
/// our own IP) is short-circuited locally instead of being sent out the TUN —
/// where the forwarding loop would drop it as "no peer for dst".
///
/// On a normal broadcast interface macOS auto-installs a `<own-ip> -> lo0` route
/// for exactly this. A point-to-point `utun` does not get one (the local address
/// only exists as the source end of the `addr --> gateway` pair), so we add it
/// explicitly, mirroring what Tailscale does. Delete-then-add keeps it
/// idempotent across `up`/`down` cycles. Must run after the address is assigned.
///
/// On Linux this is a no-op: assigning an address makes the kernel add a
/// `local` route in the `local` table that already delivers self-traffic via
/// loopback, so pinging your own TUN address works out of the box.
#[cfg(target_os = "macos")]
pub async fn route_self_loopback(v4: Ipv4Addr, v6: Ipv6Addr) -> Result<()> {
    for (family, addr) in [("-inet", v4.to_string()), ("-inet6", v6.to_string())] {
        let _ = Command::new("route")
            .args(["-n", "delete", family, "-host", &addr, "-interface", "lo0"])
            .status();
        let status = Command::new("route")
            .args(["-n", "add", family, "-host", &addr, "-interface", "lo0"])
            .status()
            .context("run route add (loopback self-route)")?;
        anyhow::ensure!(
            status.success(),
            "route add {family} -host {addr} via lo0 failed with {status}"
        );
    }
    Ok(())
}

#[cfg(all(not(target_os = "macos"), not(target_os = "android")))]
pub async fn route_self_loopback(_v4: Ipv4Addr, _v6: Ipv6Addr) -> Result<()> {
    // Linux installs the loopback `local` route automatically on address
    // assignment; self-traffic already works without an explicit route.
    Ok(())
}

/// Windows (WIN-041): nothing to add. The adapter's addresses carry the
/// network's on-link prefix lengths (/24-style IPv4 netmask, /56 IPv6), from
/// which Windows derives both peer-range routes, and standby leaves them in
/// place (WIN-044).
#[cfg(windows)]
pub async fn route_peer_range(
    _tun_name: &str,
    _subnet: crate::membership::Subnet,
    _network_prefix: Ipv6Addr,
    _prefix_len: u8,
) -> Result<()> {
    Ok(())
}

/// Bring the TUN interface administratively up (used when activating the VPN).
#[cfg(not(target_os = "android"))]
pub fn set_link_up(tun_name: &str) -> Result<()> {
    set_link_state(tun_name, true)
}

/// Bring the TUN interface administratively down (standby). The underlying file
/// descriptor stays open, so the device can be brought back up without
/// recreating it.
#[cfg(not(target_os = "android"))]
pub fn set_link_down(tun_name: &str) -> Result<()> {
    set_link_state(tun_name, false)
}

/// Explicitly destroy a TUN device (MULTISEG-003). Before per-network TUN
/// teardown existed, the code relied entirely on the kernel auto-removing a
/// non-persistent TUN once the owning process's last fd closed — fine when
/// there was exactly one TUN, alive for the daemon's whole life, but stale
/// devices have been observed surviving daemon restarts/crashes in practice
/// (the "TUN-CLEANUP" procedural workaround this replaces). Per-network
/// teardown (`leave`/`nuke`/kick-of-self) now runs mid-process, with other
/// networks' devices still live, so an explicit, synchronous delete here is
/// the belt to the fd-close-triggers-cleanup suspenders rather than relying
/// solely on timing.
#[cfg(target_os = "linux")]
pub fn delete(tun_name: &str) -> Result<()> {
    let status = Command::new("ip")
        .args(["link", "delete", tun_name])
        .status()
        .context("run ip link delete")?;
    anyhow::ensure!(status.success(), "ip link delete failed with {status}");
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn delete(tun_name: &str) -> Result<()> {
    let status = Command::new("ifconfig")
        .args([tun_name, "destroy"])
        .status()
        .context("run ifconfig destroy")?;
    anyhow::ensure!(status.success(), "ifconfig destroy failed with {status}");
    Ok(())
}

/// Delete every tetron ICMP echo firewall rule on the host (WIN-055).
#[cfg(windows)]
pub fn remove_all_echo_rules() -> Result<()> {
    win::remove_all_echo_rules()
}

/// Windows (WIN-045, WIN-047): the adapter itself closes, and is removed,
/// when the network's TUN tasks end and the device halves drop; here only its
/// firewall rules go.
#[cfg(windows)]
pub fn delete(tun_name: &str) -> Result<()> {
    win::remove_echo_rules(tun_name);
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn set_link_state(tun_name: &str, up: bool) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let state = if up { "up" } else { "down" };
        let status = Command::new("ifconfig")
            .args([tun_name, state])
            .status()
            .context("run ifconfig")?;
        anyhow::ensure!(status.success(), "ifconfig {state} failed with {status}");
    }
    #[cfg(target_os = "linux")]
    {
        let state = if up { "up" } else { "down" };
        let status = Command::new("ip")
            .args(["link", "set", tun_name, state])
            .status()
            .context("run ip link set")?;
        anyhow::ensure!(status.success(), "ip link set {state} failed with {status}");
    }
    // WIN-044: disabling a Wintun adapter ends its session and the reader with
    // it; standby is enforced by the `active` gate on both directions instead.
    #[cfg(windows)]
    let _ = (tun_name, up);
    Ok(())
}

#[cfg(not(target_os = "android"))]
impl TunRead for TunReader {
    /// Reads one packet from the TUN device, appending into the spare capacity
    /// of `buf` without zeroing or reallocating. The caller MUST ensure `buf`
    /// has at least one MTU of spare capacity. Returns the number of bytes read.
    async fn read_into(&mut self, buf: &mut bytes::BytesMut) -> anyhow::Result<usize> {
        #[cfg(target_os = "linux")]
        let n = tokio::select! {
            biased;
            n = self.reader.read_buf(buf) => n?,
            removed = self.removed.ready(Interest::ERROR) => {
                drop(removed?);
                anyhow::bail!("TUN device was removed");
            }
        };
        #[cfg(not(target_os = "linux"))]
        let n = self.reader.read_buf(buf).await?;
        Ok(n)
    }
}

#[cfg(not(target_os = "android"))]
impl TunWrite for TunWriter {
    async fn write_packet(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        self.writer.write_all(packet).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_identity_is_stable_per_network() {
        // WIN-040: same /56 network prefix, different node part -> same adapter.
        let a: Ipv6Addr = "2ab:cdef:0123:4500:1111:2222:3333:4444".parse().unwrap();
        let b: Ipv6Addr = "2ab:cdef:0123:4599:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let other: Ipv6Addr = "2ab:cdef:0124:4500:1111:2222:3333:4444".parse().unwrap();
        let (name, guid) = adapter_identity(a);
        assert_eq!(name, "tetron-abcdef012345");
        assert_eq!(adapter_identity(b), (name.clone(), guid));
        let (oname, oguid) = adapter_identity(other);
        assert_ne!(oname, name);
        assert_ne!(oguid, guid);
        // GUID version 8 and RFC variant bits.
        let bytes = guid.to_be_bytes();
        assert_eq!(bytes[6] >> 4, 8);
        assert_eq!(bytes[8] >> 6, 0b10);
        assert!(name.len() <= 127);
    }

    #[test]
    fn interface_name_is_stable_per_network() {
        // TUN-NAME-001: same network, different node -> same name.
        let a: Ipv6Addr = "2ab:cdef:0123:4500:1111:2222:3333:4444".parse().unwrap();
        let b: Ipv6Addr = "2ab:cdef:0123:4599:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let other: Ipv6Addr = "2ab:cdee:0123:4500:1111:2222:3333:4444".parse().unwrap();
        assert_eq!(interface_name(a), "tetron-abcdef01");
        assert_eq!(interface_name(b), interface_name(a));
        assert_ne!(interface_name(other), interface_name(a));
        // Leading zeros stay, so the length never changes; 15 is the Linux limit.
        let zeros: Ipv6Addr = "200::1".parse().unwrap();
        assert_eq!(interface_name(zeros), "tetron-00000000");
        assert_eq!(interface_name(a).len(), 15);
        // The start of the same network's Windows adapter name (WIN-040).
        assert!(adapter_identity(a).0.starts_with(&interface_name(a)));
    }

    #[test]
    fn taken_interface_name_falls_back_to_an_automatic_one() {
        // TUN-NAME-002.
        let mut tried = Vec::new();
        let got = with_name_fallback("tetron-abcdef01", |name| {
            tried.push(name.to_string());
            if name == "tetron-abcdef01" {
                Err("busy")
            } else {
                Ok(name.to_string())
            }
        });
        assert_eq!(got, Ok("tetron%d".to_string()));
        assert_eq!(tried, ["tetron-abcdef01", "tetron%d"]);

        // The name is free: one attempt.
        let mut calls = 0;
        let got = with_name_fallback("tetron-abcdef01", |name| {
            calls += 1;
            Ok::<_, &str>(name.to_string())
        });
        assert_eq!(got, Ok("tetron-abcdef01".to_string()));
        assert_eq!(calls, 1);

        // Any other cause: the retry fails too, and its error is returned.
        let mut calls = 0;
        let got = with_name_fallback("tetron-abcdef01", |_| {
            calls += 1;
            Err::<(), _>(format!("failure {calls}"))
        });
        assert_eq!(got, Err("failure 2".to_string()));
    }

    struct FakeReader(Vec<&'static [u8]>);

    impl TunRead for FakeReader {
        async fn read_into(&mut self, buf: &mut bytes::BytesMut) -> anyhow::Result<usize> {
            let p = self.0.remove(0);
            buf.extend_from_slice(p);
            Ok(p.len())
        }
    }

    #[tokio::test]
    async fn gated_reader_drops_while_inactive() {
        // WIN-044: standby drops outbound packets without disturbing the pool.
        use std::sync::atomic::{AtomicBool, Ordering};
        let active = std::sync::Arc::new(AtomicBool::new(false));
        let mut r = GatedReader::new(FakeReader(vec![b"one", b"two"]), active.clone());
        let mut buf = bytes::BytesMut::with_capacity(64);
        assert_eq!(r.read_into(&mut buf).await.unwrap(), 0);
        assert!(buf.is_empty());
        active.store(true, Ordering::Relaxed);
        assert_eq!(r.read_into(&mut buf).await.unwrap(), 3);
        assert_eq!(&buf[..], b"two");
    }
}
