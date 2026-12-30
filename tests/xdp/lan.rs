//! Hosts on one Ethernet for the tests over `AF_XDP`: each host is a network namespace with the
//! interface `eth0`, and a bridge connects them. The namespaces end with the process. It needs root.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::num::{NonZeroU32, NonZeroU64};
use core::sync::atomic::{AtomicU8, Ordering};
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::process::Command;
use std::sync::LazyLock;

use rsnetwork::capacity::Budget;
use rsnetwork::host::udp::xdp::{Interface, Options, Xdp};

#[expect(unsafe_code, reason = "std gives no network namespace")]
unsafe extern "C" {
    safe fn unshare(flags: i32) -> i32;
}

/// The namespace of the bridge, and the hosts on it.
static LAN: LazyLock<(File, AtomicU8)> = LazyLock::new(|| {
    let bridge = std::thread::spawn(|| {
        let namespace = leave();
        run("ip link add bridge up type bridge");
        namespace
    });
    (bridge.join().unwrap(), AtomicU8::new(0))
});

/// Moves this thread into a new network namespace.
fn leave() -> File {
    const CLONE_NEWNET: i32 = 0x4000_0000;
    assert_eq!(unshare(CLONE_NEWNET), 0, "{}", std::io::Error::last_os_error());
    File::open("/proc/thread-self/ns/net").unwrap()
}

/// Runs `command` in the namespace of this thread.
pub(crate) fn run(command: &str) {
    let mut words = command.split(' ');
    let status = Command::new(words.next().unwrap()).args(words).status().unwrap();
    assert!(status.success(), "{command}");
}

/// The index of `eth0` on each host.
pub(crate) const INDEX: u32 = 100;

/// Moves this thread to a new host of the Ethernet, and gives the address of the host in the family of
/// `family`. The last byte of the address is also the last one of the MAC address, `02:00:00:00:00:xx`.
pub(crate) fn enter(family: IpAddr) -> IpAddr {
    let (bridge, hosts) = &*LAN;
    let host = hosts.fetch_add(1, Ordering::Relaxed) + 1;
    leave();
    let bridge = format!("/proc/{}/fd/{}", std::process::id(), bridge.as_raw_fd());
    // The largest MTU at which the driver runs a program, and the same one on the other end.
    run(&format!(
        "ip link add eth0 index {INDEX} address 02:00:00:00:00:{host:02x} mtu 3498 type veth \
         peer name port{host} mtu 3498 netns {bridge}"
    ));
    run(&format!(
        "nsenter --net={bridge} ip link set port{host} up master bridge"
    ));
    run("ip link set lo up");
    run(&format!("ip addr add 10.0.0.{host}/24 dev eth0"));
    run(&format!("ip addr add fd00::{host:x}/64 dev eth0 nodad"));
    run("ip link set eth0 up");
    match family {
        IpAddr::V4(_) => Ipv4Addr::new(10, 0, 0, host).into(),
        IpAddr::V6(_) => Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, host.into()).into(),
    }
}

/// Few frames, so that the tests use each one many times.
pub(crate) fn frames() -> Options {
    let number = |number| NonZeroU32::new(number).unwrap();
    Options {
        receives: number(128),
        sends: number(64),
        frames: number(256),
        ..Options::default()
    }
}

/// The budget of the frames of one host.
pub(crate) fn budget() -> Budget {
    Budget::new(NonZeroU64::new(1 << 24).unwrap())
}

/// The way past the network stack of this host for the datagrams to `local`.
pub(crate) fn way(local: SocketAddr) -> Xdp {
    let interface = Interface::attach("eth0", local).unwrap();
    interface.bind(0, &budget(), frames()).unwrap()
}
