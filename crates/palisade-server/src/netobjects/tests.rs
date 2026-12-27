use std::collections::BTreeSet;
use std::net::IpAddr;

use palisade_proto::events::{HostId, TenantId, Uuid7};

use super::*;

fn uuid(b: u8) -> Uuid7 {
    let mut bytes = [b; 16];
    bytes[6] = 0x70 | (b & 0x0f);
    bytes[8] = 0x80 | (b & 0x3f);
    Uuid7::from_bytes(bytes).unwrap()
}

fn tenant(b: u8) -> TenantId {
    TenantId(uuid(b))
}

fn host(b: u8) -> HostId {
    HostId(uuid(b))
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn lan(addrs: &[&str]) -> AddressReport {
    AddressReport {
        addrs: addrs
            .iter()
            .map(|a| InterfaceAddr {
                ip: ip(a),
                wan: false,
            })
            .collect(),
        observed_external: None,
    }
}

fn groups(gs: &[&str]) -> BTreeSet<String> {
    gs.iter().map(|g| (*g).to_owned()).collect()
}

#[test]
fn rdp_object_follows_dhcp_renewal() {
    // Acceptance: an inbound RDP permit from "IT Admin Workstations"
    // follows a device after a DHCP renewal.
    let (t, admin, server) = (tenant(1), host(10), host(20));
    let mut reg = NetObjectRegistry::default();
    let _ = reg.set_groups(t, admin, groups(&["it-admins"]));
    let _ = reg.report(t, admin, lan(&["192.168.1.20"]));
    let _ = reg.report(t, server, lan(&["192.168.1.5"]));
    reg.create(
        t,
        NetObject::new(
            "it-admin-workstations",
            ObjectTarget::Group("it-admins".to_owned()),
        ),
    )
    .unwrap();
    let first = reg.subscribe(t, server, "it-admin-workstations").unwrap();
    assert_eq!(first.added, vec![ip("192.168.1.20")]);
    assert_eq!(first.version, 1);
    let mut agent_view: BTreeSet<IpAddr> = BTreeSet::new();
    first.apply(&mut agent_view);

    // DHCP renewal: the delta is produced by the same check-in.
    let deltas = reg.report(t, admin, lan(&["192.168.1.77"]));
    assert_eq!(deltas.len(), 1);
    let (to, d) = &deltas[0];
    assert_eq!(*to, server);
    assert_eq!(d.added, vec![ip("192.168.1.77")]);
    assert_eq!(d.removed, vec![ip("192.168.1.20")]);
    assert_eq!(d.version, 2);
    d.apply(&mut agent_view);
    assert_eq!(agent_view, [ip("192.168.1.77")].into_iter().collect());

    // An unchanged report sends nothing.
    assert!(reg.report(t, admin, lan(&["192.168.1.77"])).is_empty());
    assert_eq!(
        reg.resolve(t, "it-admin-workstations"),
        Some((2, vec![ip("192.168.1.77")]))
    );
}

#[test]
fn external_addresses_are_ignored_by_default() {
    let (t, d) = (tenant(1), host(10));
    let mut reg = NetObjectRegistry::default();
    let report = AddressReport {
        addrs: vec![
            InterfaceAddr {
                ip: ip("10.0.0.5"),
                wan: false,
            },
            InterfaceAddr {
                ip: ip("100.64.0.9"),
                wan: true,
            },
            InterfaceAddr {
                ip: ip("8.8.4.4"),
                wan: false,
            },
            InterfaceAddr {
                ip: ip("2001:0:4136:e378:8000:63bf:3fff:fdd2"),
                wan: false,
            },
            InterfaceAddr {
                ip: ip("127.0.0.1"),
                wan: false,
            },
            InterfaceAddr {
                ip: ip("::"),
                wan: false,
            },
            InterfaceAddr {
                ip: ip("fd00::5"),
                wan: false,
            },
        ],
        observed_external: Some(ip("10.0.0.99")),
    };
    let _ = reg.report(
        t,
        d,
        AddressReport {
            addrs: [
                report.addrs.clone(),
                vec![InterfaceAddr {
                    ip: ip("10.0.0.99"),
                    wan: false,
                }],
            ]
            .concat(),
            ..report.clone()
        },
    );
    reg.create(t, NetObject::new("one", ObjectTarget::Computer(d)))
        .unwrap();
    assert_eq!(
        reg.resolve(t, "one").unwrap().1,
        vec![ip("10.0.0.5"), ip("fd00::5")]
    );
    let mut keep = NetObject::new("all", ObjectTarget::Computer(d));
    keep.ignore_external_ip = false;
    reg.create(t, keep).unwrap();
    let all = reg.resolve(t, "all").unwrap().1;
    assert!(
        all.contains(&ip("8.8.4.4"))
            && all.contains(&ip("100.64.0.9"))
            && all.contains(&ip("10.0.0.99"))
    );
    assert!(!all.contains(&ip("127.0.0.1")) && !all.contains(&ip("::")));

    // The default survives serde.
    let o: NetObject = serde_json::from_str(r#"{"id":"x","target":{"kind":"tenant"}}"#).unwrap();
    assert!(o.ignore_external_ip);
    assert_eq!(o.target, ObjectTarget::Tenant);
}

#[test]
fn report_size_is_bounded() {
    let (t, d) = (tenant(1), host(10));
    let mut reg = NetObjectRegistry::default();
    let addrs: Vec<String> = (0..200)
        .map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1))
        .collect();
    let refs: Vec<&str> = addrs.iter().map(String::as_str).collect();
    let _ = reg.report(t, d, lan(&refs));
    reg.create(t, NetObject::new("one", ObjectTarget::Computer(d)))
        .unwrap();
    assert_eq!(reg.resolve(t, "one").unwrap().1.len(), MAX_ADDRS_PER_DEVICE);
}

#[test]
fn zero_cross_tenant_leakage() {
    let (a, b) = (tenant(1), tenant(2));
    // The same device and group IDs exist in both tenants.
    let (dev, other) = (host(10), host(11));
    let mut reg = NetObjectRegistry::default();
    let _ = reg.set_groups(a, dev, groups(&["admins"]));
    let _ = reg.report(a, dev, lan(&["10.1.0.1"]));
    let _ = reg.set_groups(b, dev, groups(&["admins"]));
    let _ = reg.report(b, dev, lan(&["10.2.0.1"]));
    let _ = reg.report(b, other, lan(&["10.2.0.2"]));
    for (t, id) in [(a, "admins"), (b, "admins")] {
        reg.create(
            t,
            NetObject::new(id, ObjectTarget::Group("admins".to_owned())),
        )
        .unwrap();
    }
    reg.create(a, NetObject::new("everyone", ObjectTarget::Tenant))
        .unwrap();
    assert_eq!(reg.resolve(a, "admins").unwrap().1, vec![ip("10.1.0.1")]);
    assert_eq!(reg.resolve(b, "admins").unwrap().1, vec![ip("10.2.0.1")]);
    assert_eq!(reg.resolve(a, "everyone").unwrap().1, vec![ip("10.1.0.1")]);
    assert_eq!(reg.resolve(b, "everyone"), None);

    // A device of tenant B cannot subscribe to A's object.
    assert_eq!(
        reg.subscribe(a, other, "admins"),
        Err(NetObjectError::UnknownDevice)
    );
    assert_eq!(
        reg.subscribe(tenant(9), other, "admins"),
        Err(NetObjectError::UnknownObject)
    );
    assert_eq!(
        reg.subscribe(b, other, "everyone"),
        Err(NetObjectError::UnknownObject)
    );
    let _ = reg.subscribe(b, other, "admins").unwrap();

    // Changes in A never produce deltas for B's subscribers.
    let deltas = reg.report(a, dev, lan(&["10.1.0.9"]));
    assert!(deltas.is_empty());
    let deltas = reg.report(b, dev, lan(&["10.2.0.9"]));
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].0, other);
    assert!(
        deltas[0]
            .1
            .added
            .iter()
            .chain(&deltas[0].1.removed)
            .all(|ip| ip.to_string().starts_with("10.2."))
    );

    // "Who can reach me" stays in the tenant.
    let seen = reg.reachable_from(b, other);
    assert_eq!(seen, vec![("admins".to_owned(), vec![ip("10.2.0.9")])]);
    assert!(reg.reachable_from(a, other).is_empty());
    assert!(reg.reachable_from(tenant(9), other).is_empty());
}

#[test]
fn lifecycle_subscribe_unsubscribe_delete_remove() {
    let (t, d1, d2) = (tenant(1), host(10), host(20));
    let mut reg = NetObjectRegistry::default();
    let _ = reg.report(t, d1, lan(&["10.0.0.1"]));
    let _ = reg.report(t, d2, lan(&["10.0.0.2"]));
    reg.create(t, NetObject::new("all", ObjectTarget::Tenant))
        .unwrap();
    assert_eq!(
        reg.create(t, NetObject::new("all", ObjectTarget::Tenant)),
        Err(NetObjectError::Duplicate)
    );
    assert_eq!(
        reg.subscribe(t, d1, "nope"),
        Err(NetObjectError::UnknownObject)
    );
    let _ = reg.subscribe(t, d1, "all").unwrap();
    let _ = reg.subscribe(t, d2, "all").unwrap();

    // Group change on a tenant object changes nothing.
    assert!(reg.set_groups(t, d1, groups(&["x"])).is_empty());

    reg.unsubscribe(t, d2, "all");
    reg.unsubscribe(t, d2, "missing");
    reg.unsubscribe(tenant(9), d2, "all");
    let deltas = reg.report(t, d2, lan(&["10.0.0.3"]));
    assert_eq!(deltas.iter().map(|(h, _)| *h).collect::<Vec<_>>(), vec![d1]);

    // Removing a device drops its addresses and subscriptions.
    let _ = reg.subscribe(t, d2, "all").unwrap();
    let deltas = reg.remove_device(t, d1);
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].0, d2);
    assert_eq!(deltas[0].1.removed, vec![ip("10.0.0.1")]);
    assert!(reg.remove_device(tenant(9), d1).is_empty());

    // Deleting sends a full removal to subscribers.
    let deltas = reg.delete(t, "all").unwrap();
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].1.removed, vec![ip("10.0.0.3")]);
    assert!(deltas[0].1.added.is_empty());
    assert_eq!(reg.delete(t, "all"), Err(NetObjectError::UnknownObject));
    assert_eq!(
        reg.delete(tenant(9), "all"),
        Err(NetObjectError::UnknownObject)
    );

    // A computer object for an unknown device resolves to nothing, then
    // fills in when it reports.
    reg.create(t, NetObject::new("pc", ObjectTarget::Computer(host(30))))
        .unwrap();
    assert_eq!(reg.resolve(t, "pc"), Some((1, Vec::new())));
    let _ = reg.report(t, host(30), lan(&["10.0.0.30"]));
    assert_eq!(reg.resolve(t, "pc"), Some((2, vec![ip("10.0.0.30")])));

    let d = ObjectDelta {
        object_id: "x".to_owned(),
        version: 1,
        added: Vec::new(),
        removed: Vec::new(),
    };
    assert!(d.is_empty());
    let json =
        serde_json::to_string(&NetObject::new("g", ObjectTarget::Group("a".to_owned()))).unwrap();
    assert!(json.contains(r#""kind":"group""#));
}
