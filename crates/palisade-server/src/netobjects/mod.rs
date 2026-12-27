//! Dynamic ACL objects for the host firewall (#177).
//!
//! An object names a computer, a computer group or the whole tenant. The
//! server resolves it to the current interface addresses of its members, as
//! devices report them at check-in (E04), and pushes compact deltas to the
//! agents subscribed to it (those whose firewall rules reference it). A
//! report is resolved and its deltas returned in the same call, so a change
//! reaches the delta channel at once and the agent within one check-in
//! interval, well under 60 seconds.
//!
//! # Tenant isolation
//!
//! Every lookup goes through one tenant's [`TenantObjects`]: devices,
//! groups, objects and subscriptions of other tenants are not reachable
//! from it, so an object can never resolve to, or be subscribed to by, a
//! device of another tenant, even when IDs or group names collide.
//!
//! # External addresses
//!
//! With `ignore_external_ip` (the default) an object leaves out publicly
//! routable addresses, the public (NAT) address the server observed the
//! device connecting from, and interfaces the agent flagged as WAN links,
//! so multi-WAN devices do not leak their uplinks into rules. Loopback and
//! unspecified addresses are always left out.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use palisade_proto::events::{HostId, TenantId};
use serde::{Deserialize, Serialize};

use crate::net::is_publicly_reachable;

/// Most addresses kept per device report.
pub const MAX_ADDRS_PER_DEVICE: usize = 64;

/// What an object resolves.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "id")]
pub enum ObjectTarget {
    /// One computer.
    Computer(HostId),
    /// The members of a computer group.
    Group(String),
    /// Every computer of the tenant.
    Tenant,
}

/// A dynamic ACL object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetObject {
    /// The ID rules name it by.
    pub id: String,
    /// What it resolves.
    pub target: ObjectTarget,
    /// Leave out public, NAT and WAN addresses. Default `true`.
    #[serde(default = "default_true")]
    pub ignore_external_ip: bool,
}

impl NetObject {
    /// An object with the default `ignore_external_ip = true`.
    #[must_use]
    pub fn new(id: &str, target: ObjectTarget) -> Self {
        Self {
            id: id.to_owned(),
            target,
            ignore_external_ip: true,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// One interface address in a check-in report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InterfaceAddr {
    /// The address.
    pub ip: IpAddr,
    /// The interface is a WAN uplink.
    #[serde(default)]
    pub wan: bool,
}

/// What a device reported at check-in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressReport {
    /// Its interface addresses.
    pub addrs: Vec<InterfaceAddr>,
    /// The address the server saw the connection come from, if public.
    pub observed_external: Option<IpAddr>,
}

/// A change to one object's addresses, for one subscriber.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectDelta {
    /// The object.
    pub object_id: String,
    /// The object's version after the change.
    pub version: u64,
    /// The addresses added.
    pub added: Vec<IpAddr>,
    /// The addresses removed.
    pub removed: Vec<IpAddr>,
}

impl ObjectDelta {
    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }

    /// Applies the delta to a set of addresses, as the agent does.
    pub fn apply(&self, set: &mut BTreeSet<IpAddr>) {
        for ip in &self.removed {
            set.remove(ip);
        }
        set.extend(self.added.iter().copied());
    }
}

/// Why a call was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetObjectError {
    /// No such object in this tenant.
    UnknownObject,
    /// No such device in this tenant.
    UnknownDevice,
    /// An object with this ID already exists.
    Duplicate,
}

#[derive(Clone, Debug, Default)]
struct Device {
    report: AddressReport,
    groups: BTreeSet<String>,
}

#[derive(Clone, Debug)]
struct Resolved {
    object: NetObject,
    version: u64,
    addrs: BTreeSet<IpAddr>,
    subscribers: BTreeSet<HostId>,
}

/// One tenant's devices, objects and subscriptions.
#[derive(Clone, Debug, Default)]
pub struct TenantObjects {
    devices: BTreeMap<HostId, Device>,
    objects: BTreeMap<String, Resolved>,
}

impl TenantObjects {
    fn member_addrs(&self, object: &NetObject) -> BTreeSet<IpAddr> {
        let members: Vec<&Device> = match &object.target {
            ObjectTarget::Computer(id) => self.devices.get(id).into_iter().collect(),
            ObjectTarget::Group(g) => self
                .devices
                .values()
                .filter(|d| d.groups.contains(g))
                .collect(),
            ObjectTarget::Tenant => self.devices.values().collect(),
        };
        members
            .into_iter()
            .flat_map(|d| usable(&d.report, object.ignore_external_ip))
            .collect()
    }

    /// Re-resolves every object and returns the deltas for subscribers.
    fn refresh(&mut self) -> Vec<(HostId, ObjectDelta)> {
        let fresh: Vec<(String, BTreeSet<IpAddr>)> = self
            .objects
            .iter()
            .map(|(id, r)| (id.clone(), self.member_addrs(&r.object)))
            .collect();
        let mut out = Vec::new();
        for (id, addrs) in fresh {
            let Some(r) = self.objects.get_mut(&id) else {
                continue;
            };
            let delta = ObjectDelta {
                object_id: id,
                version: r.version + 1,
                added: addrs.difference(&r.addrs).copied().collect(),
                removed: r.addrs.difference(&addrs).copied().collect(),
            };
            if delta.is_empty() {
                continue;
            }
            r.version += 1;
            r.addrs = addrs;
            out.extend(r.subscribers.iter().map(|s| (*s, delta.clone())));
        }
        out
    }
}

fn usable(report: &AddressReport, ignore_external: bool) -> impl Iterator<Item = IpAddr> + '_ {
    report
        .addrs
        .iter()
        .take(MAX_ADDRS_PER_DEVICE)
        .filter(move |a| {
            let ip = a.ip;
            if ip.is_loopback() || ip.is_unspecified() {
                return false;
            }
            !(ignore_external
                && (a.wan || is_publicly_reachable(ip) || report.observed_external == Some(ip)))
        })
        .map(|a| a.ip)
}

/// Every tenant's dynamic objects.
#[derive(Clone, Debug, Default)]
pub struct NetObjectRegistry {
    tenants: BTreeMap<TenantId, TenantObjects>,
}

impl NetObjectRegistry {
    fn tenant(&mut self, tenant: TenantId) -> &mut TenantObjects {
        self.tenants.entry(tenant).or_default()
    }

    /// Creates an object and resolves it.
    ///
    /// # Errors
    ///
    /// Returns [`NetObjectError::Duplicate`] if the ID is taken in this
    /// tenant.
    pub fn create(&mut self, tenant: TenantId, object: NetObject) -> Result<(), NetObjectError> {
        let t = self.tenant(tenant);
        if t.objects.contains_key(&object.id) {
            return Err(NetObjectError::Duplicate);
        }
        let addrs = t.member_addrs(&object);
        t.objects.insert(
            object.id.clone(),
            Resolved {
                object,
                version: 1,
                addrs,
                subscribers: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Deletes an object. Subscribers get a delta removing every address.
    ///
    /// # Errors
    ///
    /// Returns [`NetObjectError::UnknownObject`] if there is no such object.
    pub fn delete(
        &mut self,
        tenant: TenantId,
        id: &str,
    ) -> Result<Vec<(HostId, ObjectDelta)>, NetObjectError> {
        let r = self
            .tenants
            .get_mut(&tenant)
            .and_then(|t| t.objects.remove(id))
            .ok_or(NetObjectError::UnknownObject)?;
        let delta = ObjectDelta {
            object_id: id.to_owned(),
            version: r.version + 1,
            added: Vec::new(),
            removed: r.addrs.into_iter().collect(),
        };
        Ok(r.subscribers
            .into_iter()
            .map(|s| (s, delta.clone()))
            .collect())
    }

    /// Records a device's group memberships, as inventory changes them.
    pub fn set_groups(
        &mut self,
        tenant: TenantId,
        device: HostId,
        groups: BTreeSet<String>,
    ) -> Vec<(HostId, ObjectDelta)> {
        let t = self.tenant(tenant);
        t.devices.entry(device).or_default().groups = groups;
        t.refresh()
    }

    /// Records a check-in address report and returns the deltas to push.
    pub fn report(
        &mut self,
        tenant: TenantId,
        device: HostId,
        report: AddressReport,
    ) -> Vec<(HostId, ObjectDelta)> {
        let t = self.tenant(tenant);
        t.devices.entry(device).or_default().report = report;
        t.refresh()
    }

    /// Removes a device (unenrolled or moved out of the tenant).
    pub fn remove_device(
        &mut self,
        tenant: TenantId,
        device: HostId,
    ) -> Vec<(HostId, ObjectDelta)> {
        let Some(t) = self.tenants.get_mut(&tenant) else {
            return Vec::new();
        };
        t.devices.remove(&device);
        for r in t.objects.values_mut() {
            r.subscribers.remove(&device);
        }
        t.refresh()
    }

    /// Subscribes a device of the same tenant to an object and returns the
    /// full current set as its first delta.
    ///
    /// # Errors
    ///
    /// Returns [`NetObjectError::UnknownObject`] or
    /// [`NetObjectError::UnknownDevice`] if either is not in this tenant.
    pub fn subscribe(
        &mut self,
        tenant: TenantId,
        device: HostId,
        id: &str,
    ) -> Result<ObjectDelta, NetObjectError> {
        let t = self
            .tenants
            .get_mut(&tenant)
            .ok_or(NetObjectError::UnknownObject)?;
        if !t.devices.contains_key(&device) {
            return Err(NetObjectError::UnknownDevice);
        }
        let r = t.objects.get_mut(id).ok_or(NetObjectError::UnknownObject)?;
        r.subscribers.insert(device);
        Ok(ObjectDelta {
            object_id: id.to_owned(),
            version: r.version,
            added: r.addrs.iter().copied().collect(),
            removed: Vec::new(),
        })
    }

    /// Ends a subscription.
    pub fn unsubscribe(&mut self, tenant: TenantId, device: HostId, id: &str) {
        if let Some(r) = self
            .tenants
            .get_mut(&tenant)
            .and_then(|t| t.objects.get_mut(id))
        {
            r.subscribers.remove(&device);
        }
    }

    /// An object's current addresses and version, within one tenant.
    #[must_use]
    pub fn resolve(&self, tenant: TenantId, id: &str) -> Option<(u64, Vec<IpAddr>)> {
        let r = self.tenants.get(&tenant)?.objects.get(id)?;
        Some((r.version, r.addrs.iter().copied().collect()))
    }

    /// "Who is allowed to reach me": the objects of `device`'s own tenant
    /// it is subscribed to, with their addresses. Nothing of another tenant
    /// is ever included.
    #[must_use]
    pub fn reachable_from(&self, tenant: TenantId, device: HostId) -> Vec<(String, Vec<IpAddr>)> {
        self.tenants
            .get(&tenant)
            .map(|t| {
                t.objects
                    .iter()
                    .filter(|(_, r)| r.subscribers.contains(&device))
                    .map(|(id, r)| (id.clone(), r.addrs.iter().copied().collect()))
                    .collect()
            })
            .unwrap_or_default()
    }
}
