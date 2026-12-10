//! `proptest` strategies for events.

#![allow(clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::net::IpAddr;

use proptest::collection::vec;
use proptest::option::of;
use proptest::prelude::*;
use proptest::sample::select;

use super::*;

macro_rules! pick {
    ($ty:ident :: { $($v:ident),+ $(,)? }) => {
        select(vec![$($ty::$v),+])
    };
}

macro_rules! strategy_tuple {
    ($a:expr $(,)?) => { $a };
    ($a:expr, $b:expr $(,)?) => { ($a, $b) };
    ($a:expr, $b:expr, $c:expr $(,)?) => { ($a, $b, $c) };
    ($a:expr, $b:expr, $c:expr, $d:expr $(,)?) => { ($a, $b, $c, $d) };
    ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr $(,)?) => { ($a, $b, $c, $d, $e) };
    ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr $(,)?) => { ($a, $b, $c, $d, $e, $f) };
    ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr, $g:expr $(,)?) => { ($a, $b, $c, $d, $e, $f, $g) };
    ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr, $g:expr, $h:expr $(,)?) => { ($a, $b, $c, $d, $e, $f, $g, $h) };
    ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr, $g:expr, $h:expr, $($rest:expr),+ $(,)?) => {
        (($a, $b, $c, $d, $e, $f, $g, $h), strategy_tuple!($($rest),+))
    };
}

macro_rules! strategy_pat {
    ($a:pat $(,)?) => { $a };
    ($a:pat, $b:pat $(,)?) => { ($a, $b) };
    ($a:pat, $b:pat, $c:pat $(,)?) => { ($a, $b, $c) };
    ($a:pat, $b:pat, $c:pat, $d:pat $(,)?) => { ($a, $b, $c, $d) };
    ($a:pat, $b:pat, $c:pat, $d:pat, $e:pat $(,)?) => { ($a, $b, $c, $d, $e) };
    ($a:pat, $b:pat, $c:pat, $d:pat, $e:pat, $f:pat $(,)?) => { ($a, $b, $c, $d, $e, $f) };
    ($a:pat, $b:pat, $c:pat, $d:pat, $e:pat, $f:pat, $g:pat $(,)?) => { ($a, $b, $c, $d, $e, $f, $g) };
    ($a:pat, $b:pat, $c:pat, $d:pat, $e:pat, $f:pat, $g:pat, $h:pat $(,)?) => { ($a, $b, $c, $d, $e, $f, $g, $h) };
    ($a:pat, $b:pat, $c:pat, $d:pat, $e:pat, $f:pat, $g:pat, $h:pat, $($rest:pat),+ $(,)?) => {
        (($a, $b, $c, $d, $e, $f, $g, $h), strategy_pat!($($rest),+))
    };
}

macro_rules! build_strategy {
    ($($p:pat = $s:expr),+ $(,)? => $body:expr) => {
        strategy_tuple!($($s),+).prop_map(move |strategy_pat!($($p),+)| $body).boxed()
    };
}

macro_rules! struct_strategy {
    ($ty:ident { $($f:ident : $s:expr),+ $(,)? }) => {
        build_strategy!($($f = $s),+ => $ty { $($f),+ })
    };
    ($ty:ident { $($f:ident : $s:expr),+ , .. { $($d:ident : $v:expr),+ $(,)? } }) => {
        build_strategy!($($f = $s),+ => $ty { $($f),+, $($d: $v),+ })
    };
}

fn bytes<const N: usize>() -> impl Strategy<Value = [u8; N]> {
    vec(any::<u8>(), N).prop_map(|v| {
        let mut out = [0u8; N];
        out.copy_from_slice(&v);
        out
    })
}

fn opt_hex<const N: usize>() -> impl Strategy<Value = Option<Hex<N>>> {
    of(bytes::<N>()).prop_map(|b| b.map(Hex::from_bytes))
}

fn bvec<T: std::fmt::Debug + Clone + 'static, const MAX: usize>(
    s: impl Strategy<Value = T> + 'static,
    len: impl Into<proptest::collection::SizeRange>,
) -> impl Strategy<Value = BoundedVec<T, MAX>> {
    vec(s, len).prop_map(|v| BoundedVec::new(v).unwrap())
}

fn nz_u64() -> impl Strategy<Value = core::num::NonZeroU64> {
    (1u64..).prop_map(|n| core::num::NonZeroU64::new(n).unwrap())
}

pub fn uuid7() -> impl Strategy<Value = Uuid7> {
    bytes::<16>().prop_map(|mut b| {
        b[6] = (b[6] & 0x0f) | 0x70;
        b[8] = (b[8] & 0x3f) | 0x80;
        Uuid7::from_bytes(b).unwrap()
    })
}

pub fn timestamp() -> impl Strategy<Value = Timestamp> {
    (Timestamp::MIN.unix_micros()..=Timestamp::MAX.unix_micros())
        .prop_map(|m| Timestamp::from_unix_micros(m).unwrap())
}

fn text<const MAX: usize>() -> impl Strategy<Value = Text<MAX>> {
    "[ -~\u{e9}\u{4e2d}\u{1F6E1}\\\\]{1,40}".prop_map(|s| Text::new(s).unwrap())
}

fn name() -> impl Strategy<Value = Name> {
    text::<256>()
}

fn long() -> impl Strategy<Value = LongText> {
    text::<32_767>()
}

fn token() -> impl Strategy<Value = Token> {
    "[a-z][a-z0-9_]{0,15}".prop_map(|s| s.parse().unwrap())
}

fn sid() -> impl Strategy<Value = Sid> {
    (0u64..(1 << 48), vec(any::<u32>(), 0..=15))
        .prop_map(|(a, s)| palisade_fileid::fsctx::sid::Sid::new(a, &s).unwrap().into())
}

fn guid() -> impl Strategy<Value = Guid> {
    bytes::<16>().prop_map(Guid::from_bytes)
}

fn hex_bytes() -> impl Strategy<Value = HexBytes> {
    vec(any::<u8>(), 1..=64).prop_map(|b| HexBytes::new(&b).unwrap())
}

fn ip() -> impl Strategy<Value = IpAddress> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(|b| IpAddress(IpAddr::from(b))),
        any::<[u8; 16]>().prop_map(|b| IpAddress(IpAddr::from(b))),
    ]
}

fn labels() -> BoxedStrategy<Labels> {
    proptest::collection::btree_map("[a-z][a-z0-9_.:-]{0,10}", name(), 0..4)
        .prop_map(|m| {
            let map: BTreeMap<LabelKey, Name> = m
                .into_iter()
                .map(|(k, v)| (k.parse().unwrap(), v))
                .collect();
            Labels::new(map).unwrap()
        })
        .boxed()
}

fn hashes() -> BoxedStrategy<Hashes> {
    struct_strategy!(Hashes {
        sha256: opt_hex::<32>(),
        sha1: opt_hex::<20>(),
        md5: opt_hex::<16>(),
        authenticode_sha256: opt_hex::<32>(),
        authenticode_sha1: opt_hex::<20>(),
    })
}

fn signer() -> BoxedStrategy<Signer> {
    struct_strategy!(Signer {
        publisher: of(name()),
        issuer: of(name()),
        leaf_thumbprint: of(hex_bytes()),
        tbs_hash: of(hex_bytes()),
        issuer_tbs_hash: of(hex_bytes()),
        chain_valid: of(any::<bool>()),
        timestamp: of(timestamp()),
        signature_type: of(0u8..8),
        signing_level: of(0u8..15),
        verification_error: of(0u8..29),
    })
}

fn signers() -> BoxedStrategy<BoundedVec<Signer, MAX_SIGNERS>> {
    bvec(signer(), 0..3).boxed()
}

fn version_info() -> BoxedStrategy<VersionInfo> {
    struct_strategy!(VersionInfo {
        original_filename: of(name()),
        internal_name: of(name()),
        product_name: of(name()),
        company: of(name()),
        file_version: of(name()),
        product_version: of(name()),
        description: of(name()),
    })
}

fn origin() -> BoxedStrategy<Origin> {
    struct_strategy!(Origin {
        motw_zone: of(pick!(Zone::{LocalMachine, Intranet, Trusted, Internet, Restricted})),
        host_url: of(long()),
        referrer_url: of(long()),
    })
}

fn parent_process() -> BoxedStrategy<ParentProcess> {
    struct_strategy!(ParentProcess {
        pid: of(any::<u32>()),
        process_key: of(name()),
        image_path: of(long()),
        image_path_normalised: of(long()),
        cmdline: of(long()),
        hashes: hashes(),
        signers: signers(),
        version_info: version_info(),
        integrity_level: of(
            pick!(IntegrityLevel::{Untrusted, Low, Medium, MediumPlus, High, System, Protected})
        ),
        token_elevation_type: of(pick!(TokenElevationType::{Default, Full, Limited})),
        owner_sid: of(sid()),
        origin: of(origin()),
    })
}

fn process() -> BoxedStrategy<Process> {
    build_strategy!(
        own = parent_process(),
        parent = of(parent_process()),
        grand = of((of(any::<u32>()), of(name()), of(long()))),
        => Process {
            pid: own.pid,
            process_key: own.process_key,
            image_path: own.image_path,
            image_path_normalised: own.image_path_normalised,
            cmdline: own.cmdline,
            hashes: own.hashes,
            signers: own.signers,
            version_info: own.version_info,
            integrity_level: own.integrity_level,
            token_elevation_type: own.token_elevation_type,
            owner_sid: own.owner_sid,
            origin: own.origin,
            parent: parent.map(Box::new),
            grandparent: grand.map(|(pid, process_key, image_path)| ProcessSummary { pid, process_key, image_path }),
            process_arch: None,
            emulated: None,
            creator_key: None,
        }
    )
}

fn file() -> BoxedStrategy<File> {
    struct_strategy!(File {
        path: of(long()),
        path_normalised: of(long()),
        package_name: of(name()),
        object_type: of(select(ObjectType::ALL.to_vec())),
        size: of(any::<u64>()),
        created: of(timestamp()),
        modified: of(timestamp()),
        owner_sid: of(sid()),
        hashes: hashes(),
        signers: signers(),
        version_info: version_info(),
        user_writable_location: of(any::<bool>()),
        device_type: of(pick!(DeviceType::{Fixed, Removable, Network, Cdrom, Virtual})),
        ads_name: of(name()),
    })
}

fn language_mode() -> impl Strategy<Value = LanguageMode> {
    pick!(LanguageMode::{FullLanguage, ConstrainedLanguage, RestrictedLanguage, NoLanguage})
}

fn script() -> BoxedStrategy<Script> {
    build_strategy!(
        (path, inline) = prop_oneof![Just((None, true)), long().prop_map(|p| (Some(p), false))],
        kind = of(select(ScriptKind::ALL.to_vec())),
        interpreter = of(name()),
        content_sha256 = opt_hex::<32>(),
        language_mode = of(language_mode()),
        amsi_content_sha256 = opt_hex::<32>(),
        script_block_id = of(guid()),
        => Script { path, inline, kind, interpreter, content_sha256, language_mode, amsi_content_sha256, script_block_id, text: None }
    )
}

fn native() -> BoxedStrategy<Native> {
    build_strategy!(
        status_code = of(any::<u32>()),
        requested_signing_level = of(0u8..15),
        validated_signing_level = of(0u8..15),
        signing_scenario = of(0u32..2),
        policy_name = of(name()),
        policy_id = of(name()),
        policy_guid = of(guid()),
        policy_hash = of(hex_bytes()),
        policy_options = of(any::<u32>()),
        policy_count = of(any::<u32>()),
        clsid = of(guid()),
        rule_guid = of(guid()),
        rule_name = of(name()),
        rule_sddl = of(long()),
        rule_hash = of(hex_bytes()),
        fqbn = of(long()),
        catalog_sha256 = opt_hex::<32>(),
        catalog_sha1 = opt_hex::<20>(),
        policy_audit_mode = of(any::<bool>()),
        managed_installer_enabled = of(any::<bool>()),
        passes_managed_installer = of(any::<bool>()),
        => Native {
            status_code, requested_signing_level, validated_signing_level, signing_scenario,
            policy_name, policy_id, policy_guid, policy_hash, policy_options, policy_count,
            clsid, rule_guid, rule_name, rule_sddl, rule_hash, fqbn, catalog_sha256, catalog_sha1,
            policy_audit_mode, managed_installer_enabled, passes_managed_installer,
            diagnostics: passes_managed_installer.map(|a| NativeDiagnostics {
                reputation_enabled: Some(a),
                ..NativeDiagnostics::default()
            }),
        }
    )
}

fn agent() -> BoxedStrategy<AgentInfo> {
    struct_strategy!(AgentInfo {
        health: of(pick!(HealthStatus::{Healthy, Degraded, Unhealthy})),
        cache: of((of(any::<u64>()), of(any::<u64>()), of(any::<u64>()))
            .prop_map(|(entries, hits, misses)| CacheStats { entries, hits, misses })),
        throttled_count: of(any::<u64>()),
        dropped_count: of(any::<u64>()),
        tamper_attempts: of(any::<u64>()),
        losses: bvec(loss(), 0..3),
        .. { chain_reset: None, ingest_lag_records: None, ingest_queue_depth: None }
    })
}

fn loss() -> BoxedStrategy<Loss> {
    struct_strategy!(Loss {
        class: pick!(LossClass::{Diagnostic, Summary, Allowed, Info, Audit, Blocked, Security}),
        reason: pick!(LossReason::{QueueFull, Throttled, SpoolFull, Expired, Corrupt}),
        count: nz_u64(),
        from_seq: of(any::<u64>()),
        to_seq: of(any::<u64>()),
    })
}

fn aggregate(summary: bool) -> BoxedStrategy<Aggregate> {
    build_strategy!(
        count = nz_u64(),
        a = timestamp(),
        b = timestamp(),
        window_secs = of(any::<u32>()),
        partial = any::<bool>(),
        cmdline_samples = bvec(long(), 0..=3),
        => Aggregate {
            kind: if summary { AggregateKind::Summary } else { AggregateKind::Repeat },
            count,
            first_seen: a.min(b),
            last_seen: a.max(b),
            window_secs,
            partial,
            cmdline_samples,
        }
    )
}

fn user() -> BoxedStrategy<User> {
    struct_strategy!(User {
        sid: of(sid()),
        name: of(name()),
        domain: of(name()),
        upn: of(name()),
        session_id: of(any::<u32>()),
        logon_id: of(any::<u64>()),
        logon_type: of(pick!(LogonType::{
            Interactive, Network, Batch, Service, Unlock, NetworkCleartext, NewCredentials,
            RemoteInteractive, CachedInteractive, CachedRemoteInteractive, CachedUnlock
        })),
        is_admin: of(any::<bool>()),
        elevated: of(any::<bool>()),
        .. { session: None }
    })
}

fn policy_ref() -> BoxedStrategy<PolicyRef> {
    struct_strategy!(PolicyRef {
        id: of(uuid7()).prop_map(|id| id.map(PolicyId)),
        name: of(name()),
        version: of(any::<u64>()),
        hash: opt_hex::<32>(),
        rule_id: of(uuid7()).prop_map(|id| id.map(RuleId)),
        rule_name: of(name()),
        rule_type: of(token()),
        profile_id: of(uuid7()),
        kid: opt_hex::<16>(),
    })
}

fn host() -> BoxedStrategy<Host> {
    struct_strategy!(Host {
        id: uuid7().prop_map(HostId),
        name: of(name()),
        fqdn: of(name()),
        domain: of(name()),
        os: of(name()),
        os_build: of(name()),
        arch: of(name()),
        agent_version: of(name()),
        ips: bvec(ip(), 0..3),
        groups: bvec(name(), 0..3),
    })
}

fn source() -> BoxedStrategy<Source> {
    build_strategy!(
        kind = select(SourceKind::ALL.to_vec()),
        event_id = of(any::<u32>()),
        record_id = of(any::<u64>()),
        channel = of(name()),
        activity_id = of(guid()),
        format = token(),
        rule_name = of(name()),
        => Source { kind, event_id, record_id, channel, activity_id, format: (kind == SourceKind::ThirdParty).then_some(format), rule_name }
    )
}

// ---------------------------------------------------------------- 1.1 sets

fn dns_name() -> impl Strategy<Value = DnsName> {
    "[a-z0-9_]([a-z0-9-]{0,8}[a-z0-9])?(\\.[a-z0-9]([a-z0-9_-]{0,8}[a-z0-9_])?){0,3}"
        .prop_map(|s| s.parse().unwrap())
}

fn registry_key() -> impl Strategy<Value = RegistryKey> {
    (
        select(vec![
            "HKEY_LOCAL_MACHINE",
            "HKEY_USERS",
            "HKEY_CURRENT_USER",
            "HKEY_CLASSES_ROOT",
            "HKEY_CURRENT_CONFIG",
        ]),
        vec("[ -\\[\\]-~\u{e9}]{1,12}", 0..4),
    )
        .prop_map(|(root, parts)| {
            let mut key = root.to_owned();
            for p in parts {
                key.push('\\');
                key.push_str(&p);
            }
            key.parse().unwrap()
        })
}

fn json_pointer() -> impl Strategy<Value = JsonPointer> {
    vec("([a-z0-9 ]|~0|~1){0,6}", 1..4).prop_map(|parts| {
        parts
            .iter()
            .map(|p| format!("/{p}"))
            .collect::<String>()
            .parse()
            .unwrap()
    })
}

pub fn json_value() -> BoxedStrategy<JsonValue> {
    let leaf = prop_oneof![
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(serde_json::Value::from),
        any::<u64>().prop_map(serde_json::Value::from),
        "[ -~\u{e9}]{0,12}".prop_map(serde_json::Value::String),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(serde_json::Value::Array),
            proptest::collection::btree_map("[a-z~/ ]{0,6}", inner, 0..4)
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
    .prop_map(|v| JsonValue::new(v).unwrap())
    .boxed()
}

fn principal() -> BoxedStrategy<Principal> {
    struct_strategy!(Principal {
        kind: pick!(PrincipalKind::{User, ApiClient, ServiceAccount, Scim, SystemJob, InstanceOperator, Agent}),
        id: of(name()),
        name: of(name()),
        upn: of(name()),
        sid: of(sid()),
    })
}

fn account() -> BoxedStrategy<Account> {
    struct_strategy!(Account {
        sid: of(sid()),
        name: of(name()),
        domain: of(name()),
        distinguished_name: of(long()),
    })
}

fn network() -> BoxedStrategy<Network> {
    build_strategy!(
        direction = of(pick!(Direction::{Inbound, Outbound, Local})),
        protocol = of(any::<u8>()),
        local_ip = of(ip()),
        local_port = of(any::<u16>()),
        remote_ip = of(ip()),
        remote_port = of(any::<u16>()),
        remote_hostname = of(dns_name()),
        res = of(pick!(ResolutionMethod::{Dns, DnsCache, HostsFile, LocalName, TlsSni, HttpHost, ReverseDns, Requested})),
        url = of(long()),
        unc = of(long()),
        => Network {
            direction, protocol, local_ip, local_port, remote_ip, remote_port,
            resolution: remote_hostname.as_ref().and(res),
            remote_hostname, url, unc,
        }
    )
}

fn device() -> BoxedStrategy<Device> {
    struct_strategy!(Device {
        interface: of(
            pick!(DeviceInterface::{Usb, Thunderbolt, Firewire, Bluetooth, SdCard, Sata, Nvme, Serial, Other})
        ),
        class: of(
            pick!(DeviceClass::{Storage, Hid, Network, Imaging, Media, Printer, SmartCard, Portable, Optical, Other})
        ),
        vendor_id: of(any::<u16>()),
        product_id: of(any::<u16>()),
        serial: of(name()),
        friendly_name: of(name()),
        instance_id: of(name()),
        encryption: of(pick!(EncryptionState::{Encrypted, Unencrypted, Suspended, InProgress})),
    })
}

fn registry_data() -> BoxedStrategy<RegistryData> {
    build_strategy!(
        value_type = of(pick!(RegistryValueType::{
            None, String, ExpandString, Binary, Dword, DwordBigEndian, Link,
            MultiString, ResourceList, FullResourceDescriptor, ResourceRequirementsList, Qword
        })),
        size = of(any::<u32>()),
        sha256 = opt_hex::<32>(),
        preview = of(text::<1024>()),
        truncated = any::<bool>(),
        => RegistryData { value_type, size, sha256, truncated: truncated && preview.is_some(), preview }
    )
}

fn registry() -> BoxedStrategy<Registry> {
    build_strategy!(
        key = of(registry_key()),
        (value_name, default_value) = prop_oneof![
            Just((None, false)),
            Just((None, true)),
            text::<16_383>().prop_map(|n| (Some(n), false)),
        ],
        operation = of(pick!(RegistryOperation::{CreateKey, DeleteKey, SetValue, DeleteValue, ReadKey, ReadValue})),
        old = of(registry_data()),
        new = of(registry_data()),
        => Registry { key, value_name, default_value, operation, old, new }
    )
}

fn elevation() -> BoxedStrategy<Elevation> {
    struct_strategy!(Elevation {
        method: of(
            pick!(ElevationMethod::{Jit, OnDemand, Auto, ChallengeResponse, UacReplacement})
        ),
        token_profile: of(name()),
        justification: of(text::<1024>()),
        approver: of(principal()),
        request_id: of(uuid7()),
        duration_seconds: of(any::<u64>()),
    })
}

fn approval() -> BoxedStrategy<Approval> {
    struct_strategy!(Approval {
        request_id: of(uuid7()),
        kind: of(
            pick!(ApprovalKind::{Execute, Install, Elevate, Device, Network, Exception, Override})
        ),
        requested_scope: of(
            pick!(ApprovalScope::{Once, UserOnDevice, Device, User, DeviceGroup, Tenant})
        ),
        duration_seconds: of(any::<u64>()),
        decision: of(pick!(ApprovalDecision::{Pending, Approved, Denied, Expired, Cancelled})),
        decided_by: of(principal()),
        channel: of(pick!(ApprovalChannel::{Console, Email, Chat, Itsm, Mobile, OfflineCode})),
        reason: of(text::<1024>()),
        ticket_ref: of(name()),
    })
}

fn change() -> BoxedStrategy<Change> {
    build_strategy!(
        op = pick!(ChangeOp::{Add, Remove, Replace}),
        path = json_pointer(),
        a = json_value(),
        b = json_value(),
        => Change { op, path, old: (op != ChangeOp::Add).then_some(a), new: (op != ChangeOp::Remove).then_some(b) }
    )
}

fn admin() -> BoxedStrategy<Admin> {
    struct_strategy!(Admin {
        actor: of(principal()),
        channel: of(
            pick!(AdminChannel::{Console, Api, Cli, Scim, WebhookCallback, EmailLink, Chat, Itsm, Job, Agent})
        ),
        source_ip: of(ip()),
        user_agent: of(text::<1024>()),
        object_type: of(token()),
        object_id: of(name()),
        object_name: of(name()),
        before: of(json_value()),
        after: of(json_value()),
        changes: bvec(change(), 0..3),
        reason: of(text::<1024>()),
        ticket_ref: of(name()),
        correlation_id: of(uuid7()),
    })
}

fn identity() -> BoxedStrategy<Identity> {
    struct_strategy!(Identity {
        authentication_package: of(name()),
        logon_process: of(name()),
        workstation: of(name()),
        status_code: of(any::<u32>()),
        sub_status_code: of(any::<u32>()),
        group: of(account()),
        group_scope: of(pick!(GroupScope::{Local, Global, Universal})),
        member: of(account()),
        .. { privileges: None, members_before: None, members_after: None }
    })
}

fn audit_policy() -> BoxedStrategy<AuditPolicy> {
    struct_strategy!(AuditPolicy {
        category: of(pick!(AuditCategory::{
            System, LogonLogoff, ObjectAccess, PrivilegeUse, DetailedTracking,
            PolicyChange, AccountManagement, DirectoryServiceAccess, AccountLogon
        })),
        subcategory_guid: of(guid()),
        changes: vec(
            pick!(AuditPolicyChange::{SuccessAdded, SuccessRemoved, FailureAdded, FailureRemoved}),
            0..6,
        )
        .prop_map(|v| SortedSet::new(v).unwrap()),
    })
}

fn restriction() -> BoxedStrategy<Restriction> {
    struct_strategy!(Restriction {
        language_mode: of(language_mode()),
        title: of(name()),
        message: of(long()),
        error_id: of(name()),
    })
}

fn probe() -> BoxedStrategy<Probe> {
    struct_strategy!(Probe {
        id: of(token()),
        name: of(name()),
        control: of(name()),
        status: of(pick!(ProbeStatus::{Pass, Fail, Error, NotApplicable})),
        expected: of(json_value()),
        observed: of(json_value()),
        detail: of(text::<1024>()),
    })
}

fn learning() -> BoxedStrategy<Learning> {
    struct_strategy!(Learning {
        status: pick!(LearningStatus::{Learned, NotLearned}),
        learn_as: of(token()),
        reason: of(token()),
        location: token(),
        ancestry: bvec(long(), 0..=3),
        count: nz_u64(),
        first_seen: timestamp(),
        window_revision: of(any::<u64>()),
        written_by_window_process: any::<bool>(),
        denied_location_exception: of(token()),
        trigger: of((timestamp(), any::<u32>())
            .prop_map(|(at, index)| LearningTriggerEvidence { at, index })),
    })
}

fn policy_mode() -> BoxedStrategy<Mode> {
    pick!(Mode::{Disabled, Monitor, Audit, Learning, Enforce}).boxed()
}

fn mode_change() -> BoxedStrategy<ModeChange> {
    struct_strategy!(ModeChange {
        old: policy_mode(),
        new: policy_mode(),
        cause: pick!(ModeChangeCause::{Started, PolicyChanged, TimeBoxStarted, TimeBoxEnded, TimeBoxHeld}),
        reason: of(text()),
        ticket: of(name()),
        until: of(timestamp()),
        learning_ended: any::<bool>(),
    })
}

fn fim() -> BoxedStrategy<Fim> {
    struct_strategy!(Fim {
        change: of(
            pick!(FimChange::{Created, Modified, Deleted, Renamed, PermissionsChanged, AttributesChanged})
        ),
        old_path: of(long()),
        old_sha256: opt_hex::<32>(),
        old_size: of(any::<u64>()),
        watch: of(name()),
    })
}

#[derive(Clone, Debug)]
struct Sets11 {
    network: Option<Network>,
    device: Option<Device>,
    registry: Option<Registry>,
    elevation: Option<Elevation>,
    approval: Option<Approval>,
    admin: Option<Admin>,
    identity: Option<Identity>,
    audit_policy: Option<AuditPolicy>,
    restriction: Option<Restriction>,
    probe: Option<Probe>,
    fim: Option<Fim>,
}

fn maybe<T: std::fmt::Debug + Clone + 'static>(
    s: BoxedStrategy<T>,
    always: bool,
) -> BoxedStrategy<Option<T>> {
    if always {
        s.prop_map(Some).boxed()
    } else {
        proptest::option::weighted(0.2, s).boxed()
    }
}

fn sets_11(always: bool) -> BoxedStrategy<Sets11> {
    struct_strategy!(Sets11 {
        network: maybe(network(), always),
        device: maybe(device(), always),
        registry: maybe(registry(), always),
        elevation: maybe(elevation(), always),
        approval: maybe(approval(), always),
        admin: maybe(admin(), always),
        identity: maybe(identity(), always),
        audit_policy: maybe(audit_policy(), always),
        restriction: maybe(restriction(), always),
        probe: maybe(probe(), always),
        fim: maybe(fim(), always),
    })
}

#[derive(Clone, Debug)]
struct CoreSets {
    user: Option<User>,
    policy: Option<PolicyRef>,
    process: Option<Process>,
    file: Option<File>,
    script: Option<Script>,
    native: Option<Native>,
    agent: Option<AgentInfo>,
}

fn opt_or_some<T: std::fmt::Debug + Clone + 'static>(
    s: BoxedStrategy<T>,
    always: bool,
) -> BoxedStrategy<Option<T>> {
    if always {
        s.prop_map(Some).boxed()
    } else {
        of(s).boxed()
    }
}

fn core_sets(always: bool) -> BoxedStrategy<CoreSets> {
    struct_strategy!(CoreSets {
        user: opt_or_some(user(), always),
        policy: opt_or_some(policy_ref(), always),
        process: opt_or_some(process(), always),
        file: opt_or_some(file(), always),
        script: opt_or_some(script(), always),
        native: opt_or_some(native(), always),
        agent: opt_or_some(agent(), always),
    })
}

/// Any valid event.
pub fn event() -> BoxedStrategy<Event> {
    build_strategy!(
        event_type = select(EventType::ALL.to_vec()),
        event_id = uuid7(),
        action = token(),
        outcome = pick!(Outcome::{Allowed, Blocked, Audited, Elevated, Cancelled, Failed, Info}),
        severity = 0u8..=10,
        mode = of(pick!(EventMode::{Enforce, Monitor, Audit, Learning, Maintenance, Simulate})),
        description = text::<1024>(),
        ts = timestamp(),
        ts_agent_monotonic = of(any::<u64>()),
        clock_synced = any::<bool>(),
        clock_skew_ms = of(any::<i64>()),
        tenant = uuid7(),
        host = host(),
        seq = prop_oneof![Just(0u64), 1u64..],
        prev = bytes::<32>(),
        labels = labels(),
        source = of(source()),
        core = core_sets(false),
        full_core = core_sets(true),
        sets = sets_11(false),
        full_11 = sets_11(true),
        script_text = of(long()),
        label_oldest = any::<bool>(),
        aggregate = of(prop_oneof![aggregate(true), aggregate(false)]),
        learning = maybe(learning(), false),
        full_learning = learning(),
        mode_change = maybe(mode_change(), false),
        full_mode_change = mode_change(),
        => {
            let mut event = Event {
                schema_version: CURRENT,
                event_id,
                event_type,
                category: event_type.category(),
                action,
                outcome,
                severity: Severity::new(severity).unwrap(),
                mode,
                description,
                ts,
                ts_agent_monotonic,
                clock_synced,
                clock_skew_ms,
                tenant_id: TenantId(tenant),
                host,
                user: core.user,
                policy: core.policy,
                seq,
                prev_hash: (seq != 0).then(|| Hex::from_bytes(prev)),
                labels,
                source,
                process: core.process,
                file: core.file,
                script: core.script,
                native: core.native,
                agent: core.agent,
                network: sets.network,
                device: sets.device,
                registry: sets.registry,
                elevation: sets.elevation,
                approval: sets.approval,
                admin: sets.admin,
                identity: sets.identity,
                audit_policy: sets.audit_policy,
                restriction: sets.restriction,
                probe: sets.probe,
                fim: sets.fim,
                aggregate,
                learning,
                mode_change,
                time_source: None,
                local_ts: None,
            };
            if event.aggregate.as_ref().is_some_and(|a| a.kind == AggregateKind::Summary) {
                if event_type.summarisable() {
                    event.outcome = Outcome::Allowed;
                } else if let Some(a) = event.aggregate.as_mut() {
                    a.kind = AggregateKind::Repeat;
                }
            }
            if let Some(s) = event.script.as_mut() {
                s.text = script_text;
            }
            macro_rules! fill_opt {
                ($dst:expr, $src:expr) => {{
                    let _ = $dst.get_or_insert($src.clone().unwrap());
                }};
            }
            for &set in event_type.required() {
                match set {
                    FieldSet::User => fill_opt!(event.user, full_core.user),
                    FieldSet::Policy => fill_opt!(event.policy, full_core.policy),
                    FieldSet::Process => fill_opt!(event.process, full_core.process),
                    FieldSet::File => fill_opt!(event.file, full_core.file),
                    FieldSet::Script => fill_opt!(event.script, full_core.script),
                    FieldSet::Native => fill_opt!(event.native, full_core.native),
                    FieldSet::Agent => fill_opt!(event.agent, full_core.agent),
                    FieldSet::Network => fill_opt!(event.network, full_11.network),
                    FieldSet::Device => fill_opt!(event.device, full_11.device),
                    FieldSet::Registry => fill_opt!(event.registry, full_11.registry),
                    FieldSet::Elevation => fill_opt!(event.elevation, full_11.elevation),
                    FieldSet::Approval => fill_opt!(event.approval, full_11.approval),
                    FieldSet::Admin => fill_opt!(event.admin, full_11.admin),
                    FieldSet::Identity => fill_opt!(event.identity, full_11.identity),
                    FieldSet::AuditPolicy => fill_opt!(event.audit_policy, full_11.audit_policy),
                    FieldSet::Restriction => fill_opt!(event.restriction, full_11.restriction),
                    FieldSet::Probe => fill_opt!(event.probe, full_11.probe),
                    FieldSet::Fim => fill_opt!(event.fim, full_11.fim),
                    FieldSet::Learning => { event.learning.get_or_insert(full_learning.clone()); }
                    FieldSet::ModeChange => { event.mode_change.get_or_insert(full_mode_change.clone()); }
                }
            }
            if label_oldest {
                event.schema_version = event.min_version();
            }
            event
        }
    )
}
