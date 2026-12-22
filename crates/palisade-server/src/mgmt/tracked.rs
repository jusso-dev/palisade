//! The pieces that make in-memory management state durable (ADR 0023): a lock
//! that notices changes, and a uniform view of the maps behind it.

use std::cell::Cell as StdCell;
use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LockResult, Mutex, MutexGuard, PoisonError};

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::secret::Secret;

/// A `Mutex` that counts how often its value was borrowed mutably, so the
/// save step can tell which stores a request may have changed. No store
/// method has to report a change, so none can forget to.
#[derive(Debug, Default)]
pub struct Tracked<T> {
    inner: Mutex<T>,
    changes: AtomicU64,
}

impl<T> Tracked<T> {
    /// Wraps `value`.
    pub const fn new(value: T) -> Self {
        Self {
            inner: Mutex::new(value),
            changes: AtomicU64::new(0),
        }
    }

    /// Locks the value, like [`Mutex::lock`].
    pub fn lock(&self) -> LockResult<TrackedGuard<'_, T>> {
        let wrap = |guard| TrackedGuard {
            guard,
            changes: &self.changes,
        };
        match self.inner.lock() {
            Ok(g) => Ok(wrap(g)),
            Err(e) => Err(PoisonError::new(wrap(e.into_inner()))),
        }
    }

    /// Locks the value without counting a mutable borrow as a change.
    fn lock_untracked(&self) -> MutexGuard<'_, T> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Locks `value`; a panic elsewhere while it was locked does not matter.
pub fn lock_tracked<T>(value: &Tracked<T>) -> TrackedGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The guard of a [`Tracked`] value.
#[derive(Debug)]
pub struct TrackedGuard<'a, T> {
    guard: MutexGuard<'a, T>,
    changes: &'a AtomicU64,
}

impl<T> Deref for TrackedGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for TrackedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // Ordered by the lock this guard holds.
        self.changes.fetch_add(1, Ordering::Relaxed);
        &mut self.guard
    }
}

thread_local! {
    static STORING: StdCell<bool> = const { StdCell::new(false) };
}

/// For `#[serde(skip_serializing_if = "...")]` on a field that API responses
/// must leave out: skips it, except while the value is being stored.
pub fn hidden<T: ?Sized>(_: &T) -> bool {
    !STORING.get()
}

fn storing<R>(f: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            STORING.set(self.0);
        }
    }
    let _reset = Reset(STORING.replace(true));
    f()
}

/// A 256-bit key in a store. Its kind must be encrypted, never `readable`.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct StoredKey(#[serde(with = "secret_bytes")] pub Zeroizing<[u8; 32]>);

impl std::fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredKey(..)")
    }
}

fn only_when_storing<E: serde::ser::Error>() -> Result<(), E> {
    if STORING.get() {
        Ok(())
    } else {
        Err(E::custom("a secret is only serialised for storage"))
    }
}

/// `#[serde(with = "...")]` for secret bytes held in [`Zeroizing`]. Fails
/// outside storage, so an API response cannot carry them by mistake.
pub mod secret_bytes {
    use serde::{Deserialize as _, Deserializer, Serialize, Serializer, de::Error as _};
    use zeroize::{Zeroize, Zeroizing};

    /// Writes the bytes.
    pub fn serialize<S: Serializer, T: Zeroize + AsRef<[u8]>>(
        value: &Zeroizing<T>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        super::only_when_storing::<S::Error>()?;
        let bytes: &T = value;
        bytes.as_ref().serialize(serializer)
    }

    /// Reads the bytes.
    pub fn deserialize<'de, D: Deserializer<'de>, T: Zeroize + TryFrom<Vec<u8>>>(
        deserializer: D,
    ) -> Result<Zeroizing<T>, D::Error> {
        T::try_from(Vec::<u8>::deserialize(deserializer)?)
            .map(Zeroizing::new)
            .map_err(|_| D::Error::custom("wrong key length"))
    }
}

/// A [`Secret`] in a stored object. Serialising it fails outside storage.
pub struct Sealed<T: zeroize::Zeroize>(pub Secret<T>);

impl<T: zeroize::Zeroize + Clone + Serialize> Serialize for Sealed<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        only_when_storing::<S::Error>()?;
        self.0.expose().serialize(serializer)
    }
}

impl<'de, T: zeroize::Zeroize + serde::Deserialize<'de>> serde::Deserialize<'de> for Sealed<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(|v| Self(Secret::new(v)))
    }
}

impl<T: zeroize::Zeroize> std::fmt::Debug for Sealed<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: zeroize::Zeroize> Deref for Sealed<T> {
    type Target = Secret<T>;
    fn deref(&self) -> &Secret<T> {
        &self.0
    }
}

/// A map key with a text form.
pub trait Key: Ord + Sized {
    /// The stored form.
    fn to_text(&self) -> String;
    /// Reads the stored form.
    fn from_text(text: &str) -> Option<Self>;
}

impl Key for String {
    fn to_text(&self) -> String {
        self.clone()
    }
    fn from_text(text: &str) -> Option<Self> {
        Some(text.to_owned())
    }
}

macro_rules! json_key {
    ($($t:ty),+ $(,)?) => {$(
        impl Key for $t {
            fn to_text(&self) -> String {
                serde_json::to_string(self).unwrap_or_default()
            }
            fn from_text(text: &str) -> Option<Self> {
                serde_json::from_str(text).ok()
            }
        }
    )+};
}
json_key!(
    u64,
    [u8; 32],
    (String, String),
    (String, u32),
    (String, i64),
    (String, String, String),
    (String, String, i64),
);

/// One stored object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The object's key within its kind.
    pub key: String,
    /// The owning tenant, or `None` for state of the whole installation.
    pub tenant: Option<String>,
    /// The JSON document.
    pub body: Vec<u8>,
}

/// A change to one object, read from the database: its key and its document,
/// or `None` if it was deleted.
pub type RowChange = (String, Option<Vec<u8>>);

/// One kind of stored object: a map (or value) inside a [`Tracked`] store.
pub trait Collection: Send + Sync {
    /// How often the store holding it was changed.
    fn changes(&self) -> u64;
    /// Every object, with the change count they were read at.
    fn export(&self) -> Result<(u64, Vec<Row>), String>;
    /// Applies changes read from the database. Does not count as a change.
    /// Returns the documents as this server would write them, for comparing.
    fn apply(&self, changes: Vec<RowChange>) -> Result<Vec<RowChange>, String>;
    /// Replaces every object. Does not count as a change.
    fn replace(&self, rows: Vec<RowChange>) -> Result<Vec<RowChange>, String>;
}

fn encode<V: Serialize>(value: &V) -> Result<Vec<u8>, String> {
    storing(|| serde_json::to_vec(value)).map_err(|e| e.to_string())
}

fn decode<V: DeserializeOwned>(key: &str, body: &[u8]) -> Result<V, String> {
    // The document may hold a secret, so the error names the object only.
    serde_json::from_slice(body).map_err(|e| {
        format!(
            "object `{key}` does not parse ({:?} at column {})",
            e.classify(),
            e.column()
        )
    })
}

/// A [`Collection`] over one `BTreeMap` field of a store.
pub struct MapOf<'a, S, K, V> {
    /// The store.
    pub store: &'a Tracked<S>,
    /// Borrows the map.
    pub get: fn(&S) -> &BTreeMap<K, V>,
    /// Borrows the map mutably.
    pub get_mut: fn(&mut S) -> &mut BTreeMap<K, V>,
    /// The tenant that owns an entry.
    pub tenant: fn(&K, &V) -> Option<String>,
    /// Whether an entry is stored at all; built-in ones are not.
    pub keep: fn(&V) -> bool,
}

impl<S: Send, K: Key, V: Serialize + DeserializeOwned> Collection for MapOf<'_, S, K, V> {
    fn changes(&self) -> u64 {
        self.store.changes.load(Ordering::Relaxed)
    }

    fn export(&self) -> Result<(u64, Vec<Row>), String> {
        let guard = self.store.lock_untracked();
        let rows = (self.get)(&guard)
            .iter()
            .filter(|(_, v)| (self.keep)(v))
            .map(|(k, v)| {
                Ok(Row {
                    key: k.to_text(),
                    tenant: (self.tenant)(k, v),
                    body: encode(v)?,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok((self.changes(), rows))
    }

    fn apply(&self, changes: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        let (parsed, written) = parse::<K, V>(changes)?;
        let mut guard = self.store.lock_untracked();
        let map = (self.get_mut)(&mut guard);
        for (key, value) in parsed {
            match value {
                Some(v) => {
                    map.insert(key, v);
                }
                None => {
                    map.remove(&key);
                }
            }
        }
        Ok(written)
    }

    fn replace(&self, rows: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        let (parsed, written) = parse::<K, V>(rows)?;
        let mut guard = self.store.lock_untracked();
        let map = (self.get_mut)(&mut guard);
        map.retain(|_, v| !(self.keep)(v));
        map.extend(parsed.into_iter().filter_map(|(k, v)| Some((k, v?))));
        Ok(written)
    }
}

type Parsed<K, V> = (Vec<(K, Option<V>)>, Vec<RowChange>);

fn parse<K: Key, V: Serialize + DeserializeOwned>(
    rows: Vec<RowChange>,
) -> Result<Parsed<K, V>, String> {
    let mut parsed = Vec::with_capacity(rows.len());
    let mut written = Vec::with_capacity(rows.len());
    for (key, body) in rows {
        let k = K::from_text(&key).ok_or_else(|| format!("object `{key}` has a bad key"))?;
        let v: Option<V> = body.map(|b| decode(&key, &b)).transpose()?;
        written.push((key, v.as_ref().map(encode).transpose()?));
        parsed.push((k, v));
    }
    Ok((parsed, written))
}

/// A [`Collection`] of one object: a field stored whole.
pub struct ValueOf<'a, S, V> {
    /// The store.
    pub store: &'a Tracked<S>,
    /// Borrows the value.
    pub get: fn(&S) -> &V,
    /// Borrows the value mutably.
    pub get_mut: fn(&mut S) -> &mut V,
}

impl<S: Send, V: Serialize + DeserializeOwned + Default> Collection for ValueOf<'_, S, V> {
    fn changes(&self) -> u64 {
        self.store.changes.load(Ordering::Relaxed)
    }

    fn export(&self) -> Result<(u64, Vec<Row>), String> {
        let guard = self.store.lock_untracked();
        let row = Row {
            key: "all".to_owned(),
            tenant: None,
            body: encode((self.get)(&guard))?,
        };
        Ok((self.changes(), vec![row]))
    }

    fn apply(&self, changes: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        let Some((key, body)) = changes.into_iter().next_back() else {
            return Ok(Vec::new());
        };
        let value: Option<V> = body.map(|b| decode(&key, &b)).transpose()?;
        let written = value.as_ref().map(encode).transpose()?;
        *(self.get_mut)(&mut self.store.lock_untracked()) = value.unwrap_or_default();
        Ok(vec![(key, written)])
    }

    fn replace(&self, rows: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        if rows.is_empty() {
            *(self.get_mut)(&mut self.store.lock_untracked()) = V::default();
        }
        self.apply(rows)
    }
}

/// A named [`Collection`] of a store.
pub struct Part<'a> {
    /// The stable name of the kind in the database.
    pub kind: &'static str,
    /// Whether the documents hold no secret and may be stored readable.
    /// Everything else is encrypted.
    pub readable: bool,
    /// The objects.
    pub objects: Box<dyn Collection + 'a>,
}

impl Part<'_> {
    /// Marks the kind as free of secrets.
    #[must_use]
    pub fn readable(mut self) -> Self {
        self.readable = true;
        self
    }
}

/// Describes one map of a store as a [`Part`].
///
/// `part!(self.inner, "group", groups, |_, g| Some(g.tenant_id.clone()))`
/// stores the field `groups` of the tracked value; `part!(self.requests, ..,
/// self, ..)` stores a tracked map itself.
macro_rules! part {
    ($store:expr, $kind:literal, self, $tenant:expr) => {
        $crate::mgmt::tracked::part!(@map $store, $kind, |s| s, |s| s, $tenant, |_| true)
    };
    ($store:expr, $kind:literal, $field:ident, $tenant:expr) => {
        $crate::mgmt::tracked::part!(@map $store, $kind, |s| &s.$field, |s| &mut s.$field, $tenant, |_| true)
    };
    ($store:expr, $kind:literal, $field:ident, $tenant:expr, keep = $keep:expr) => {
        $crate::mgmt::tracked::part!(@map $store, $kind, |s| &s.$field, |s| &mut s.$field, $tenant, $keep)
    };
    (@map $store:expr, $kind:literal, $get:expr, $get_mut:expr, $tenant:expr, $keep:expr) => {
        $crate::mgmt::tracked::Part {
            kind: $kind,
            readable: false,
            objects: Box::new($crate::mgmt::tracked::MapOf {
                store: &$store,
                get: $get,
                get_mut: $get_mut,
                tenant: $tenant,
                keep: $keep,
            }),
        }
    };
}
pub(crate) use part;

/// Describes a whole value of a store as a [`Part`], stored as one object.
macro_rules! part_value {
    ($store:expr, $kind:literal, self) => {
        $crate::mgmt::tracked::part_value!(@v $store, $kind, |s| s, |s| s)
    };
    ($store:expr, $kind:literal, $field:ident) => {
        $crate::mgmt::tracked::part_value!(@v $store, $kind, |s| &s.$field, |s| &mut s.$field)
    };
    (@v $store:expr, $kind:literal, $get:expr, $get_mut:expr) => {
        $crate::mgmt::tracked::Part {
            kind: $kind,
            readable: false,
            objects: Box::new($crate::mgmt::tracked::ValueOf {
                store: &$store,
                get: $get,
                get_mut: $get_mut,
            }),
        }
    };
}
pub(crate) use part_value;
