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

/// Longest text from outside that is used in a key as it is. Written as JSON
/// inside JSON, a byte can take seven, and the database takes 2048.
const MAX_KEY_TEXT: usize = 200;

/// `text` for use in a key: itself, or its hash if it is long. For keys made
/// from what an event or a caller says, which can have any length.
#[must_use]
pub fn key_text(text: &str) -> std::borrow::Cow<'_, str> {
    use sha2::Digest as _;
    if text.len() <= MAX_KEY_TEXT {
        return text.into();
    }
    let digest = sha2::Sha256::digest(text.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}").into()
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

/// The changed entries of a store: each key with its object, or `None` if
/// the entry was removed.
pub type Delta = Vec<(String, Option<Row>)>;

/// One kind of stored object: a map (or value) inside a [`Tracked`] store.
pub trait Collection: Send + Sync {
    /// How often the store holding it was changed.
    fn changes(&self) -> u64;
    /// Every object, with the change count they were read at.
    fn export(&self) -> Result<(u64, Vec<Row>), String>;
    /// Only the objects changed after the change count `since`, for a store
    /// that keeps track of them ([`TouchMap`]). `None` if it cannot tell and
    /// every object must be compared.
    fn export_since(&self, _since: u64) -> Result<Option<(u64, Delta)>, String> {
        Ok(None)
    }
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

/// Numbers the changes of every [`TouchMap`] and [`TouchCell`], so that the
/// newest number among several maps says whether any of them changed.
static STAMP: AtomicU64 = AtomicU64::new(1);

fn next_stamp() -> u64 {
    // Read and written under the lock of the store that holds the map.
    STAMP.fetch_add(1, Ordering::Relaxed)
}

/// A map that remembers which entries changed, for data that grows: alerts,
/// ticket links, logs. A save then serialises the changed entries only.
///
/// Reading goes through [`Deref`]. There is no `DerefMut`: every way to
/// change an entry records it, so none can be missed.
#[derive(Clone, Debug)]
pub struct TouchMap<K, V> {
    map: BTreeMap<K, V>,
    touched: BTreeMap<K, u64>,
    last: u64,
    /// `touched` knows every change after this one.
    known_after: u64,
}

impl<K, V> Default for TouchMap<K, V> {
    fn default() -> Self {
        Self {
            map: BTreeMap::new(),
            touched: BTreeMap::new(),
            last: 0,
            known_after: 0,
        }
    }
}

impl<K, V> Deref for TouchMap<K, V> {
    type Target = BTreeMap<K, V>;
    fn deref(&self) -> &BTreeMap<K, V> {
        &self.map
    }
}

impl<'a, K, V> IntoIterator for &'a TouchMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = std::collections::btree_map::Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl<K: Ord + Clone, V> TouchMap<K, V> {
    fn touch(&mut self, key: K) {
        self.last = next_stamp();
        // Without a database nothing takes these entries away, so forget
        // them once they outnumber the map; the next save compares it all.
        if self.touched.len() > 2 * self.map.len() + 1024 {
            self.touched.clear();
            self.known_after = self.last;
        } else {
            self.touched.insert(key, self.last);
        }
    }

    /// Adds or replaces an entry. Returns the old one.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.touch(key.clone());
        self.map.insert(key, value)
    }

    /// Removes an entry.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (key, value) = self.map.remove_entry(key)?;
        self.touch(key);
        Some(value)
    }

    /// Borrows an entry to change it.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let owned = self.map.get_key_value(key)?.0.clone();
        self.touch(owned);
        self.map.get_mut(key)
    }

    /// Borrows an entry to change it, adding the default if there is none.
    pub fn or_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        self.touch(key.clone());
        self.map.entry(key).or_default()
    }

    /// Removes every entry `keep` refuses.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) {
        let gone: Vec<K> = self
            .map
            .iter()
            .filter(|(k, v)| !keep(k, v))
            .map(|(k, _)| k.clone())
            .collect();
        for key in &gone {
            self.remove(key);
        }
    }

    /// The keys changed after `since`, or `None` if it no longer knows.
    fn touched_after(&mut self, since: u64) -> Option<Vec<(K, bool)>> {
        if since < self.known_after {
            return None;
        }
        // A caller asks about changes after its last commit, so older ones
        // are saved.
        self.touched.retain(|_, stamp| *stamp > since);
        Some(
            self.touched
                .keys()
                .map(|k| (k.clone(), self.map.contains_key(k)))
                .collect(),
        )
    }

    fn load(&mut self, key: K, value: Option<V>) {
        match value {
            Some(v) => self.map.insert(key, v),
            None => self.map.remove(&key),
        };
    }

    fn clear_loaded(&mut self) {
        self.map.clear();
        self.touched.clear();
    }
}

/// A single value that remembers when it was last borrowed for writing.
#[derive(Clone, Debug, Default)]
pub struct TouchCell<V> {
    value: V,
    last: u64,
    /// Whether the database holds it, or will after the next save.
    present: bool,
}

impl<V> Deref for TouchCell<V> {
    type Target = V;
    fn deref(&self) -> &V {
        &self.value
    }
}

impl<V> DerefMut for TouchCell<V> {
    fn deref_mut(&mut self) -> &mut V {
        self.last = next_stamp();
        self.present = true;
        &mut self.value
    }
}

/// A [`Collection`] over a [`TouchMap`] field of a store.
struct TouchedOf<'a, S, K, V> {
    store: &'a Tracked<S>,
    get: fn(&S) -> &TouchMap<K, V>,
    get_mut: fn(&mut S) -> &mut TouchMap<K, V>,
    tenant: fn(&K, &V) -> Option<String>,
}

impl<S: Send, K: Key + Clone, V: Serialize + DeserializeOwned> TouchedOf<'_, S, K, V> {
    fn row(&self, k: &K, v: &V) -> Result<Row, String> {
        Ok(Row {
            key: k.to_text(),
            tenant: (self.tenant)(k, v),
            body: encode(v)?,
        })
    }
}

impl<S: Send, K: Key + Clone, V: Serialize + DeserializeOwned> Collection
    for TouchedOf<'_, S, K, V>
{
    fn changes(&self) -> u64 {
        (self.get)(&self.store.lock_untracked()).last
    }

    fn export(&self) -> Result<(u64, Vec<Row>), String> {
        let guard = self.store.lock_untracked();
        let map = (self.get)(&guard);
        let rows = map.iter().map(|(k, v)| self.row(k, v));
        Ok((map.last, rows.collect::<Result<_, _>>()?))
    }

    fn export_since(&self, since: u64) -> Result<Option<(u64, Delta)>, String> {
        let mut guard = self.store.lock_untracked();
        let map = (self.get_mut)(&mut guard);
        let Some(keys) = map.touched_after(since) else {
            return Ok(None);
        };
        let delta = keys.into_iter().map(|(k, _)| {
            let row = map.get(&k).map(|v| self.row(&k, v)).transpose()?;
            Ok((k.to_text(), row))
        });
        Ok(Some((map.last, delta.collect::<Result<_, String>>()?)))
    }

    fn apply(&self, changes: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        let (parsed, written) = parse::<K, V>(changes)?;
        let mut guard = self.store.lock_untracked();
        let map = (self.get_mut)(&mut guard);
        for (key, value) in parsed {
            map.load(key, value);
        }
        Ok(written)
    }

    fn replace(&self, rows: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        let (parsed, written) = parse::<K, V>(rows)?;
        let mut guard = self.store.lock_untracked();
        let map = (self.get_mut)(&mut guard);
        map.clear_loaded();
        for (key, value) in parsed {
            map.load(key, value);
        }
        Ok(written)
    }
}

/// How a store that keeps one `T` per tenant is reached.
pub struct Tenants<'a, T> {
    /// The store, by tenant ID.
    pub store: &'a Tracked<BTreeMap<String, T>>,
    /// Makes the state of a tenant that has none yet.
    pub make: Box<dyn Fn() -> T + Send + Sync + 'a>,
    /// Rebuilds what is derived from the stored maps after they were loaded.
    pub loaded: fn(&mut T),
}

/// A [`Collection`] over a [`TouchMap`] that every tenant has one of.
struct PerTenant<'a, T, K, V> {
    tenants: Tenants<'a, T>,
    get: fn(&T) -> &TouchMap<K, V>,
    get_mut: fn(&mut T) -> &mut TouchMap<K, V>,
}

impl<T: Send, K: Key + Clone, V: Serialize + DeserializeOwned> PerTenant<'_, T, K, V> {
    fn row(tenant: &str, k: &K, v: &V) -> Result<Row, String> {
        Ok(Row {
            key: (tenant.to_owned(), k.to_text()).to_text(),
            tenant: Some(tenant.to_owned()),
            body: encode(v)?,
        })
    }

    fn load(&self, rows: Vec<RowChange>, clear: bool) -> Result<Vec<RowChange>, String> {
        let (parsed, written) = parse::<(String, String), V>(rows)?;
        let mut guard = self.tenants.store.lock_untracked();
        let mut dirty = std::collections::BTreeSet::new();
        if clear {
            for (tenant, t) in guard.iter_mut() {
                (self.get_mut)(t).clear_loaded();
                dirty.insert(tenant.clone());
            }
        }
        for ((tenant, key), value) in parsed {
            let k = K::from_text(&key).ok_or_else(|| format!("object `{key}` has a bad key"))?;
            let t = guard
                .entry(tenant.clone())
                .or_insert_with(|| (self.tenants.make)());
            (self.get_mut)(t).load(k, value);
            dirty.insert(tenant);
        }
        for tenant in dirty {
            if let Some(t) = guard.get_mut(&tenant) {
                (self.tenants.loaded)(t);
            }
        }
        Ok(written)
    }
}

impl<T: Send, K: Key + Clone, V: Serialize + DeserializeOwned> Collection
    for PerTenant<'_, T, K, V>
{
    fn changes(&self) -> u64 {
        let guard = self.tenants.store.lock_untracked();
        guard
            .values()
            .map(|t| (self.get)(t).last)
            .max()
            .unwrap_or(0)
    }

    fn export(&self) -> Result<(u64, Vec<Row>), String> {
        let guard = self.tenants.store.lock_untracked();
        let mut last = 0;
        let mut rows = Vec::new();
        for (tenant, t) in guard.iter() {
            let map = (self.get)(t);
            last = last.max(map.last);
            for (k, v) in map {
                rows.push(Self::row(tenant, k, v)?);
            }
        }
        Ok((last, rows))
    }

    fn export_since(&self, since: u64) -> Result<Option<(u64, Delta)>, String> {
        let mut guard = self.tenants.store.lock_untracked();
        let mut last = 0;
        let mut delta = Vec::new();
        for (tenant, t) in guard.iter_mut() {
            let map = (self.get_mut)(t);
            last = last.max(map.last);
            let Some(keys) = map.touched_after(since) else {
                return Ok(None);
            };
            for (k, _) in keys {
                let row = map.get(&k).map(|v| Self::row(tenant, &k, v)).transpose()?;
                delta.push(((tenant.clone(), k.to_text()).to_text(), row));
            }
        }
        Ok(Some((last, delta)))
    }

    fn apply(&self, changes: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        self.load(changes, false)
    }

    fn replace(&self, rows: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        self.load(rows, true)
    }
}

/// A [`Collection`] over a [`TouchCell`] that every tenant has one of.
struct TenantCell<'a, T, V> {
    tenants: Tenants<'a, T>,
    get: fn(&T) -> &TouchCell<V>,
    get_mut: fn(&mut T) -> &mut TouchCell<V>,
}

impl<T: Send, V: Serialize + DeserializeOwned + Default> TenantCell<'_, T, V> {
    fn load(&self, rows: Vec<RowChange>, clear: bool) -> Result<Vec<RowChange>, String> {
        let (parsed, written) = parse::<String, V>(rows)?;
        let mut guard = self.tenants.store.lock_untracked();
        let mut dirty = std::collections::BTreeSet::new();
        if clear {
            for (tenant, t) in guard.iter_mut() {
                let cell = (self.get_mut)(t);
                cell.value = V::default();
                cell.present = false;
                dirty.insert(tenant.clone());
            }
        }
        for (tenant, value) in parsed {
            let t = guard
                .entry(tenant.clone())
                .or_insert_with(|| (self.tenants.make)());
            let cell = (self.get_mut)(t);
            cell.present = value.is_some();
            cell.value = value.unwrap_or_default();
            dirty.insert(tenant);
        }
        for tenant in dirty {
            if let Some(t) = guard.get_mut(&tenant) {
                (self.tenants.loaded)(t);
            }
        }
        Ok(written)
    }
}

impl<T: Send, V: Serialize + DeserializeOwned + Default> Collection for TenantCell<'_, T, V> {
    fn changes(&self) -> u64 {
        let guard = self.tenants.store.lock_untracked();
        guard
            .values()
            .map(|t| (self.get)(t).last)
            .max()
            .unwrap_or(0)
    }

    fn export(&self) -> Result<(u64, Vec<Row>), String> {
        let guard = self.tenants.store.lock_untracked();
        let mut last = 0;
        let mut rows = Vec::new();
        for (tenant, t) in guard.iter() {
            let cell = (self.get)(t);
            last = last.max(cell.last);
            if cell.present {
                rows.push(Row {
                    key: tenant.clone(),
                    tenant: Some(tenant.clone()),
                    body: encode(&cell.value)?,
                });
            }
        }
        Ok((last, rows))
    }

    fn apply(&self, changes: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        self.load(changes, false)
    }

    fn replace(&self, rows: Vec<RowChange>) -> Result<Vec<RowChange>, String> {
        self.load(rows, true)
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

impl<'a> Part<'a> {
    /// The [`TouchMap`] `get` and `get_mut` borrow from `store`.
    pub fn touched<S: Send, K: Key + Clone + 'a, V: Serialize + DeserializeOwned + 'a>(
        kind: &'static str,
        store: &'a Tracked<S>,
        get: fn(&S) -> &TouchMap<K, V>,
        get_mut: fn(&mut S) -> &mut TouchMap<K, V>,
        tenant: fn(&K, &V) -> Option<String>,
    ) -> Self {
        Self {
            kind,
            readable: false,
            objects: Box::new(TouchedOf {
                store,
                get,
                get_mut,
                tenant,
            }),
        }
    }

    /// The [`TouchMap`] every tenant's state has one of.
    pub fn per_tenant<T: Send, K: Key + Clone + 'a, V: Serialize + DeserializeOwned + 'a>(
        kind: &'static str,
        tenants: Tenants<'a, T>,
        get: fn(&T) -> &TouchMap<K, V>,
        get_mut: fn(&mut T) -> &mut TouchMap<K, V>,
    ) -> Self {
        Self {
            kind,
            readable: false,
            objects: Box::new(PerTenant {
                tenants,
                get,
                get_mut,
            }),
        }
    }

    /// The [`TouchCell`] every tenant's state has one of.
    pub fn tenant_cell<T: Send, V: Serialize + DeserializeOwned + Default + 'a>(
        kind: &'static str,
        tenants: Tenants<'a, T>,
        get: fn(&T) -> &TouchCell<V>,
        get_mut: fn(&mut T) -> &mut TouchCell<V>,
    ) -> Self {
        Self {
            kind,
            readable: false,
            objects: Box::new(TenantCell {
                tenants,
                get,
                get_mut,
            }),
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    type Store = Tracked<TouchMap<String, u32>>;

    fn part(store: &Store) -> Part<'_> {
        Part::touched("test", store, |s| s, |s| s, |_, _| None)
    }

    fn keys(delta: Delta) -> Vec<(String, bool)> {
        delta.into_iter().map(|(k, r)| (k, r.is_some())).collect()
    }

    #[test]
    fn a_touch_map_exports_only_what_changed() {
        let store = Store::default();
        for i in 0..1000 {
            lock_tracked(&store).insert(format!("{i:04}"), i);
        }
        let part = part(&store);
        let (saved, rows) = part.objects.export().unwrap();
        assert_eq!(rows.len(), 1000);
        // Reading is not a change.
        assert_eq!(lock_tracked(&store).get("0001"), Some(&1));
        assert!(lock_tracked(&store).get_mut("missing").is_none());
        assert_eq!(part.objects.changes(), saved);

        *lock_tracked(&store).get_mut("0002").unwrap() = 7;
        lock_tracked(&store).remove("0003");
        *lock_tracked(&store).or_default("new".to_owned()) = 1;
        lock_tracked(&store).retain(|_, v| *v != 4);
        let (now, delta) = part.objects.export_since(saved).unwrap().unwrap();
        assert!(now > saved);
        let expected = [
            ("0002", true),
            ("0003", false),
            ("0004", false),
            ("new", true),
        ];
        assert_eq!(
            keys(delta),
            expected.map(|(k, there)| (k.to_owned(), there))
        );
        // A save that failed asks again and gets the same.
        let (_, again) = part.objects.export_since(saved).unwrap().unwrap();
        assert_eq!(again.len(), 4);
        let (_, after) = part.objects.export_since(now).unwrap().unwrap();
        assert!(after.is_empty());
    }

    #[test]
    fn loading_is_not_a_change_and_drops_what_was_not_saved() {
        let store = Store::default();
        lock_tracked(&store).insert("local".to_owned(), 1);
        let part = part(&store);
        let before = part.objects.changes();
        let row = ("remote".to_owned(), Some(b"2".to_vec()));
        part.objects.replace(vec![row]).unwrap();
        assert_eq!(part.objects.changes(), before);
        assert_eq!(lock_tracked(&store).keys().collect::<Vec<_>>(), ["remote"]);
        let (_, delta) = part.objects.export_since(before).unwrap().unwrap();
        assert!(delta.is_empty());
    }

    #[test]
    fn a_touch_map_nobody_saves_stays_bounded() {
        let mut map = TouchMap::default();
        for i in 0..10_000_u64 {
            map.insert(i, ());
            map.remove(&i);
        }
        assert!(map.touched.len() <= 1100, "{}", map.touched.len());
        // It says so rather than leaving changes out.
        assert!(map.touched_after(0).is_none());
    }

    #[test]
    fn long_text_makes_a_short_key() {
        assert_eq!(key_text("host-1"), "host-1");
        let (a, b) = ("\u{1}".repeat(5000), "\u{1}".repeat(5001));
        assert_ne!(key_text(&a), key_text(&b));
        for text in [a, "\u{1}".repeat(MAX_KEY_TEXT)] {
            let inner = ("r".repeat(100), key_text(&text).into_owned()).to_text();
            assert!(("t".repeat(36), inner).to_text().len() <= 2048);
        }
    }

    #[test]
    fn tenants_have_their_own_maps() {
        let store: Tracked<BTreeMap<String, TouchMap<String, u32>>> = Tracked::default();
        let part = |store| {
            let tenants = Tenants {
                store,
                make: Box::new(TouchMap::default),
                loaded: |_| {},
            };
            Part::per_tenant("test", tenants, |t| t, |t| t)
        };
        for tenant in ["a", "b"] {
            lock_tracked(&store)
                .entry(tenant.to_owned())
                .or_default()
                .insert("k".to_owned(), 1);
        }
        let (at, rows) = part(&store).objects.export().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].tenant.as_deref(), Some("a"));
        lock_tracked(&store).get_mut("b").unwrap().remove("k");
        let (_, delta) = part(&store).objects.export_since(at).unwrap().unwrap();
        assert_eq!(keys(delta), [(r#"["b","k"]"#.to_owned(), false)]);

        let copy = Tracked::default();
        let rows = rows.into_iter().map(|r| (r.key, Some(r.body))).collect();
        part(&copy).objects.replace(rows).unwrap();
        assert_eq!(lock_tracked(&copy)["b"].get("k"), Some(&1));
    }
}
