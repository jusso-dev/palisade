//! Windows Installer database stream-name coding, string pool, and table reader.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::bytes::u16_le;

use super::cfb::{CompoundFile, Entry};

/// Maximum strings read from `_StringPool`.
pub const MAX_STRINGS: usize = 1 << 22;
/// Maximum tables listed in `_Tables`.
pub const MAX_TABLES: usize = 4096;
/// Maximum columns allowed per table.
pub const MAX_COLUMNS: usize = 32;
/// Maximum rows read from any single table.
pub const MAX_TABLE_ROWS: usize = 1 << 18;
/// Maximum rows read from `_Columns`.
pub const MAX_COLUMN_ROWS: usize = MAX_TABLES * MAX_COLUMNS;

fn columns_schema() -> [Column; 4] {
    [
        Column {
            name: "Table".into(),
            ty: column::VALID | column::STRING | 64,
        },
        Column {
            name: "Number".into(),
            ty: column::VALID | 2,
        },
        Column {
            name: "Name".into(),
            ty: column::VALID | column::STRING | 64,
        },
        Column {
            name: "Type".into(),
            ty: column::VALID | 2,
        },
    ]
}

pub(crate) mod column {
    pub const VALID: u16 = 0x0100;
    pub const STRING: u16 = 0x0800;
    pub const NULLABLE: u16 = 0x1000;
}

/// Error returned when a database table or catalog cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TableError {
    /// String pool is missing or inconsistent with `_StringData`.
    StringPool(&'static str),
    /// `_Tables` or `_Columns` catalog is missing or malformed.
    Catalog(&'static str),
    /// Table stream size is not a multiple of its row size.
    RowSize {
        /// Table name.
        table: String,
    },
    /// Table exceeds [`MAX_TABLE_ROWS`] (or catalog row limit).
    TooManyRows {
        /// Table name.
        table: String,
    },
    /// Cell references a string ID outside the string pool.
    BadStringRef {
        /// Table name.
        table: String,
    },
    /// Expected column is missing or has an incompatible type.
    Schema {
        /// Table name.
        table: String,
        /// Column name.
        column: &'static str,
    },
}

crate::impl_display_error!(TableError => {
    Self::StringPool(why) => "string pool: {why}";
    Self::Catalog(why) => "table catalog: {why}";
    Self::RowSize { table } => "table {table}: not a whole number of rows";
    Self::TooManyRows { table } => "table {table}: too many rows";
    Self::BadStringRef { table } => "table {table}: bad string reference";
    Self::Schema { table, column } => "table {table}: missing or mistyped column {column}";
});

/// Decodes a Windows Installer compressed stream name from UTF-16 code units.
#[must_use]
pub fn decode_stream_name(name: &[u16]) -> String {
    let mut out = String::with_capacity(name.len().saturating_mul(2));
    let mut push = |u: u32| out.push(char::from_u32(u).unwrap_or(char::REPLACEMENT_CHARACTER));
    for &unit in name {
        let u = u32::from(unit);
        if (0x3800..0x4800).contains(&u) {
            let v = u - 0x3800;
            push(mime_char(v & 0x3f));
            push(mime_char((v >> 6) & 0x3f));
        } else if (0x4800..0x4840).contains(&u) {
            push(mime_char(u - 0x4800));
        } else {
            push(u);
        }
    }
    out
}

/// Encodes `name` into Windows Installer compressed stream UTF-16 units (`table` prepends U+4840).
#[must_use]
pub fn encode_stream_name(name: &str, table: bool) -> Vec<u16> {
    let mut out = Vec::new();
    if table {
        out.push(0x4840);
    }
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut i = 0;
    while let Some(&c) = units.get(i) {
        match mime_value(c) {
            Some(a) => match units.get(i + 1).and_then(|&n| mime_value(n)) {
                Some(b) => {
                    out.push(0x3800 + a + (b << 6));
                    i += 2;
                }
                None => {
                    out.push(0x4800 + a);
                    i += 1;
                }
            },
            None => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn mime_char(v: u32) -> u32 {
    match v {
        0..=9 => u32::from(b'0') + v,
        10..=35 => u32::from(b'A') + v - 10,
        36..=61 => u32::from(b'a') + v - 36,
        62 => u32::from(b'.'),
        _ => u32::from(b'_'),
    }
}

fn mime_value(c: u16) -> Option<u16> {
    let b = u8::try_from(c).ok()?;
    Some(u16::from(match b {
        b'0'..=b'9' => b - b'0',
        b'A'..=b'Z' => b - b'A' + 10,
        b'a'..=b'z' => b - b'a' + 36,
        b'.' => 62,
        b'_' => 63,
        _ => return None,
    }))
}

#[derive(Debug, Clone, Default)]
pub(crate) struct StringPool {
    pub codepage: u32,
    pub long_refs: bool,
    strings: Vec<Option<String>>,
    pub lossy: bool,
}

impl StringPool {
    fn parse(pool: &[u8], data: &[u8]) -> Result<Self, TableError> {
        if !pool.len().is_multiple_of(4) {
            return Err(TableError::StringPool("pool length"));
        }
        let word = |i: usize| u32::from(u16_le(pool, 2 * i).unwrap_or(0));
        let count = pool.len() / 4;
        if count > MAX_STRINGS {
            return Err(TableError::StringPool("too many strings"));
        }
        let (codepage, long_refs) = if count > 0 {
            (word(0) | ((word(1) & 0x7fff) << 16), word(1) & 0x8000 != 0)
        } else {
            (0, false)
        };
        let mut strings: Vec<Option<String>> = Vec::with_capacity(count);
        strings.push(None);
        let (mut offset, mut lossy, mut i) = (0_usize, false, 1);
        while i < count {
            let (len_word, refs) = (word(2 * i), word(2 * i + 1));
            if len_word == 0 && refs == 0 {
                strings.push(None);
                i += 1;
                continue;
            }
            let len = if len_word == 0 {
                if i + 1 >= count {
                    return Err(TableError::StringPool("long string at the end"));
                }
                let len = word(2 * i + 2) | (word(2 * i + 3) << 16);
                if len < 0x1_0000 {
                    return Err(TableError::StringPool("long entry for a short string"));
                }
                i += 2;
                len
            } else {
                i += 1;
                len_word
            };
            let len = usize::try_from(len).map_err(|_| TableError::StringPool("length"))?;
            let end = offset
                .checked_add(len)
                .ok_or(TableError::StringPool("strings run past _StringData"))?;
            let bytes = data
                .get(offset..end)
                .ok_or(TableError::StringPool("strings run past _StringData"))?;
            let (text, was_lossy) = decode(bytes, codepage);
            lossy |= was_lossy;
            strings.push(Some(text));
            offset = end;
        }
        if offset != data.len() {
            return Err(TableError::StringPool(
                "_StringData is longer than the pool",
            ));
        }
        Ok(Self {
            codepage,
            long_refs,
            strings,
            lossy,
        })
    }

    pub fn get(&self, id: u32) -> Result<Option<&str>, ()> {
        let i = usize::try_from(id).map_err(|_| ())?;
        match self.strings.get(i) {
            Some(s) => Ok(s.as_deref()),
            None if id == 0 => Ok(None),
            None => Err(()),
        }
    }

    fn ref_bytes(&self) -> usize {
        if self.long_refs { 3 } else { 2 }
    }
}

pub(crate) fn decode(bytes: &[u8], codepage: u32) -> (String, bool) {
    let map = |f: fn(u8) -> char| {
        let mut lossy = false;
        let s = bytes
            .iter()
            .map(|&b| {
                let c = f(b);
                lossy |= c == char::REPLACEMENT_CHARACTER;
                c
            })
            .collect();
        (s, lossy)
    };
    match codepage {
        65001 => match std::str::from_utf8(bytes) {
            Ok(s) => (s.to_owned(), false),
            Err(_) => (String::from_utf8_lossy(bytes).into_owned(), true),
        },
        0 | 1252 => map(cp1252),
        _ => map(|b| {
            if b.is_ascii() {
                char::from(b)
            } else {
                char::REPLACEMENT_CHARACTER
            }
        }),
    }
}

fn cp1252(b: u8) -> char {
    const HIGH: [u16; 32] = [
        0x20ac, 0xfffd, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160,
        0x2039, 0x0152, 0xfffd, 0x017d, 0xfffd, 0xfffd, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022,
        0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0xfffd, 0x017e, 0x0178,
    ];
    match b {
        0x80..=0x9f => HIGH
            .get(usize::from(b - 0x80))
            .and_then(|&u| char::from_u32(u32::from(u)))
            .unwrap_or(char::REPLACEMENT_CHARACTER),
        _ => char::from(b),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Column {
    pub name: String,
    pub ty: u16,
}

impl Column {
    fn width(&self, ref_bytes: usize) -> Option<usize> {
        if self.is_binary() {
            return Some(2);
        }
        if self.ty & column::STRING != 0 {
            return Some(ref_bytes);
        }
        match self.ty & 0xff {
            0..=2 => Some(2),
            4 => Some(4),
            _ => None,
        }
    }

    fn is_binary(&self) -> bool {
        self.ty & !column::NULLABLE == column::STRING | column::VALID
    }

    fn is_string(&self) -> bool {
        self.ty & column::STRING != 0 && !self.is_binary()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Int(i32),
    Str(u32),
    Stream,
}

#[derive(Debug, Clone)]
pub(crate) struct Table {
    pub name: String,
    pub columns: Vec<Column>,
    cells: Vec<Value>,
}

impl Table {
    pub fn row_count(&self) -> usize {
        self.cells
            .len()
            .checked_div(self.columns.len())
            .unwrap_or(0)
    }

    pub fn rows(&self) -> impl Iterator<Item = &[Value]> {
        self.cells.chunks(self.columns.len().max(1))
    }

    pub fn column(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }

    fn typed_column(
        &self,
        name: &'static str,
        pred: fn(&Column) -> bool,
    ) -> Result<usize, TableError> {
        self.column(name)
            .filter(|&i| self.columns.get(i).is_some_and(pred))
            .ok_or_else(|| TableError::Schema {
                table: self.name.clone(),
                column: name,
            })
    }

    pub fn string_column(&self, name: &'static str) -> Result<usize, TableError> {
        self.typed_column(name, Column::is_string)
    }

    pub fn int_column(&self, name: &'static str) -> Result<usize, TableError> {
        self.typed_column(name, |c| !c.is_string() && !c.is_binary())
    }
}

#[derive(Debug)]
pub(crate) struct Database<'a> {
    pub cf: CompoundFile<'a>,
    root: &'a Entry,
    pub strings: Result<StringPool, TableError>,
    columns_catalog: Result<Table, TableError>,
    pub table_names: Vec<String>,
    pub catalog_error: Option<TableError>,
}

impl<'a> Database<'a> {
    pub fn open(cf: CompoundFile<'a>, root: &'a Entry) -> Self {
        let mut db = Self {
            cf,
            root,
            strings: Err(TableError::StringPool("not read")),
            columns_catalog: Err(TableError::Catalog("not read")),
            table_names: Vec::new(),
            catalog_error: None,
        };
        db.strings = db.load_strings();
        db.columns_catalog = db.read_raw("_Columns", &columns_schema(), MAX_COLUMN_ROWS);
        match db.load_table_names() {
            Ok(names) => db.table_names = names,
            Err(e) => db.catalog_error = Some(e),
        }
        db
    }

    pub fn stream_entry(&self, name: &str, table: bool) -> Option<&'a Entry> {
        self.root
            .child(&encode_stream_name(name, table))
            .filter(|e| !e.is_storage)
    }

    fn stream_bytes(&self, name: &str, table: bool) -> Option<Vec<u8>> {
        self.stream_entry(name, table).map(|e| self.cf.stream(e))
    }

    fn load_strings(&self) -> Result<StringPool, TableError> {
        let pool = self
            .stream_bytes("_StringPool", true)
            .ok_or(TableError::StringPool("no _StringPool"))?;
        let data = self
            .stream_bytes("_StringData", true)
            .ok_or(TableError::StringPool("no _StringData"))?;
        StringPool::parse(&pool, &data)
    }

    fn pool(&self) -> Result<&StringPool, TableError> {
        self.strings.as_ref().map_err(Clone::clone)
    }

    fn load_table_names(&self) -> Result<Vec<String>, TableError> {
        let tables = self.read_raw(
            "_Tables",
            &[Column {
                name: "Name".into(),
                ty: column::VALID | column::STRING | 64,
            }],
            MAX_TABLES,
        )?;
        let pool = self.pool()?;
        let mut names = Vec::with_capacity(tables.row_count());
        for row in tables.rows() {
            match row.first() {
                Some(Value::Str(id)) => match pool.get(*id) {
                    Ok(Some(s)) => names.push(s.to_owned()),
                    _ => return Err(TableError::Catalog("_Tables names a bad string")),
                },
                _ => return Err(TableError::Catalog("_Tables has a null name")),
            }
            if names.len() > MAX_TABLES {
                return Err(TableError::Catalog("too many tables"));
            }
        }
        Ok(names)
    }

    pub fn has_table(&self, name: &str) -> bool {
        self.table_names.iter().any(|t| t == name)
    }

    fn columns(&self, table: &str) -> Result<Vec<Column>, TableError> {
        let pool = self.pool()?;
        let catalog = self.columns_catalog.as_ref().map_err(Clone::clone)?;
        let mut found: BTreeMap<i32, Column> = BTreeMap::new();
        for row in catalog.rows() {
            let (Some(Value::Str(t)), Some(&number), Some(&name), Some(&ty)) =
                (row.first(), row.get(1), row.get(2), row.get(3))
            else {
                continue;
            };
            if pool.get(*t) != Ok(Some(table)) {
                continue;
            }
            let (Value::Int(number), Value::Str(name), Value::Int(ty)) = (number, name, ty) else {
                return Err(TableError::Catalog("_Columns row with a null field"));
            };
            let name = match pool.get(name) {
                Ok(Some(s)) => s.to_owned(),
                _ => return Err(TableError::Catalog("_Columns names a bad string")),
            };
            let ty = u16::try_from(ty).map_err(|_| TableError::Catalog("column type"))?;
            if found.insert(number, Column { name, ty }).is_some() {
                return Err(TableError::Catalog("duplicate column number"));
            }
        }
        if found.len() > MAX_COLUMNS
            || found
                .keys()
                .enumerate()
                .any(|(i, &n)| usize::try_from(n) != Ok(i + 1))
        {
            return Err(TableError::Catalog("column numbers"));
        }
        if found.is_empty() {
            return Err(TableError::Catalog("table has no columns"));
        }
        Ok(found.into_values().collect())
    }

    pub fn table(&self, table: &str) -> Result<Option<Table>, TableError> {
        if let Some(e) = &self.catalog_error {
            return Err(e.clone());
        }
        if !self.has_table(table) {
            return Ok(None);
        }
        let columns = self.columns(table)?;
        self.read_raw(table, &columns, MAX_TABLE_ROWS).map(Some)
    }

    fn read_raw(
        &self,
        table: &str,
        columns: &[Column],
        max_rows: usize,
    ) -> Result<Table, TableError> {
        let pool = self.pool()?;
        let ref_bytes = pool.ref_bytes();
        let widths: Vec<usize> = columns
            .iter()
            .map(|c| c.width(ref_bytes))
            .collect::<Option<_>>()
            .ok_or_else(|| TableError::Schema {
                table: table.to_owned(),
                column: "width",
            })?;
        let row_size: usize = widths.iter().sum();
        let entry = self.stream_entry(table, true);
        let len = entry.map_or(0, |e| e.size);
        let row_size_u64 = u64::try_from(row_size).unwrap_or(u64::MAX);
        if row_size == 0 || !len.is_multiple_of(row_size_u64) {
            return Err(TableError::RowSize {
                table: table.to_owned(),
            });
        }
        let rows = usize::try_from(len / row_size_u64).unwrap_or(usize::MAX);
        if rows > max_rows {
            return Err(TableError::TooManyRows {
                table: table.to_owned(),
            });
        }
        let data = entry.map(|e| self.cf.stream(e)).unwrap_or_default();
        let ncols = columns.len();
        let mut out = vec![Value::Null; rows.saturating_mul(ncols)];
        let mut base = 0_usize;
        for (c, (col, &width)) in columns.iter().zip(&widths).enumerate() {
            for i in 0..rows {
                let at = base + i * width;
                let raw = data
                    .get(at..at + width)
                    .map(|b| {
                        b.iter()
                            .rev()
                            .fold(0_u32, |acc, &x| (acc << 8) | u32::from(x))
                    })
                    .unwrap_or(0);
                let value = if raw == 0 {
                    Value::Null
                } else if col.is_binary() {
                    Value::Stream
                } else if col.is_string() {
                    if pool.get(raw).is_err() {
                        return Err(TableError::BadStringRef {
                            table: table.to_owned(),
                        });
                    }
                    Value::Str(raw)
                } else if width == 2 {
                    Value::Int(i32::try_from(raw).unwrap_or(0) - 0x8000)
                } else {
                    Value::Int(i32::from_ne_bytes((raw ^ 0x8000_0000).to_ne_bytes()))
                };
                if let Some(cell) = out.get_mut(i * ncols + c) {
                    *cell = value;
                }
            }
            base += width * rows;
        }
        Ok(Table {
            name: table.to_owned(),
            columns: columns.to_vec(),
            cells: out,
        })
    }

    pub fn text(&self, value: Value) -> Option<&str> {
        match value {
            Value::Str(id) => self.strings.as_ref().ok()?.get(id).ok().flatten(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool_bytes(entries: &[(u32, u32)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|&(a, b)| {
                [
                    u16::try_from(a).unwrap().to_le_bytes(),
                    u16::try_from(b).unwrap().to_le_bytes(),
                ]
                .concat()
            })
            .collect()
    }

    #[test]
    fn stream_names_and_codepage_decode() {
        for (name, table) in [
            ("_StringPool", true),
            ("Property", true),
            ("Binary.Icon_1", false),
            ("a", false),
            ("ab", false),
            ("Media.cab", false),
        ] {
            let expected = if table {
                format!("\u{4840}{name}")
            } else {
                name.to_owned()
            };
            assert_eq!(
                decode_stream_name(&encode_stream_name(name, table)),
                expected
            );
        }
        assert_eq!(encode_stream_name("ab", false).len(), 1);
        assert_eq!(decode_stream_name(&encode_stream_name("a-b", false)), "a-b");
        assert_eq!(decode(&[0x80, b'a'], 1252), ("\u{20ac}a".to_owned(), false));
        assert!(decode(&[0x81], 0).1);
        assert_eq!(decode(&[0xe9], 932), ("\u{fffd}".to_owned(), true));
        assert_eq!(decode("é".as_bytes(), 65001), ("é".to_owned(), false));
    }

    #[test]
    fn string_pool_short_and_long_entries() {
        let pool = pool_bytes(&[(1252, 0), (3, 1), (0, 0)]);
        let p = StringPool::parse(&pool, b"abc").unwrap();
        assert_eq!(
            (p.get(1), p.get(2), p.get(0), p.long_refs),
            (Ok(Some("abc")), Ok(None), Ok(None), false)
        );
        assert!(p.get(9).is_err());
        assert!(StringPool::parse(&pool, b"abcd").is_err());
        assert!(StringPool::parse(&pool, b"ab").is_err());

        let mut data = vec![b'a'; 70_000];
        data.extend_from_slice(b"after");
        data.extend(std::iter::repeat_n(b'c', 140_000));
        let long_pool = pool_bytes(&[
            (1252, 0),
            (0, 3),
            (70_000 & 0xffff, 70_000 >> 16),
            (5, 1),
            (0, 7),
            (140_000 & 0xffff, 140_000 >> 16),
        ]);
        let p = StringPool::parse(&long_pool, &data).unwrap();
        assert_eq!(p.get(1).unwrap().map(str::len), Some(70_000));
        assert_eq!(p.get(2), Ok(Some("after")));
        assert_eq!(p.get(3).unwrap().map(str::len), Some(140_000));
        assert!(p.get(4).is_err());

        let swapped = pool_bytes(&[
            (1252, 0),
            (0, 70_000 >> 16),
            (70_000 & 0xffff, 3),
            (5, 1),
            (0, 140_000 >> 16),
            (140_000 & 0xffff, 7),
        ]);
        assert!(StringPool::parse(&swapped, &data).is_err());
        assert!(StringPool::parse(&pool_bytes(&[(1252, 0), (0, 1), (5, 0)]), b"after").is_err());
    }
}
