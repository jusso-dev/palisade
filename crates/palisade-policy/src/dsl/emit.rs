//! Writes a serializable value as block-style YAML typed identically by YAML 1.1 and 1.2 readers.

use core::fmt::{self, Write as _};

use serde::Serialize;
use serde::ser::{self, Impossible};

use super::parse::{Value, resolve_plain};

enum Out {
    Null,
    Bool(bool),
    Int(String),
    Str(String),
    Seq(Vec<Out>),
    Map(Vec<(String, Out)>),
}

/// A value could not be written as policy YAML.
#[derive(Debug)]
pub struct WriteError(String);

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for WriteError {}
impl ser::Error for WriteError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

pub(crate) fn to_string<T: Serialize + ?Sized>(
    value: &T,
    header: &str,
) -> Result<String, WriteError> {
    let mut text = String::from(header);
    match value.serialize(Serializer)? {
        Out::Map(entries) if !entries.is_empty() => write_map(&mut text, &entries, 0, None),
        Out::Seq(items) if !items.is_empty() => write_seq(&mut text, &items, 0),
        scalar => {
            write_scalar(&mut text, &scalar);
            text.push('\n');
        }
    }
    Ok(text)
}

const MAX_IMPLICIT_KEY_BYTES: usize = 1000;

fn indent(text: &mut String, n: usize) {
    text.extend(core::iter::repeat_n(' ', n));
}

fn write_map(text: &mut String, entries: &[(String, Out)], level: usize, lead: Option<&str>) {
    for (i, (key, value)) in entries.iter().enumerate() {
        match lead {
            Some(lead) if i == 0 => text.push_str(lead),
            _ => indent(text, level),
        }
        let start = text.len();
        write_str(text, key);
        if text.len() - start > MAX_IMPLICIT_KEY_BYTES {
            text.insert_str(start, "? ");
            text.push('\n');
            indent(text, level);
        }
        text.push(':');
        write_value(text, value, level + 2);
    }
}

fn write_seq(text: &mut String, items: &[Out], level: usize) {
    for item in items {
        indent(text, level);
        match item {
            Out::Map(entries) if !entries.is_empty() => {
                write_map(text, entries, level + 2, Some("- "))
            }
            _ => {
                text.push('-');
                write_value(text, item, level + 2);
            }
        }
    }
}

fn write_value(text: &mut String, value: &Out, level: usize) {
    match value {
        Out::Map(entries) if !entries.is_empty() => {
            text.push('\n');
            write_map(text, entries, level, None);
        }
        Out::Seq(items) if !items.is_empty() => {
            text.push('\n');
            write_seq(text, items, level);
        }
        _ => {
            text.push(' ');
            write_scalar(text, value);
            text.push('\n');
        }
    }
}

fn write_scalar(text: &mut String, value: &Out) {
    match value {
        Out::Null => text.push_str("null"),
        Out::Bool(b) => text.push_str(if *b { "true" } else { "false" }),
        Out::Int(n) => text.push_str(n),
        Out::Str(s) => write_str(text, s),
        Out::Seq(_) => text.push_str("[]"),
        Out::Map(_) => text.push_str("{}"),
    }
}

fn is_plain_safe(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let number_like = first.is_ascii_digit()
        && s.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | '+' | ':' | 'e' | 'E'));
    (first.is_ascii_alphanumeric() || matches!(first, '_' | '/' | '\\' | '('))
        && !number_like
        && !s.ends_with(' ')
        && chars.all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    ' ' | '_' | '.' | '-' | '/' | '\\' | '(' | ')' | '+' | '=' | '%'
                )
        })
        && matches!(resolve_plain(s), Ok(Value::Str(ref t)) if t == s)
}

fn write_str(text: &mut String, s: &str) {
    if is_plain_safe(s) {
        text.push_str(s);
        return;
    }
    text.push('"');
    for c in s.chars() {
        match c {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            '\n' => text.push_str("\\n"),
            '\t' => text.push_str("\\t"),
            '\r' => text.push_str("\\r"),
            '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{feff}'
            | '\u{fffe}'
            | '\u{ffff}' => {
                let _ = write!(text, "\\u{:04X}", u32::from(c));
            }
            c => text.push(c),
        }
    }
    text.push('"');
}

struct Serializer;
fn unsupported(what: &str) -> WriteError {
    WriteError(format!("{what} cannot be written as policy YAML"))
}

macro_rules! ser_prim {
    ($($fn:ident($v:ident: $ty:ty) => $body:expr),* $(,)?) => {
        $(fn $fn(self, $v: $ty) -> Result<Out, WriteError> { $body })*
    };
}

impl ser::Serializer for Serializer {
    type Ok = Out;
    type Error = WriteError;
    type SerializeSeq = SeqSer;
    type SerializeTuple = SeqSer;
    type SerializeTupleStruct = SeqSer;
    type SerializeTupleVariant = VariantSer<SeqSer>;
    type SerializeMap = MapSer;
    type SerializeStruct = MapSer;
    type SerializeStructVariant = VariantSer<MapSer>;

    ser_prim!(
        serialize_bool(v: bool) => Ok(Out::Bool(v)),
        serialize_i8(v: i8) => Ok(Out::Int(i64::from(v).to_string())),
        serialize_i16(v: i16) => Ok(Out::Int(i64::from(v).to_string())),
        serialize_i32(v: i32) => Ok(Out::Int(i64::from(v).to_string())),
        serialize_i64(v: i64) => Ok(Out::Int(v.to_string())),
        serialize_u8(v: u8) => Ok(Out::Int(u64::from(v).to_string())),
        serialize_u16(v: u16) => Ok(Out::Int(u64::from(v).to_string())),
        serialize_u32(v: u32) => Ok(Out::Int(u64::from(v).to_string())),
        serialize_u64(v: u64) => Ok(Out::Int(v.to_string())),
        serialize_f32(_v: f32) => Err(unsupported("a floating-point number")),
        serialize_f64(_v: f64) => Err(unsupported("a floating-point number")),
        serialize_char(v: char) => Ok(Out::Str(v.to_string())),
        serialize_str(v: &str) => Ok(Out::Str(v.to_owned())),
        serialize_bytes(_v: &[u8]) => Err(unsupported("a byte string")),
    );

    fn serialize_none(self) -> Result<Out, WriteError> {
        Ok(Out::Null)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Out, WriteError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<Out, WriteError> {
        Ok(Out::Null)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Out, WriteError> {
        Ok(Out::Null)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<Out, WriteError> {
        Ok(Out::Str(variant.to_owned()))
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<Out, WriteError> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Out, WriteError> {
        Ok(Out::Map(vec![(variant.to_owned(), value.serialize(self)?)]))
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<SeqSer, WriteError> {
        Ok(SeqSer(Vec::with_capacity(len.unwrap_or(0))))
    }
    fn serialize_tuple(self, len: usize) -> Result<SeqSer, WriteError> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(self, _: &'static str, len: usize) -> Result<SeqSer, WriteError> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<VariantSer<SeqSer>, WriteError> {
        Ok(VariantSer {
            variant,
            inner: SeqSer(Vec::with_capacity(len)),
        })
    }
    fn serialize_map(self, _: Option<usize>) -> Result<MapSer, WriteError> {
        Ok(MapSer {
            entries: Vec::new(),
            key: None,
        })
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<MapSer, WriteError> {
        self.serialize_map(None)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<VariantSer<MapSer>, WriteError> {
        Ok(VariantSer {
            variant,
            inner: MapSer {
                entries: Vec::new(),
                key: None,
            },
        })
    }
}

struct SeqSer(Vec<Out>);

macro_rules! impl_seq_ser {
    ($($tr:ident :: $method:ident),* $(,)?) => {
        $(impl ser::$tr for SeqSer {
            type Ok = Out;
            type Error = WriteError;
            fn $method<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), WriteError> {
                self.0.push(value.serialize(Serializer)?);
                Ok(())
            }
            fn end(self) -> Result<Out, WriteError> { Ok(Out::Seq(self.0)) }
        })*
    };
}
impl_seq_ser!(
    SerializeSeq::serialize_element,
    SerializeTuple::serialize_element,
    SerializeTupleStruct::serialize_field
);

struct MapSer {
    entries: Vec<(String, Out)>,
    key: Option<String>,
}

impl ser::SerializeMap for MapSer {
    type Ok = Out;
    type Error = WriteError;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), WriteError> {
        self.key = Some(key.serialize(KeySer)?);
        Ok(())
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), WriteError> {
        let key = self
            .key
            .take()
            .ok_or_else(|| WriteError("a map value was written before its key".to_owned()))?;
        self.entries.push((key, value.serialize(Serializer)?));
        Ok(())
    }
    fn end(self) -> Result<Out, WriteError> {
        Ok(Out::Map(self.entries))
    }
}

impl ser::SerializeStruct for MapSer {
    type Ok = Out;
    type Error = WriteError;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), WriteError> {
        self.entries
            .push((key.to_owned(), value.serialize(Serializer)?));
        Ok(())
    }
    fn end(self) -> Result<Out, WriteError> {
        Ok(Out::Map(self.entries))
    }
}

struct VariantSer<T> {
    variant: &'static str,
    inner: T,
}

impl ser::SerializeTupleVariant for VariantSer<SeqSer> {
    type Ok = Out;
    type Error = WriteError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), WriteError> {
        ser::SerializeSeq::serialize_element(&mut self.inner, value)
    }
    fn end(self) -> Result<Out, WriteError> {
        Ok(Out::Map(vec![(
            self.variant.to_owned(),
            Out::Seq(self.inner.0),
        )]))
    }
}

impl ser::SerializeStructVariant for VariantSer<MapSer> {
    type Ok = Out;
    type Error = WriteError;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), WriteError> {
        ser::SerializeStruct::serialize_field(&mut self.inner, key, value)
    }
    fn end(self) -> Result<Out, WriteError> {
        Ok(Out::Map(vec![(
            self.variant.to_owned(),
            Out::Map(self.inner.entries),
        )]))
    }
}

struct KeySer;
fn key_error() -> WriteError {
    WriteError("map keys must be text".to_owned())
}

macro_rules! reject_key {
    ($($fn:ident($($arg:ty),*) -> $ret:ty),* $(,)?) => {
        $(fn $fn(self, $(_: $arg),*) -> Result<$ret, WriteError> { Err(key_error()) })*
    };
}

impl ser::Serializer for KeySer {
    type Ok = String;
    type Error = WriteError;
    type SerializeSeq = Impossible<String, WriteError>;
    type SerializeTuple = Impossible<String, WriteError>;
    type SerializeTupleStruct = Impossible<String, WriteError>;
    type SerializeTupleVariant = Impossible<String, WriteError>;
    type SerializeMap = Impossible<String, WriteError>;
    type SerializeStruct = Impossible<String, WriteError>;
    type SerializeStructVariant = Impossible<String, WriteError>;

    fn serialize_str(self, v: &str) -> Result<String, WriteError> {
        Ok(v.to_owned())
    }
    fn serialize_char(self, v: char) -> Result<String, WriteError> {
        Ok(v.to_string())
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<String, WriteError> {
        Ok(variant.to_owned())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<String, WriteError> {
        value.serialize(self)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<String, WriteError> {
        Err(key_error())
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<String, WriteError> {
        Err(key_error())
    }

    reject_key!(
        serialize_bool(bool) -> String, serialize_i8(i8) -> String, serialize_i16(i16) -> String,
        serialize_i32(i32) -> String, serialize_i64(i64) -> String, serialize_u8(u8) -> String,
        serialize_u16(u16) -> String, serialize_u32(u32) -> String, serialize_u64(u64) -> String,
        serialize_f32(f32) -> String, serialize_f64(f64) -> String, serialize_bytes(&[u8]) -> String,
        serialize_none() -> String, serialize_unit() -> String, serialize_unit_struct(&'static str) -> String,
        serialize_seq(Option<usize>) -> Self::SerializeSeq,
        serialize_tuple(usize) -> Self::SerializeTuple,
        serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct,
        serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant,
        serialize_map(Option<usize>) -> Self::SerializeMap,
        serialize_struct(&'static str, usize) -> Self::SerializeStruct,
        serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant,
    );
}
