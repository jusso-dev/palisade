//! Refuse unknown protobuf fields before prost can discard them. The agent's
//! HTTPS contract already refuses unknown fields, including in nested reports.
use prost::{Message, bytes::Buf as _, encoding};
use std::marker::PhantomData;
use tonic::codec::{Codec, DecodeBuf, Decoder};

pub(super) struct Field(u32, Option<&'static [Field]>);
pub(super) trait Schema {
    const FIELDS: &'static [Field];
}
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/grpc/fields.rs"));

fn validate(mut data: &[u8], fields: &[Field]) -> Result<(), tonic::Status> {
    while !data.is_empty() {
        let (tag, wire) = encoding::decode_key(&mut data).map_err(invalid)?;
        let Field(_, child) = fields
            .iter()
            .find(|f| f.0 == tag)
            .ok_or_else(|| tonic::Status::invalid_argument("unknown protobuf field"))?;
        if let Some(child) = child {
            if wire != encoding::WireType::LengthDelimited {
                return Err(tonic::Status::invalid_argument(
                    "invalid nested protobuf field",
                ));
            }
            let len = usize::try_from(encoding::decode_varint(&mut data).map_err(invalid)?)
                .map_err(|_| tonic::Status::invalid_argument("oversized nested protobuf field"))?;
            let (nested, tail) = data.split_at_checked(len).ok_or_else(|| {
                tonic::Status::invalid_argument("truncated nested protobuf field")
            })?;
            // Accepted schemas form a fixed acyclic tree, with bounded depth.
            validate(nested, child)?;
            data = tail;
        } else {
            encoding::skip_field(wire, tag, &mut data, encoding::DecodeContext::default())
                .map_err(invalid)?;
        }
    }
    Ok(())
}

fn invalid(_: prost::DecodeError) -> tonic::Status {
    tonic::Status::invalid_argument("invalid protobuf field")
}

pub(super) struct StrictCodec<T, U>(PhantomData<(T, U)>);
impl<T, U> Default for StrictCodec<T, U> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

pub(super) struct StrictDecoder<U>(PhantomData<U>);

impl<T: Message + Send + 'static, U: Schema + Message + Default + Send + 'static> Codec
    for StrictCodec<T, U>
{
    type Encode = T;
    type Decode = U;
    type Encoder = tonic_prost::ProstEncoder<T>;
    type Decoder = StrictDecoder<U>;

    fn encoder(&mut self) -> Self::Encoder {
        tonic_prost::ProstEncoder::new(Default::default())
    }
    fn decoder(&mut self) -> Self::Decoder {
        StrictDecoder(PhantomData)
    }
}

impl<U: Schema + Message + Default> Decoder for StrictDecoder<U> {
    type Item = U;
    type Error = tonic::Status;

    fn decode(&mut self, source: &mut DecodeBuf<'_>) -> Result<Option<U>, Self::Error> {
        let bytes = source.copy_to_bytes(source.remaining());
        validate(&bytes, U::FIELDS)?;
        U::decode(bytes).map(Some).map_err(invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::{super::grpc::CheckInReport, *};

    #[test]
    fn wire_order_and_explicit_defaults_are_valid_but_unknown_fields_are_refused() {
        // Uptime (field 3) can precede version (field 1), even at its default.
        let input = [0x18, 0, 0x0a, 1, b'1'];
        assert!(validate(&input, CheckInReport::FIELDS).is_ok());
        // Unknown field 127, independent of the current last assigned field.
        assert!(validate(&[0xf8, 0x07, 1], CheckInReport::FIELDS).is_err());
        // LocalPolicyStatus (field 7): legitimate stale flag, then an unrecognised field 9.
        assert!(validate(&[0x3a, 2, 0x18, 1], CheckInReport::FIELDS).is_ok());
        assert!(validate(&[0x3a, 2, 0x48, 1], CheckInReport::FIELDS).is_err());
        assert!(validate(&[0x3a, 10, 0x18], CheckInReport::FIELDS).is_err());
    }
}
