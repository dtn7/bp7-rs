//! Thin helpers over `ciborium` that keep the slice-in, `Vec`-out calling style of the
//! previous CBOR backend, including its refusal of trailing bytes after a data item.

use serde::{
    Serialize,
    de::{self, DeserializeOwned, IgnoredAny, SeqAccess},
};

/// Error returned when decoding CBOR fails.
pub(crate) type DecodeError = ciborium::de::Error<std::io::Error>;

/// Decode exactly one CBOR data item that spans the whole slice.
pub(crate) fn from_slice<T: DeserializeOwned>(data: &[u8]) -> Result<T, DecodeError> {
    let mut reader = data;
    let value = ciborium::from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(DecodeError::Semantic(None, "trailing data".into()));
    }
    Ok(value)
}

/// Encode a value as CBOR into a new buffer.
pub(crate) fn to_vec<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Vec<u8>, ciborium::ser::Error<std::io::Error>> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)?;
    Ok(buf)
}

/// Encode a value as CBOR into a writer.
pub(crate) fn to_writer<T: Serialize + ?Sized, W: std::io::Write>(
    writer: W,
    value: &T,
) -> Result<(), ciborium::ser::Error<std::io::Error>> {
    ciborium::into_writer(value, writer)
}

/// Finish reading an array: fail if it holds more items than expected.
///
/// A visitor has to call this after its last item, as `ciborium` leaves the rest of an
/// array, including the break of an indefinite-length one, in the input otherwise.
pub(crate) fn end_seq<'de, A: SeqAccess<'de>>(seq: &mut A) -> Result<(), A::Error> {
    match seq.next_element::<IgnoredAny>()? {
        None => Ok(()),
        Some(_) => Err(de::Error::custom("trailing data in array")),
    }
}
