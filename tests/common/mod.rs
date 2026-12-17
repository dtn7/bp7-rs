//! Slice-in, `Vec`-out CBOR helpers for the tests.

use serde::{Serialize, de::DeserializeOwned};

pub mod cbor {
    use super::*;

    pub fn to_vec<T: Serialize + ?Sized>(
        value: &T,
    ) -> Result<Vec<u8>, ciborium::ser::Error<std::io::Error>> {
        let mut buf = Vec::new();
        ciborium::into_writer(value, &mut buf)?;
        Ok(buf)
    }

    pub fn from_slice<T: DeserializeOwned>(
        data: &[u8],
    ) -> Result<T, ciborium::de::Error<std::io::Error>> {
        let mut reader = data;
        let value = ciborium::from_reader(&mut reader)?;
        if !reader.is_empty() {
            return Err(ciborium::de::Error::Semantic(None, "trailing data".into()));
        }
        Ok(value)
    }
}
