//! CTAP2 deterministic (canonical) CBOR encoding and decoding built on `ciborium`.
//!
//! Per FIDO CTAP2 Section 6 ("CBOR Canonicalization"):
//! - Integers and lengths MUST use the smallest possible encoding.
//! - Maps MUST NOT contain duplicate keys.
//! - Map keys MUST be sorted in the bytewise lexicographic order of their
//!   deterministic CBOR encodings (note: this places shorter keys of the same
//!   major type before longer ones, e.g. `"rk"` before `"plat"`, and unsigned
//!   integers before negative integers).
//! - Indefinite-length items MUST NOT be used.

use std::io::Cursor;

use ciborium::Value;
use thiserror::Error;

/// Errors returned by the canonical CBOR codec.
#[derive(Debug, Error)]
pub enum CborError {
    /// Failed to serialize a CBOR value.
    #[error("CBOR serialization error: {0}")]
    Encode(String),
    /// Failed to deserialize a CBOR value.
    #[error("CBOR deserialization error: {0}")]
    Decode(String),
    /// Input contained unconsumed trailing bytes after the CBOR item.
    #[error("trailing bytes after CBOR item ({0} remaining)")]
    TrailingBytes(usize),
    /// Map contained duplicate keys.
    #[error("duplicate key in CBOR map")]
    DuplicateMapKey,
}

/// Recursively canonicalize a `ciborium::Value` according to CTAP2 canonical CBOR rules.
pub fn canonicalize_value(value: Value) -> Result<Value, CborError> {
    match value {
        Value::Array(items) => {
            let canonical_items = items
                .into_iter()
                .map(canonicalize_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Value::Array(canonical_items))
        }
        Value::Map(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, Value, Value)> =
                Vec::with_capacity(entries.len());

            for (key, val) in entries {
                let canonical_key = canonicalize_value(key)?;
                let canonical_val = canonicalize_value(val)?;
                let mut key_bytes = Vec::new();
                ciborium::into_writer(&canonical_key, &mut key_bytes)
                    .map_err(|err| CborError::Encode(err.to_string()))?;
                encoded_entries.push((key_bytes, canonical_key, canonical_val));
            }

            // CTAP2 Section 6: sort keys by bytewise lexicographical order of
            // their deterministic CBOR encodings.
            encoded_entries.sort_by(|a, b| a.0.cmp(&b.0));

            for window in encoded_entries.windows(2) {
                if window[0].0 == window[1].0 {
                    return Err(CborError::DuplicateMapKey);
                }
            }

            let sorted = encoded_entries
                .into_iter()
                .map(|(_, k, v)| (k, v))
                .collect();
            Ok(Value::Map(sorted))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(tag, Box::new(canonicalize_value(*inner)?))),
        primitive => Ok(primitive),
    }
}

/// Encode a `ciborium::Value` into strict CTAP2 canonical CBOR bytes.
pub fn encode_canonical(value: &Value) -> Result<Vec<u8>, CborError> {
    let canonical = canonicalize_value(value.clone())?;
    let mut out = Vec::new();
    ciborium::into_writer(&canonical, &mut out)
        .map_err(|err| CborError::Encode(err.to_string()))?;
    Ok(out)
}

/// Decode a single CBOR item from `bytes`, rejecting trailing garbage bytes.
pub fn decode_cbor(bytes: &[u8]) -> Result<Value, CborError> {
    let mut cursor = Cursor::new(bytes);
    let value: Value =
        ciborium::from_reader(&mut cursor).map_err(|err| CborError::Decode(err.to_string()))?;

    let consumed = usize::try_from(cursor.position()).unwrap_or(bytes.len());
    if consumed != bytes.len() {
        return Err(CborError::TrailingBytes(bytes.len() - consumed));
    }

    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_map_sorts_keys_by_encoded_byte_order() {
        // In CTAP2 canonical CBOR:
        // "rk" -> 0x62 0x72 0x6b
        // "up" -> 0x62 0x75 0x70
        // "plat" -> 0x64 0x70 0x6c 0x61 0x74
        // Bytewise order: "rk" < "up" < "plat" (because 0x62 < 0x64!).
        let map = Value::Map(vec![
            (Value::Text("plat".into()), Value::Bool(false)),
            (Value::Text("up".into()), Value::Bool(true)),
            (Value::Text("rk".into()), Value::Bool(false)),
        ]);

        let bytes = encode_canonical(&map).expect("canonical encode");
        let decoded = decode_cbor(&bytes).expect("decode");
        let Value::Map(entries) = decoded else {
            panic!("expected map");
        };

        let keys: Vec<&str> = entries
            .iter()
            .map(|(k, _)| k.as_text().expect("text key"))
            .collect();
        assert_eq!(keys, vec!["rk", "up", "plat"]);
    }

    #[test]
    fn canonical_map_sorts_positive_and_negative_integers_per_ctap2() {
        // Unsigned ints (major type 0: 0x01, 0x02) sort BEFORE negative ints
        // (major type 1: -1 => 0x20, -2 => 0x21).
        let map = Value::Map(vec![
            (Value::Integer((-2).into()), Value::Bool(true)),
            (Value::Integer(2.into()), Value::Bool(true)),
            (Value::Integer((-1).into()), Value::Bool(true)),
            (Value::Integer(1.into()), Value::Bool(true)),
        ]);

        let bytes = encode_canonical(&map).expect("canonical encode");
        let decoded = decode_cbor(&bytes).expect("decode");
        let Value::Map(entries) = decoded else {
            panic!("expected map");
        };

        let keys: Vec<i128> = entries
            .iter()
            .map(|(k, _)| i128::from(k.as_integer().expect("int key")))
            .collect();
        assert_eq!(keys, vec![1, 2, -1, -2]);
    }

    #[test]
    fn canonical_map_rejects_duplicate_keys() {
        let map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Bool(true)),
            (Value::Integer(1.into()), Value::Bool(false)),
        ]);

        let err = encode_canonical(&map).expect_err("duplicate key must fail");
        assert!(matches!(err, CborError::DuplicateMapKey));
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut bytes = encode_canonical(&Value::Integer(1.into())).expect("encode");
        bytes.push(0xFF);
        let err = decode_cbor(&bytes).expect_err("trailing byte must fail");
        assert!(matches!(err, CborError::TrailingBytes(1)));
    }
}
