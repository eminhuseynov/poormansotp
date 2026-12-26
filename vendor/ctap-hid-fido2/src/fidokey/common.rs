use anyhow::Result;
use ciborium::value::Value;

/// Common payload creation function
///
/// # Arguments
///
/// * `map` - Vector of key-value pairs used as a CBOR map
/// * `command` - Command byte to prepend
///
/// # Returns
///
/// Byte sequence of serialized payload
///
/// poormans-otp patch: the map is put into CTAP2 canonical form (RFC 7049 §3.9:
/// map keys sorted by encoded length, then bytewise) before serialization.
/// Upstream emits keys in insertion order, which strict authenticators reject
/// (e.g. the largeBlobs command sent key 0x03 before 0x01/0x02, and extension maps
/// came out in caller order).
pub fn to_payload(map: Vec<(Value, Value)>, command: u8) -> Result<Vec<u8>> {
    let cbor = canonicalize(Value::Map(map));
    let mut payload = [command].to_vec();
    let mut serialized = Vec::new();
    ciborium::ser::into_writer(&cbor, &mut serialized)?;
    payload.append(&mut serialized);
    Ok(payload)
}

/// Recursively sort every map in `v` into CTAP2 canonical key order.
pub fn canonicalize(v: Value) -> Value {
    match v {
        Value::Map(entries) => {
            let mut keyed: Vec<(Vec<u8>, Value, Value)> = entries
                .into_iter()
                .map(|(k, val)| {
                    let mut enc = Vec::new();
                    // Serializing a Value into a Vec cannot fail.
                    let _ = ciborium::ser::into_writer(&k, &mut enc);
                    (enc, canonicalize(k), canonicalize(val))
                })
                .collect();
            keyed.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            Value::Map(keyed.into_iter().map(|(_, k, v)| (k, v)).collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize).collect()),
        Value::Tag(t, inner) => Value::Tag(t, Box::new(canonicalize(*inner))),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_int_and_text_keys() {
        let m = Value::Map(vec![
            (Value::from(3), Value::from(0)),
            (Value::from(1), Value::from(0)),
            (Value::from("largeBlobKey"), Value::from(true)),
            (Value::from("hmac-secret"), Value::from(true)),
            (Value::from("credProtect"), Value::from(3)),
        ]);
        let Value::Map(out) = canonicalize(m) else { panic!() };
        let keys: Vec<String> = out.iter().map(|(k, _)| format!("{k:?}")).collect();
        assert_eq!(
            keys,
            [
                "Integer(Integer(1))",
                "Integer(Integer(3))",
                "Text(\"credProtect\")",
                "Text(\"hmac-secret\")",
                "Text(\"largeBlobKey\")"
            ]
        );
    }
}
