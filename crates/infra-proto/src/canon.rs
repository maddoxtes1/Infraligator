// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! JSON canonique : clés triées, aucun espace, UTF-8, entiers seulement.
use serde_json::Value;

#[derive(Debug, PartialEq, Eq)]
pub enum CanonError {
    /// Un nombre à virgule n'a pas de forme unique : interdit dans une action.
    Float,
    /// Au-delà de 2^53 le navigateur perdrait de la précision.
    IntegerRange,
    Json,
    NotCanonical,
}

const MAX_SAFE: u64 = 1 << 53;

pub fn to_canonical(v: &Value) -> Result<String, CanonError> {
    let mut out = String::new();
    write(v, &mut out)?;
    Ok(out)
}

fn write(v: &Value, out: &mut String) -> Result<(), CanonError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_SAFE {
                    return Err(CanonError::IntegerRange);
                }
                out.push_str(&i.to_string());
            } else if n.is_u64() {
                return Err(CanonError::IntegerRange);
            } else {
                return Err(CanonError::Float);
            }
        }
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write(&m[k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Lit un texte et refuse tout ce qui n'est pas déjà canonique. Les clés en
/// double, les espaces ajoutés ou les nombres exotiques sont donc rejetés.
pub fn parse_canonical(s: &str) -> Result<Value, CanonError> {
    let v: Value = serde_json::from_str(s).map_err(|_| CanonError::Json)?;
    if to_canonical(&v)? != s {
        return Err(CanonError::NotCanonical);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fixed_vectors() {
        let v = json!({"b":[1,-2,true,null],"a":{"z":"é\"\\\n\u{1}","A":0}});
        let c = to_canonical(&v).unwrap();
        assert_eq!(c, r#"{"a":{"A":0,"z":"é\"\\\n\u0001"},"b":[1,-2,true,null]}"#);
        assert_eq!(parse_canonical(&c).unwrap(), v);
    }

    #[test]
    fn rejects_ambiguous() {
        assert_eq!(to_canonical(&json!(1.5)), Err(CanonError::Float));
        for s in [
            r#"{"a":1,"a":2}"#,
            r#"{"b":1,"a":2}"#,
            r#"{"a": 1}"#,
            r#"{"a":1.0}"#,
            r#"{"a":1e3}"#,
            r#"{"a":"\u0041"}"#,
            r#"{"a":18446744073709551615}"#,
            "{\"a\":1}\n",
            "",
        ] {
            assert!(parse_canonical(s).is_err(), "{s}");
        }
    }
}
