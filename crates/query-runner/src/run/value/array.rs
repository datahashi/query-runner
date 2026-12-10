//! Postgres arrays, in binary and text form.

use serde_json::Value;

use crate::run::RunError;

use super::{decode_err, decode_pg_binary, decode_pg_text};

pub(super) fn array_element_oid(oid: u32) -> Option<u32> {
    match oid {
        1000 => Some(16),   // bool[]
        1001 => Some(17),   // bytea[]
        1005 => Some(21),   // int2[]
        1007 => Some(23),   // int4[]
        1009 => Some(25),   // text[]
        1014 => Some(1042), // bpchar[]
        1015 => Some(1043), // varchar[]
        1016 => Some(20),   // int8[]
        1021 => Some(700),  // float4[]
        1022 => Some(701),  // float8[]
        1028 => Some(26),   // oid[]
        1041 => Some(869),  // inet[]
        1115 => Some(1114), // timestamp[]
        1182 => Some(1082), // date[]
        1183 => Some(1083), // time[]
        1185 => Some(1184), // timestamptz[]
        1187 => Some(1186), // interval[]
        1231 => Some(1700), // numeric[]
        1270 => Some(1266), // timetz[]
        199 => Some(114),   // json[]
        2951 => Some(2950), // uuid[]
        3807 => Some(3802), // jsonb[]
        651 => Some(650),   // cidr[]
        _ => None,
    }
}

/// Postgres's MAXDIM: the most dimensions an array value can have.
const MAX_ARRAY_DIMENSIONS: i32 = 6;

pub(super) fn decode_array_binary(raw: &[u8]) -> Result<Value, RunError> {
    if raw.len() < 12 {
        return Err(decode_err("invalid array binary header"));
    }
    let ndim = i32::from_be_bytes(raw[0..4].try_into().expect("4 bytes"));
    let _has_null = i32::from_be_bytes(raw[4..8].try_into().expect("4 bytes"));
    let elem_oid = u32::from_be_bytes(raw[8..12].try_into().expect("4 bytes"));

    if ndim == 0 {
        return Ok(Value::Array(Vec::new()));
    }
    if ndim < 0 {
        return Err(decode_err("negative array dimensions"));
    }
    // WHY: each dimension is a level of recursion below, and the header comes from the
    // warehouse; Postgres itself never sends more than MAXDIM (6).
    if ndim > MAX_ARRAY_DIMENSIONS {
        return Err(decode_err("too many array dimensions"));
    }
    let ndim_usize = ndim as usize;
    let dims_end = 12 + ndim_usize * 8;
    if raw.len() < dims_end {
        return Err(decode_err("truncated array binary dimensions"));
    }
    let mut dims = Vec::with_capacity(ndim_usize);
    for d in 0..ndim_usize {
        let base = 12 + d * 8;
        let len = i32::from_be_bytes(raw[base..base + 4].try_into().expect("4 bytes"));
        if len < 0 {
            return Err(decode_err("negative array dimension length"));
        }
        dims.push(len as usize);
    }
    let mut cursor = dims_end;
    decode_array_dim_binary(raw, &mut cursor, elem_oid, &dims)
}

fn decode_array_dim_binary(
    raw: &[u8],
    cursor: &mut usize,
    elem_oid: u32,
    dims: &[usize],
) -> Result<Value, RunError> {
    let count = dims[0];
    // WHY: the count comes from the server; every element takes at least a 4-byte length,
    // so reserving more than the remaining bytes allow would only let a bad header abort us.
    let mut items = Vec::with_capacity(count.min(raw.len().saturating_sub(*cursor) / 4));
    if dims.len() == 1 {
        for _ in 0..count {
            if *cursor + 4 > raw.len() {
                return Err(decode_err("truncated array element length"));
            }
            let len = i32::from_be_bytes(raw[*cursor..*cursor + 4].try_into().expect("4 bytes"));
            *cursor += 4;
            if len == -1 {
                items.push(Value::Null);
            } else if len < 0 {
                return Err(decode_err("invalid array element length"));
            } else {
                let end = *cursor + (len as usize);
                if end > raw.len() {
                    return Err(decode_err("truncated array element payload"));
                }
                let val = decode_pg_binary(elem_oid, &raw[*cursor..end])?;
                *cursor = end;
                items.push(val);
            }
        }
    } else {
        for _ in 0..count {
            items.push(decode_array_dim_binary(raw, cursor, elem_oid, &dims[1..])?);
        }
    }
    Ok(Value::Array(items))
}

pub(super) fn decode_array_text(elem_oid: u32, text: &str) -> Result<Value, RunError> {
    let mut pos = 0;
    parse_array_text_level(text, &mut pos, elem_oid, 1)
}

fn parse_array_text_level(
    text: &str,
    pos: &mut usize,
    elem_oid: u32,
    dimension: i32,
) -> Result<Value, RunError> {
    // WHY: one level of recursion per `{`, in text the warehouse sent.
    if dimension > MAX_ARRAY_DIMENSIONS {
        return Err(decode_err("too many array dimensions"));
    }
    let bytes = text.as_bytes();
    if bytes.get(*pos) != Some(&b'{') {
        return Err(decode_err("expected '{' at start of array"));
    }
    *pos += 1;
    let mut items = Vec::new();
    if bytes.get(*pos) == Some(&b'}') {
        *pos += 1;
        return Ok(Value::Array(items));
    }
    loop {
        if bytes.get(*pos) == Some(&b'{') {
            items.push(parse_array_text_level(text, pos, elem_oid, dimension + 1)?);
        } else if bytes.get(*pos) == Some(&b'"') {
            *pos += 1;
            let mut buf = String::new();
            let mut closed = false;
            while *pos < bytes.len() {
                let b = bytes[*pos];
                *pos += 1;
                if b == b'\\' {
                    if *pos >= bytes.len() {
                        return Err(decode_err("unterminated escape in array element"));
                    }
                    // WHY: `pos` is always on a char boundary; the escaped char may be multi-byte.
                    let escaped = text[*pos..].chars().next().unwrap_or('\\');
                    buf.push(escaped);
                    *pos += escaped.len_utf8();
                } else if b == b'"' {
                    closed = true;
                    break;
                } else {
                    // WHY: slice the text, not the bytes, so a multi-byte char is copied whole
                    // without validating the rest of the array for every char.
                    let start = *pos - 1;
                    let ch = text[start..]
                        .chars()
                        .next()
                        .unwrap_or(char::REPLACEMENT_CHARACTER);
                    buf.push(ch);
                    *pos = start + ch.len_utf8();
                }
            }
            if !closed {
                return Err(decode_err("unterminated quoted array element"));
            }
            items.push(decode_pg_text(elem_oid, &buf)?);
        } else {
            let start = *pos;
            while *pos < bytes.len() && bytes[*pos] != b',' && bytes[*pos] != b'}' {
                *pos += 1;
            }
            let raw_elem = std::str::from_utf8(&bytes[start..*pos])
                .map_err(|_| decode_err("invalid utf-8 in array element"))?;
            if raw_elem.eq_ignore_ascii_case("NULL") {
                items.push(Value::Null);
            } else {
                items.push(decode_pg_text(elem_oid, raw_elem)?);
            }
        }
        match bytes.get(*pos) {
            Some(b',') => *pos += 1,
            Some(b'}') => {
                *pos += 1;
                return Ok(Value::Array(items));
            }
            _ => return Err(decode_err("unexpected end of array text")),
        }
    }
}
