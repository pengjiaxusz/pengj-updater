//! 零第三方依赖的 RFC 8259 轻量 JSON 解析器与确定性格式化器。
//!
//! 仅供 crate 内部序列化与解析 `update-manifest.json` 使用，避免引入额外第三方依赖，
//! 同时保证转义字符、Unicode 代理对、整数精度与缩进输出均完全合规。

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// 内部轻量 JSON 值树。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// 以稳定字段顺序与 2 空格缩进输出可读 JSON 文本。
    pub(crate) fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        write_pretty(self, 0, &mut out);
        out.push('\n');
        out
    }

    /// 以紧凑格式（无多余空白）输出确定性 JSON，供规范化签名载荷使用。
    pub(crate) fn to_compact_string(&self) -> String {
        let mut out = String::new();
        write_compact(self, &mut out);
        out
    }

    pub(crate) fn as_object_map(&self) -> Result<BTreeMap<String, &JsonValue>, String> {
        let Self::Object(entries) = self else {
            return Err(String::from("expected JSON object"));
        };
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.clone(), v);
        }
        Ok(map)
    }

    pub(crate) fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::String(s) => Ok(s.as_str()),
            _ => Err(String::from("expected JSON string")),
        }
    }

    pub(crate) fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::Uint(n) => Ok(*n),
            _ => Err(String::from("expected non-negative JSON integer")),
        }
    }

    pub(crate) fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(String::from("expected JSON boolean")),
        }
    }

    pub(crate) fn as_array(&self) -> Result<&[JsonValue], String> {
        match self {
            Self::Array(items) => Ok(items.as_slice()),
            _ => Err(String::from("expected JSON array")),
        }
    }
}

/// 解析完整 JSON 文本为 [`JsonValue`]。
pub(crate) fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing character at byte {}",
            parser.pos
        ));
    }
    Ok(value)
}

const MAX_NESTING_DEPTH: usize = 64;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_NESTING_DEPTH {
            return Err(String::from("JSON nesting depth exceeds limit"));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected end of JSON input"));
        };
        match b {
            b'"' => self.parse_string().map(JsonValue::String),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_uint().map(JsonValue::Uint),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn expect_literal(&mut self, literal: &[u8], value: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("leading zero in JSON number at offset {start}"));
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!(
                "floating-point number is not supported in manifest at offset {start}"
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in number"))?;
        slice
            .parse::<u64>()
            .map_err(|_| format!("integer out of u64 range at offset {start}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(String::from("unterminated string escape"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(String::from(
                                        "unpaired high surrogate in JSON string",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(String::from(
                                        "invalid low surrogate in JSON string",
                                    ));
                                }
                                let combined = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| String::from("invalid unicode scalar"))?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| String::from("invalid unicode escape"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(format!("invalid escape `\\{}`", esc as char)),
                    }
                }
                0x00..=0x1F => {
                    return Err(format!("unescaped control byte 0x{b:02x} in JSON string"));
                }
                _ => {
                    // 按 UTF-8 多字节完整读取非 ASCII 字符
                    let start = self.pos - 1;
                    let width = utf8_char_width(b)?;
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err(String::from("truncated UTF-8 sequence in JSON string"));
                    }
                    let text = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                    out.push_str(text);
                    self.pos = end;
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(String::from("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| String::from("invalid UTF-8 in \\uXXXX escape"))?;
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| format!("invalid hex escape `\\u{slice}`"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in array at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after object key at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in object at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

fn utf8_char_width(first: u8) -> Result<usize, String> {
    if first < 0x80 {
        Ok(1)
    } else if (first & 0xE0) == 0xC0 {
        Ok(2)
    } else if (first & 0xF0) == 0xE0 {
        Ok(3)
    } else if (first & 0xF8) == 0xF0 {
        Ok(4)
    } else {
        Err(format!("invalid UTF-8 leading byte 0x{first:02x}"))
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_pretty(value: &JsonValue, indent: usize, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Uint(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::String(s) => write_escaped_string(s, out),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (idx, item) in items.iter().enumerate() {
                push_indent(indent + 2, out);
                write_pretty(item, indent + 2, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(indent, out);
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (idx, (k, v)) in entries.iter().enumerate() {
                push_indent(indent + 2, out);
                write_escaped_string(k, out);
                out.push_str(": ");
                write_pretty(v, indent + 2, out);
                if idx + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(indent, out);
            out.push('}');
        }
    }
}

fn write_compact(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Uint(n) => {
            let _ = write!(out, "{n}");
        }
        JsonValue::String(s) => write_escaped_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_compact(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(k, out);
                out.push(':');
                write_compact(v, out);
            }
            out.push('}');
        }
    }
}

fn push_indent(spaces: usize, out: &mut String) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_pretty_and_compact_json_with_escapes() {
        let value = JsonValue::Object(vec![
            (String::from("schema_version"), JsonValue::Uint(1)),
            (
                String::from("text"),
                JsonValue::String(String::from("line1\n\"quoted\"\\slash")),
            ),
            (
                String::from("items"),
                JsonValue::Array(vec![JsonValue::Bool(true), JsonValue::Null]),
            ),
        ]);
        let pretty = value.to_pretty_string();
        let parsed = parse_json(&pretty).expect("parse pretty");
        assert_eq!(parsed, value);

        let compact = value.to_compact_string();
        let parsed_compact = parse_json(&compact).expect("parse compact");
        assert_eq!(parsed_compact, value);
    }

    #[test]
    fn rejects_malformed_json_inputs() {
        assert!(parse_json("").is_err());
        assert!(parse_json("{123: 1}").is_err());
        assert!(parse_json("[1, 2,]").is_err());
        assert!(parse_json("{\"a\": 01}").is_err());
        assert!(parse_json("\"unterminated").is_err());
    }
}
