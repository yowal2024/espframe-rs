//! Proc mapping names are byte strings, not necessarily UTF-8. Parse only
//! the ASCII header fields; retain pathname bytes for exact module matching.

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MapLine<'a> {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub permissions: &'a [u8],
    pub path: &'a [u8],
}

fn field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    *rest = rest.trim_ascii_start();
    if rest.is_empty() {
        return None;
    }
    let end = rest
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(rest.len());
    let value = &rest[..end];
    *rest = &rest[end..];
    Some(value)
}

pub(crate) fn ascii_unsigned(bytes: &[u8], radix: u32) -> Option<u64> {
    if bytes.is_empty() || !matches!(radix, 10 | 16) {
        return None;
    }
    bytes.iter().try_fold(0u64, |value, &byte| {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        if u32::from(digit) >= radix {
            return None;
        }
        value
            .checked_mul(u64::from(radix))?
            .checked_add(u64::from(digit))
    })
}

pub(crate) fn parse_map_line(line: &[u8]) -> Result<MapLine<'_>, &'static str> {
    let mut rest = line;
    let range = field(&mut rest).ok_or("missing mapping range")?;
    let permissions = field(&mut rest).ok_or("missing mapping permissions")?;
    let offset = field(&mut rest).ok_or("missing mapping offset")?;
    let _device = field(&mut rest).ok_or("missing mapping device")?;
    let _inode = field(&mut rest).ok_or("missing mapping inode")?;
    if permissions.len() != 4
        || !matches!(permissions[0], b'r' | b'-')
        || !matches!(permissions[1], b'w' | b'-')
        || !matches!(permissions[2], b'x' | b'-')
        || !matches!(permissions[3], b'p' | b's')
    {
        return Err("invalid mapping permissions");
    }
    let separator = range
        .iter()
        .position(|&byte| byte == b'-')
        .ok_or("invalid mapping range")?;
    let start = ascii_unsigned(&range[..separator], 16).ok_or("invalid mapping start")?;
    let end = ascii_unsigned(&range[separator + 1..], 16).ok_or("invalid mapping end")?;
    if start >= end {
        return Err("empty or reversed mapping range");
    }
    let offset = ascii_unsigned(offset, 16).ok_or("invalid mapping offset")?;
    Ok(MapLine {
        start,
        end,
        offset,
        permissions,
        path: rest.trim_ascii_start(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_numbers_reject_signs_invalid_digits_and_overflow() {
        assert_eq!(ascii_unsigned(b"0123456789", 10), Some(123456789));
        assert_eq!(ascii_unsigned(b"aBcDeF", 16), Some(0xabcdef));
        assert_eq!(ascii_unsigned(b"ffffffffffffffff", 16), Some(u64::MAX));
        for bytes in [&b""[..], b"+1", b"-1", b"1g", b"\xff", b"10000000000000000"] {
            assert_eq!(ascii_unsigned(bytes, 16), None);
        }
        assert_eq!(ascii_unsigned(b"a", 10), None);
        assert_eq!(ascii_unsigned(b"18446744073709551616", 10), None);
    }

    #[test]
    fn mapping_names_preserve_non_utf8_and_spaces() {
        let line = b"1000-3000 r-xp 00001000 08:01 9 /data/with  spaces/\xff.so (deleted)";
        let entry = parse_map_line(line).unwrap();
        assert_eq!(
            (entry.start, entry.end, entry.offset),
            (0x1000, 0x3000, 0x1000)
        );
        assert_eq!(entry.permissions, b"r-xp");
        assert_eq!(entry.path, b"/data/with  spaces/\xff.so (deleted)");
    }

    #[test]
    fn anonymous_mappings_have_no_path() {
        assert_eq!(
            parse_map_line(b"1000-2000 rw-p 0 00:00 0").unwrap().path,
            b""
        );
    }

    #[test]
    fn malformed_headers_remain_errors() {
        for line in [
            &b"no header"[..],
            b"1000-2000 r-xp 0 00:00",
            b"\xff000-2000 r-xp 0 00:00 0 /libc.so",
            b"1000-2000 r-xp \xff 00:00 0 /libc.so",
            b"1000-1000 r-xp 0 00:00 0 /libc.so",
            b"2000-1000 r-xp 0 00:00 0 /libc.so",
            b"10000000000000000-20000000000000000 r-xp 0 00:00 0 /libc.so",
            b"1000-2000 junk 0 00:00 0 /libc.so",
        ] {
            assert!(parse_map_line(line).is_err(), "accepted {line:?}");
        }
    }
}
