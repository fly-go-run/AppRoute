// See V2/ruleset/mrs.go. Reuse the ordinary domain and CIDR validators
// after unpacking the trie or ranges, including when restoring disk cache.
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{io::Read, net::Ipv6Addr};

const MAX: usize = 8 << 20;
const MAX_ENTRIES: usize = 200_000;

fn number(bytes: &mut &[u8]) -> Option<usize> {
    usize::try_from(u64::from_be_bytes(bytes.split_off(..8)?.try_into().ok()?)).ok()
}

fn block<'a>(bytes: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
    let n = number(bytes)?.checked_mul(width)?;
    bytes.split_off(..n)
}

// Limit the Zstandard window before the decoder allocates its scratch space,
// including the single-segment form where frame content size is the window.
fn bounded_frame(bytes: &[u8]) -> Option<()> {
    let frame = bytes.strip_prefix(&[0x28, 0xb5, 0x2f, 0xfd])?;
    let (&flags, rest) = frame.split_first()?;
    if flags & 0x1f & !4 != 0 {
        return None;
    }
    if flags & 32 == 0 {
        if *rest.first()? > 104 {
            return None;
        }
    } else {
        let width = 1usize << (flags >> 6);
        let mut size = [0; 8];
        size[..width].copy_from_slice(rest.get(..width)?);
        if u64::from_le_bytes(size) > MAX as u64 {
            return None;
        }
    }
    Some(())
}

pub(super) fn decode(text: &str) -> Option<(&'static str, Vec<String>)> {
    let bytes = STANDARD.decode(text.strip_prefix("mrs:")?).ok()?;
    bounded_frame(&bytes)?;
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(bytes.as_slice()).ok()?;
    let mut raw = Vec::new();
    (&mut decoder)
        .take((MAX + 1) as u64)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() > MAX
        || !decoder.get_ref().is_empty()
        || decoder
            .decoder
            .get_checksum_from_data()
            .is_some_and(|expected| Some(expected) != decoder.decoder.get_calculated_checksum())
    {
        return None;
    }
    drop(decoder);
    let mut input = raw.strip_prefix(b"MRS\x01")?;
    let kind = *input.split_off_first()?;
    if number(&mut input)? > MAX_ENTRIES {
        return None;
    }
    block(&mut input, 1)?;
    if *input.split_off_first()? != 1 {
        return None;
    }
    let mut lines = Vec::new();
    let behavior = match kind {
        0 => {
            let leaves = block(&mut input, 8)?;
            let bitmap = block(&mut input, 8)?;
            let labels = block(&mut input, 1)?;
            if labels.is_empty() || labels.len() > 2_000_000 {
                return None;
            }
            // Children are numbered by their incoming label index + 1.
            // Store parent indices only. Reconstruct reversed keys at leaves.
            let mut parents = Vec::with_capacity(labels.len());
            let mut node = 0;
            for word in bitmap.chunks_exact(8) {
                let bits = u64::from_be_bytes(word.try_into().ok()?);
                for b in 0..64 {
                    if node > labels.len() {
                        if bits >> b != 0 {
                            return None;
                        }
                        break;
                    }
                    if bits & (1 << b) != 0 {
                        node += 1;
                        if node > parents.len() + 1 {
                            return None;
                        }
                    } else {
                        if parents.len() >= labels.len() {
                            return None;
                        }
                        parents.push(node as u32);
                    }
                }
            }
            if parents.len() != labels.len() || node != labels.len() + 1 {
                return None;
            }
            let mut size = 0;
            for (w, word) in leaves.chunks_exact(8).enumerate() {
                let mut bits = u64::from_be_bytes(word.try_into().ok()?);
                while bits != 0 {
                    let mut i = w * 64 + bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    if i == 0 || i > labels.len() || lines.len() >= MAX_ENTRIES {
                        return None;
                    }
                    let mut name = Vec::new();
                    while i > 0 {
                        if name.len() >= 255 {
                            return None;
                        }
                        name.push(labels[i - 1]);
                        i = parents[i - 1] as usize;
                    }
                    size += name.len() + 3;
                    if size > MAX {
                        return None;
                    }
                    let mut name = String::from_utf8(name).ok()?;
                    // An apex is encoded independently of its "+." descendants.
                    if name.starts_with("+.") {
                        name.remove(0);
                    }
                    lines.push(name);
                }
            }
            "domain"
        }
        1 => {
            for range in block(&mut input, 32)?.chunks_exact(32) {
                let from = Ipv6Addr::from(*range.first_chunk::<16>()?);
                let to = Ipv6Addr::from(*range.last_chunk::<16>()?);
                if from > to {
                    return None;
                }
                match (from.to_ipv4_mapped(), to.to_ipv4_mapped()) {
                    (Some(a), Some(b)) => {
                        lines.extend(ipnet::Ipv4Subnets::new(a, b, 0).map(|net| net.to_string()))
                    }
                    (None, None) => lines
                        .extend(ipnet::Ipv6Subnets::new(from, to, 0).map(|net| net.to_string())),
                    _ => return None,
                }
                if lines.len() > MAX_ENTRIES {
                    return None;
                }
            }
            "ipcidr"
        }
        _ => return None,
    };
    (input.is_empty() && !lines.is_empty()).then_some((behavior, lines))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(kind: u8, fields: &[u64], end: &[u8]) -> String {
        let mut raw = b"MRS\x01".to_vec();
        raw.push(kind);
        raw.extend(1u64.to_be_bytes());
        raw.extend(0u64.to_be_bytes());
        raw.push(1);
        for n in fields {
            raw.extend(n.to_be_bytes());
        }
        raw.extend(end);
        let bytes = ruzstd::encoding::compress_to_vec(
            raw.as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        format!("mrs:{}", STANDARD.encode(bytes))
    }
    #[test]
    fn domain_and_cidr() {
        let raw = fixture(0, &[1, 8, 1, 0b1101010, 3], b"cba");
        let (_, def) = super::super::parse_rules(&raw, "domain", "mrs").unwrap();
        assert_eq!(def["payload"][0], "abc");
        assert!(super::super::parse_rules(&raw, "ipcidr", "mrs").is_none());
        let mut range = Vec::new();
        for n in [0, 255] {
            range.extend(
                std::net::Ipv4Addr::new(192, 0, 2, n)
                    .to_ipv6_mapped()
                    .octets(),
            );
        }
        let (_, def) = super::super::parse_rules(&fixture(1, &[1], &range), "", "").unwrap();
        assert_eq!(def["payload"][0], "192.0.2.0/24");
        for raw in [
            fixture(0, &[1, 8, 1, 0, 3], b"cba"),
            fixture(0, &[1, 8, 1, 0b1111, 3], b"cba"),
            fixture(1, &[u64::MAX], &range),
        ] {
            assert!(decode(&raw).is_none());
        }
    }
}
