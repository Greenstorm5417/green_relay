//! SMS-SUBMIT and SMS-DELIVER PDUs for SIM7600 PDU mode (3GPP TS 23.040).

use std::fmt::Write;

use super::{Segment, SmsEncoding};

const GSM_ALPHABET: &str = concat!(
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ",
    " !\"#¤%&'()*+,-./0123456789:;<=>?¡",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿",
    "abcdefghijklmnopqrstuvwxyzäöñüà"
);
const GSM_EXTENSION: &[(u8, char)] = &[
    (0x0A, '\x0c'),
    (0x14, '^'),
    (0x28, '{'),
    (0x29, '}'),
    (0x2F, '\\'),
    (0x3C, '['),
    (0x3D, '~'),
    (0x3E, ']'),
    (0x40, '|'),
    (0x65, '€'),
];

pub(crate) struct SubmitPdu {
    pub command: Vec<u8>,
    pub payload: Vec<u8>,
}

impl SubmitPdu {
    pub fn multipart(
        to: &str,
        part: &Segment,
        encoding: SmsEncoding,
        reference: u8,
        total: u8,
    ) -> Option<Self> {
        let (digits, address_type) = to.strip_prefix('+').map_or((to, 0x81), |n| (n, 0x91));
        let addr_len = u8::try_from(digits.len()).ok()?;
        let dcs = match encoding {
            SmsEncoding::Gsm7 => 0,
            SmsEncoding::Ucs2 => 8,
        };
        // Default SMSC, SMS-SUBMIT with TP-UDHI and relative validity, TP-MR.
        let mut pdu = vec![0, 0x51, 0, addr_len, address_type];
        for pair in digits.as_bytes().chunks(2) {
            let low = decimal_digit(*pair.first()?)?;
            let high = match pair.get(1) {
                Some(&digit) => decimal_digit(digit)?,
                None => 0xF,
            };
            pdu.push(low | (high << 4));
        }
        // TP-PID, TP-DCS and the same TP-VP as in text mode.
        pdu.extend([0, dcs, 167]);

        let mut data = vec![5, 0, 3, reference, total, part.seq];
        let length = match encoding {
            SmsEncoding::Gsm7 => {
                let header_septets = data.len().saturating_mul(8).div_ceil(7);
                let mut septets = Vec::new();
                for character in part.text.chars() {
                    if let Some((code, _)) = GSM_EXTENSION.iter().find(|(_, c)| *c == character) {
                        septets.extend([0x1b, *code]);
                    } else {
                        let index = GSM_ALPHABET.chars().position(|c| c == character)?;
                        septets.push(u8::try_from(index).ok()?);
                    }
                }
                for (index, septet) in (header_septets..).zip(septets.iter().copied()) {
                    write_septet(&mut data, index, septet)?;
                }
                header_septets.saturating_add(septets.len())
            }
            SmsEncoding::Ucs2 => {
                data.extend(part.text.encode_utf16().flat_map(u16::to_be_bytes));
                data.len()
            }
        };
        if data.len() > 140 {
            return None;
        }
        pdu.push(u8::try_from(length).ok()?);
        pdu.extend(data);

        let command = format!("AT+CMGS={}\r", pdu.len().saturating_sub(1)).into_bytes();
        let mut hex = String::with_capacity(pdu.len().saturating_mul(2));
        for byte in pdu {
            write!(hex, "{byte:02X}").ok()?;
        }
        let mut payload = hex.into_bytes();
        payload.push(crate::modem::SMS_SUBMIT);
        Some(Self { command, payload })
    }
}

fn decimal_digit(ascii: u8) -> Option<u8> {
    ascii.is_ascii_digit().then(|| ascii.saturating_sub(b'0'))
}

fn write_septet(bytes: &mut Vec<u8>, index: usize, value: u8) -> Option<()> {
    let bit = index.saturating_mul(7);
    let offset = bit / 8;
    let shift = bit % 8;
    bytes.resize(bit.saturating_add(7).div_ceil(8), 0);
    *bytes.get_mut(offset)? |= value << shift;
    if shift > 1 {
        *bytes.get_mut(offset.saturating_add(1))? |= value >> 8usize.saturating_sub(shift);
    }
    Some(())
}

fn read_septets(bytes: &[u8], start: usize, end: usize) -> Option<Vec<u8>> {
    if end.saturating_mul(7).div_ceil(8) > bytes.len() || start > end {
        return None;
    }
    (start..end)
        .map(|index| {
            let bit = index.saturating_mul(7);
            let offset = bit / 8;
            let bits = u16::from(*bytes.get(offset)?)
                | (u16::from(bytes.get(offset.saturating_add(1)).copied().unwrap_or(0)) << 8);
            u8::try_from((bits >> (bit % 8)) & 0x7f).ok()
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Concatenation {
    // The high bit outside the wire reference distinguishes 16-bit references.
    pub reference: u32,
    pub total: u8,
    pub sequence: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alphabet {
    Gsm7,
    EightBit,
    Ucs2,
}

impl Alphabet {
    fn from_dcs(dcs: u8) -> Option<Self> {
        match dcs {
            0x00..=0x1f | 0x40..=0x5f => match dcs & 0x0c {
                0 => Some(Self::Gsm7),
                4 => Some(Self::EightBit),
                8 => Some(Self::Ucs2),
                _ => None,
            },
            0xC0..=0xDF => Some(Self::Gsm7),
            0xE0..=0xEF => Some(Self::Ucs2),
            0xF0..=0xF7 if dcs & 4 == 0 => Some(Self::Gsm7),
            0xF0..=0xF7 => Some(Self::EightBit),
            _ => None,
        }
    }

    pub fn decode(self, data: &[u8]) -> String {
        match self {
            Self::Gsm7 => {
                let alphabet: Vec<char> = GSM_ALPHABET.chars().collect();
                let mut chars = data.iter().copied();
                let mut text = String::new();
                while let Some(code) = chars.next() {
                    let character = if code == 0x1B {
                        chars
                            .next()
                            .and_then(|extension| {
                                GSM_EXTENSION
                                    .iter()
                                    .find(|(code, _)| *code == extension)
                                    .map(|(_, c)| *c)
                            })
                            .unwrap_or(' ')
                    } else {
                        alphabet
                            .get(usize::from(code))
                            .copied()
                            .unwrap_or('\u{fffd}')
                    };
                    text.push(character);
                }
                text
            }
            Self::EightBit => data.iter().copied().map(char::from).collect(),
            Self::Ucs2 => {
                let (pairs, remainder) = data.as_chunks::<2>();
                let mut text: String =
                    char::decode_utf16(pairs.iter().copied().map(u16::from_be_bytes))
                        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                        .collect();
                if !remainder.is_empty() {
                    text.push(char::REPLACEMENT_CHARACTER);
                }
                text
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct DeliverPdu {
    pub sender: String,
    pub address_type: u8,
    pub timestamp: [u8; 7],
    pub dcs: u8,
    pub alphabet: Alphabet,
    pub concatenation: Option<Concatenation>,
    // Unpacked septets or raw bytes. Decode after assembly so a character can
    // span incoming parts.
    pub data: Vec<u8>,
}

impl DeliverPdu {
    pub fn from_cmgr(lines: &[String]) -> Option<Self> {
        let mut lines = lines.iter();
        let header = lines.find_map(|line| line.trim().strip_prefix("+CMGR:"))?;
        let length: usize = header.rsplit(',').next()?.trim().parse().ok()?;
        let hex = lines
            .find(|line| {
                let bytes = line.trim().as_bytes();
                !bytes.is_empty() && bytes.iter().all(u8::is_ascii_hexdigit)
            })?
            .trim();
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() || hex.len() > 512 {
            return None;
        }
        let bytes: Vec<u8> = pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect::<Option<_>>()?;
        let (&smsc_len, rest) = bytes.split_first()?;
        let tpdu = rest.get(usize::from(smsc_len)..)?;
        if tpdu.len() != length {
            return None;
        }
        Self::parse(tpdu)
    }

    fn parse(tpdu: &[u8]) -> Option<Self> {
        let [first, address_len, address_type, rest @ ..] = tpdu else {
            return None;
        };
        if first & 3 != 0 {
            return None;
        }
        let address_len = usize::from(*address_len);
        let (address, rest) = rest.split_at_checked(address_len.div_ceil(2))?;
        let sender = decode_address(address, address_len, *address_type)?;
        let [
            _pid,
            dcs,
            year,
            month,
            day,
            hour,
            minute,
            second,
            zone,
            length,
            data @ ..,
        ] = rest
        else {
            return None;
        };
        let alphabet = Alphabet::from_dcs(*dcs)?;
        let length = usize::from(*length);
        let header_len = if first & 0x40 == 0 {
            0
        } else {
            usize::from(*data.first()?).saturating_add(1)
        };
        let concatenation = if header_len == 0 {
            None
        } else {
            parse_header(data.get(1..header_len)?)?
        };
        let data = match alphabet {
            Alphabet::Gsm7 => read_septets(data, header_len.saturating_mul(8).div_ceil(7), length)?,
            _ => data.get(header_len..length)?.to_vec(),
        };

        Some(Self {
            sender,
            address_type: *address_type,
            timestamp: [*year, *month, *day, *hour, *minute, *second, *zone],
            dcs: *dcs,
            alphabet,
            concatenation,
            data,
        })
    }
}

fn decode_address(bytes: &[u8], length: usize, kind: u8) -> Option<String> {
    match kind & 0x70 {
        0x50 => {
            let septets = read_septets(bytes, 0, length.saturating_mul(4) / 7)?;
            Some(Alphabet::Gsm7.decode(&septets))
        }
        _ => {
            let mut address = String::new();
            if kind & 0x70 == 0x10 {
                address.push('+');
            }
            for nibble in bytes
                .iter()
                .flat_map(|byte| [byte & 15, byte >> 4])
                .take(length)
            {
                address.push(char::from(*b"0123456789*#abc".get(usize::from(nibble))?));
            }
            Some(address)
        }
    }
}

// None means a malformed header. A valid header can have unrelated elements.
fn parse_header(mut header: &[u8]) -> Option<Option<Concatenation>> {
    let mut result = None;
    while let [id, length, rest @ ..] = header {
        let (element, remaining) = rest.split_at_checked(usize::from(*length))?;
        header = remaining;
        let (reference, total, sequence) = match (id, element) {
            (0, [reference, total, sequence]) => (u32::from(*reference), *total, *sequence),
            (8, [hi, lo, total, sequence]) => (
                0x10000 | u32::from(u16::from_be_bytes([*hi, *lo])),
                *total,
                *sequence,
            ),
            (0 | 8, _) => return None,
            _ => continue,
        };
        if total == 0 || sequence == 0 || sequence > total || result.is_some() {
            return None;
        }
        result = Some(Concatenation {
            reference,
            total,
            sequence,
        });
    }
    header.is_empty().then_some(result)
}
