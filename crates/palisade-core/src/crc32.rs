//! Fast, `#![no_std]`, `#![forbid(unsafe_code)]` IEEE CRC-32 (ISO 3309 /
//! PKZIP / EVTX) using a compile-time slicing-by-8 lookup table.

const fn build_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0u32;
    while i < 256 {
        let mut crc = i;
        let mut b = 0;
        while b < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            b += 1;
        }
        t[0][i as usize] = crc;
        i += 1;
    }
    let mut k = 1usize;
    while k < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = t[k - 1][j];
            t[k][j] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            j += 1;
        }
        k += 1;
    }
    t
}

static TABLES: [[u32; 256]; 8] = build_tables();

/// Continues an IEEE CRC-32 calculation from a previous finalized `crc` value.
#[must_use]
pub fn update(crc: u32, mut data: &[u8]) -> u32 {
    let mut c = !crc;
    while data.len() >= 8 {
        let (chunk, rest) = data.split_at(8);
        data = rest;
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ c;
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        c = TABLES[7][(lo & 0xff) as usize]
            ^ TABLES[6][((lo >> 8) & 0xff) as usize]
            ^ TABLES[5][((lo >> 16) & 0xff) as usize]
            ^ TABLES[4][((lo >> 24) & 0xff) as usize]
            ^ TABLES[3][(hi & 0xff) as usize]
            ^ TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ TABLES[0][((hi >> 24) & 0xff) as usize];
    }
    for &b in data {
        c = (c >> 8) ^ TABLES[0][((c ^ u32::from(b)) & 0xff) as usize];
    }
    !c
}

/// Computes the IEEE CRC-32 of `data`.
#[must_use]
pub fn checksum(data: &[u8]) -> u32 {
    update(0, data)
}
