//! Pure-Rust ISO/IEC 18004 QR Code Model 2 encoder and deterministic terminal
//! renderer for break-glass unlock tokens (#222).
//!
//! Uses Alphanumeric mode automatically when the input consists solely of
//! ISO 18004 alphanumeric characters (`0-9`, `A-Z`, ` $%*+-./:`) — which
//! includes every Crockford base32 [`super::unlock::UnlockToken::to_text`] —
//! and falls back to Byte mode (UTF-8) otherwise.
//!
//! Supports QR versions 1..=25 at Error Correction Level L (~7% recovery, up
//! to 1,852 alphanumeric characters / 1,273 bytes) and Level M (~15% recovery,
//! up to 1,452 alphanumeric characters / 997 bytes), which covers every valid
//! unlock token up to [`super::unlock::MAX_TEXT_LEN`].

#![forbid(unsafe_code)]

use std::fmt;

/// Highest QR version supported by this encoder.
pub const MAX_VERSION: u8 = 25;

/// Error correction level for QR code generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ecc {
    /// Low (~7% codeword recovery; smallest symbol).
    Low,
    /// Medium (~15% codeword recovery; good balance for screen/print scanning).
    #[default]
    Medium,
}

impl Ecc {
    /// Two-bit format indicator per ISO/IEC 18004 Table 12.
    const fn format_bits(self) -> u16 {
        match self {
            Self::Low => 0b01,
            Self::Medium => 0b00,
        }
    }
}

/// Why QR code encoding failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrError {
    /// Input is empty.
    Empty,
    /// Input exceeds the maximum capacity of Version 25 at the chosen error
    /// correction level.
    DataTooLong,
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "QR code input must not be empty",
            Self::DataTooLong => "QR code input exceeds maximum supported capacity",
        })
    }
}

impl std::error::Error for QrError {}

/// A rendered QR Code Model 2 symbol matrix (`size x size` dark/light modules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrCode {
    version: u8,
    ecc: Ecc,
    mask: u8,
    size: usize,
    modules: Vec<bool>,
}

impl QrCode {
    /// Encodes `text` as a QR Code Model 2 symbol with [`Ecc::Medium`] error
    /// correction (falling back to [`Ecc::Low`] if needed for very long
    /// payloads).
    ///
    /// # Errors
    ///
    /// [`QrError::Empty`] if `text` is empty, or [`QrError::DataTooLong`] if
    /// `text` cannot fit in Version 25.
    pub fn encode_text(text: &str) -> Result<Self, QrError> {
        match Self::encode_with_ecc(text, Ecc::Medium) {
            Ok(qr) => Ok(qr),
            Err(QrError::DataTooLong) => Self::encode_with_ecc(text, Ecc::Low),
            Err(e) => Err(e),
        }
    }

    /// Encodes `text` at an explicit error correction level `ecc`.
    ///
    /// # Errors
    ///
    /// [`QrError::Empty`] or [`QrError::DataTooLong`].
    pub fn encode_with_ecc(text: &str, ecc: Ecc) -> Result<Self, QrError> {
        if text.is_empty() {
            return Err(QrError::Empty);
        }
        let is_alnum = text.bytes().all(|b| alnum_value(b).is_some());
        let version = choose_version(text.len(), is_alnum, ecc).ok_or(QrError::DataTooLong)?;
        let size = version_size(version);
        let (ec_per_block, num_blocks) = ecc_params(version, ecc);

        let mut base = Grid::new(size);
        place_function_patterns(&mut base, version);
        let total_codewords = base.count_data_modules() / 8;
        let data_codewords = total_codewords.saturating_sub(ec_per_block * num_blocks);

        let data = encode_payload(text, is_alnum, version, data_codewords)?;
        let codewords = add_ecc_and_interleave(&data, total_codewords, ec_per_block, num_blocks);
        place_codewords(&mut base, &codewords);

        let mut best_mask = 0u8;
        let mut best_penalty = u32::MAX;
        let mut best_modules = Vec::new();

        for mask in 0..8u8 {
            let mut candidate = base.clone();
            apply_mask(&mut candidate, mask);
            draw_format_bits(&mut candidate, ecc, mask);
            if version >= 7 {
                draw_version_bits(&mut candidate, version);
            }
            let penalty = penalty_score(&candidate);
            if penalty < best_penalty {
                best_penalty = penalty;
                best_mask = mask;
                best_modules = candidate.modules;
            }
        }

        Ok(Self {
            version,
            ecc,
            mask: best_mask,
            size,
            modules: best_modules,
        })
    }

    /// QR symbol version (`1..=25`).
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Error correction level used.
    #[must_use]
    pub const fn ecc(&self) -> Ecc {
        self.ecc
    }

    /// Selected mask pattern (`0..=7`).
    #[must_use]
    pub const fn mask(&self) -> u8 {
        self.mask
    }

    /// Width and height of the symbol in modules (excluding quiet zone).
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Returns whether the module at `(x, y)` is dark (`true`) or light (`false`).
    /// Out-of-bounds coordinates return `false` (light quiet zone).
    #[must_use]
    pub fn module(&self, x: usize, y: usize) -> bool {
        if x >= self.size || y >= self.size {
            return false;
        }
        self.modules
            .get(y * self.size + x)
            .copied()
            .unwrap_or(false)
    }

    /// Renders the QR code using compact UTF-8 half-block characters
    /// (`█`, `▀`, `▄`, ` `) with a 2-module light quiet zone.
    ///
    /// Designed for dark-on-light or light-on-dark terminals; dark modules are
    /// filled (`█`) and light modules are spaces (` `). Set `invert = true`
    /// for dark-background terminals where lit glyphs appear brighter than the
    /// background.
    #[must_use]
    pub fn render_unicode(&self, invert: bool) -> String {
        let quiet = 2usize;
        let total = self.size + quiet * 2;
        let at = |x: usize, y: usize| -> bool {
            let dark = if x >= quiet && y >= quiet {
                self.module(x - quiet, y - quiet)
            } else {
                false
            };
            if invert { !dark } else { dark }
        };
        let mut out = String::with_capacity((total + 1) * total.div_ceil(2) * 3);
        let mut y = 0usize;
        while y < total {
            for x in 0..total {
                let top = at(x, y);
                let bot = if y + 1 < total { at(x, y + 1) } else { invert };
                let ch = match (top, bot) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                out.push(ch);
            }
            out.push('\n');
            y += 2;
        }
        out
    }

    /// Renders the QR code using pure printable ASCII (`##` for dark modules,
    /// `  ` for light modules) with a 4-module quiet zone (ISO/IEC 18004
    /// standard quiet zone width).
    #[must_use]
    pub fn render_ascii(&self) -> String {
        let quiet = 4usize;
        let total = self.size + quiet * 2;
        let mut out = String::with_capacity((total * 2 + 1) * total);
        for y in 0..total {
            for x in 0..total {
                let dark = x >= quiet && y >= quiet && self.module(x - quiet, y - quiet);
                out.push_str(if dark { "##" } else { "  " });
            }
            out.push('\n');
        }
        out
    }
}

/// ISO/IEC 18004 Table 5 alphanumeric character value (`0..=44`).
const fn alnum_value(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'A'..=b'Z' => Some((b - b'A' + 10) as u16),
        b' ' => Some(36),
        b'$' => Some(37),
        b'%' => Some(38),
        b'*' => Some(39),
        b'+' => Some(40),
        b'-' => Some(41),
        b'.' => Some(42),
        b'/' => Some(43),
        b':' => Some(44),
        _ => None,
    }
}

const fn version_size(version: u8) -> usize {
    17 + 4 * (version as usize)
}

/// Character count indicator bit length (ISO/IEC 18004 Table 3).
const fn count_bits(version: u8, is_alnum: bool) -> usize {
    match (version, is_alnum) {
        (1..=9, true) => 9,
        (10..=26, true) => 11,
        (1..=9, false) => 8,
        (10..=26, false) => 16,
        _ => 16,
    }
}

/// ISO/IEC 18004 Table 9: `(ec_codewords_per_block, num_blocks)` for versions
/// 1..=25 at Low and Medium error correction.
fn ecc_params(version: u8, ecc: Ecc) -> (usize, usize) {
    // 1-indexed lookup table for versions 1..=25.
    const LOW: [(usize, usize); 25] = [
        (7, 1),
        (10, 1),
        (15, 1),
        (20, 1),
        (26, 1),
        (18, 2),
        (20, 2),
        (24, 2),
        (30, 2),
        (18, 4),
        (20, 4),
        (24, 4),
        (26, 4),
        (30, 4),
        (22, 6),
        (24, 6),
        (28, 6),
        (30, 6),
        (28, 7),
        (28, 8),
        (28, 8),
        (28, 9),
        (30, 9),
        (30, 10),
        (26, 12),
    ];
    const MEDIUM: [(usize, usize); 25] = [
        (10, 1),
        (16, 1),
        (26, 1),
        (18, 2),
        (24, 2),
        (16, 4),
        (18, 4),
        (22, 4),
        (22, 5),
        (26, 5),
        (30, 5),
        (22, 8),
        (22, 9),
        (24, 9),
        (24, 10),
        (28, 10),
        (28, 11),
        (26, 13),
        (26, 14),
        (26, 16),
        (26, 17),
        (28, 17),
        (28, 18),
        (28, 20),
        (28, 21),
    ];
    let idx = usize::from(version).saturating_sub(1);
    match ecc {
        Ecc::Low => LOW.get(idx).copied().unwrap_or((7, 1)),
        Ecc::Medium => MEDIUM.get(idx).copied().unwrap_or((10, 1)),
    }
}

/// Alignment pattern center coordinates (ISO/IEC 18004 Annex E Table E.1) for
/// versions 1..=25.
fn alignment_positions(version: u8) -> &'static [usize] {
    match version {
        1 => &[],
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        7 => &[6, 22, 38],
        8 => &[6, 24, 42],
        9 => &[6, 26, 46],
        10 => &[6, 28, 50],
        11 => &[6, 30, 54],
        12 => &[6, 32, 58],
        13 => &[6, 34, 62],
        14 => &[6, 26, 46, 66],
        15 => &[6, 26, 48, 70],
        16 => &[6, 26, 50, 74],
        17 => &[6, 30, 54, 78],
        18 => &[6, 30, 56, 82],
        19 => &[6, 30, 58, 86],
        20 => &[6, 34, 62, 90],
        21 => &[6, 28, 50, 72, 94],
        22 => &[6, 26, 50, 74, 98],
        23 => &[6, 30, 54, 78, 102],
        24 => &[6, 28, 54, 80, 106],
        25 => &[6, 32, 58, 84, 110],
        _ => &[],
    }
}

/// Exact number of raw data+ECC codewords for `version` (ISO/IEC 18004 Table 1).
fn total_codewords_for_version(version: u8) -> usize {
    let size = version_size(version);
    let mut g = Grid::new(size);
    place_function_patterns(&mut g, version);
    g.count_data_modules() / 8
}

fn payload_bits(len: usize, is_alnum: bool, version: u8) -> usize {
    let header = 4 + count_bits(version, is_alnum);
    if is_alnum {
        header + (len / 2) * 11 + (len % 2) * 6
    } else {
        header + len * 8
    }
}

fn choose_version(len: usize, is_alnum: bool, ecc: Ecc) -> Option<u8> {
    for v in 1..=MAX_VERSION {
        let total = total_codewords_for_version(v);
        let (ec_per_block, num_blocks) = ecc_params(v, ecc);
        let data_bits = total.saturating_sub(ec_per_block * num_blocks) * 8;
        if payload_bits(len, is_alnum, v) <= data_bits {
            return Some(v);
        }
    }
    None
}

struct BitBuffer {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl BitBuffer {
    fn new(capacity_bytes: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity_bytes),
            bit_len: 0,
        }
    }

    fn push_bits(&mut self, value: u32, count: usize) {
        for shift in (0..count).rev() {
            let bit = ((value >> shift) & 1) as u8;
            let byte_idx = self.bit_len / 8;
            let bit_pos = 7 - (self.bit_len % 8);
            if byte_idx == self.bytes.len() {
                self.bytes.push(0);
            }
            if let Some(slot) = self.bytes.get_mut(byte_idx) {
                *slot |= bit << bit_pos;
            }
            self.bit_len += 1;
        }
    }
}

fn encode_payload(
    text: &str,
    is_alnum: bool,
    version: u8,
    data_codewords: usize,
) -> Result<Vec<u8>, QrError> {
    let data_bits = data_codewords * 8;
    let mut bits = BitBuffer::new(data_codewords);
    let len_u32 = u32::try_from(text.len()).map_err(|_| QrError::DataTooLong)?;

    if is_alnum {
        bits.push_bits(0b0010, 4); // Alphanumeric mode indicator.
        bits.push_bits(len_u32, count_bits(version, true));
        let (pairs, rem) = text.as_bytes().as_chunks::<2>();
        for &[ra, rb] in pairs {
            let a = u32::from(alnum_value(ra).ok_or(QrError::DataTooLong)?);
            let b = u32::from(alnum_value(rb).ok_or(QrError::DataTooLong)?);
            bits.push_bits(a * 45 + b, 11);
        }
        if let Some(&ra) = rem.first() {
            let a = u32::from(alnum_value(ra).ok_or(QrError::DataTooLong)?);
            bits.push_bits(a, 6);
        }
    } else {
        bits.push_bits(0b0100, 4); // Byte mode indicator.
        bits.push_bits(len_u32, count_bits(version, false));
        for &b in text.as_bytes() {
            bits.push_bits(u32::from(b), 8);
        }
    }

    if bits.bit_len > data_bits {
        return Err(QrError::DataTooLong);
    }
    // Terminator (up to 4 zero bits) and pad to byte boundary.
    let terminator = (data_bits - bits.bit_len).min(4);
    bits.push_bits(0, terminator);
    let rem = bits.bit_len % 8;
    if rem != 0 {
        bits.push_bits(0, 8 - rem);
    }

    // Pad with alternating 0xEC / 0x11 codewords.
    let mut pad_idx = 0usize;
    while bits.bytes.len() < data_codewords {
        bits.bytes.push(if pad_idx.is_multiple_of(2) {
            0xEC
        } else {
            0x11
        });
        pad_idx += 1;
    }
    Ok(bits.bytes)
}

/// GF(256) multiplication modulo primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            result ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
        i += 1;
    }
    result
}

/// Builds the Reed-Solomon generator polynomial of degree `degree` (leading `1`
/// omitted; returns `degree` coefficients from `x^(degree-1)` down to `x^0`).
fn rs_generator(degree: usize) -> Vec<u8> {
    let mut coeffs = vec![0u8; degree];
    if let Some(last) = coeffs.last_mut() {
        *last = 1;
    }
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            let next = coeffs.get(j + 1).copied().unwrap_or(0);
            if let Some(slot) = coeffs.get_mut(j) {
                *slot = gf_mul(*slot, root) ^ next;
            }
        }
        root = gf_mul(root, 0x02);
    }
    coeffs
}

/// Computes `ec_len` Reed-Solomon error correction bytes for `data`.
fn rs_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; generator.len()];
    for &byte in data {
        let factor = byte ^ rem.first().copied().unwrap_or(0);
        if !rem.is_empty() {
            rem.rotate_left(1);
            if let Some(last) = rem.last_mut() {
                *last = 0;
            }
        }
        for (r, &g) in rem.iter_mut().zip(generator.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn add_ecc_and_interleave(
    data: &[u8],
    total_codewords: usize,
    ec_per_block: usize,
    num_blocks: usize,
) -> Vec<u8> {
    let num_long = total_codewords % num_blocks;
    let num_short = num_blocks - num_long;
    let short_total = total_codewords / num_blocks;
    let short_data = short_total - ec_per_block;

    let generator = rs_generator(ec_per_block);
    let mut blocks: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(num_blocks);
    let mut offset = 0usize;

    for i in 0..num_blocks {
        let dlen = if i < num_short {
            short_data
        } else {
            short_data + 1
        };
        let slice = data.get(offset..offset + dlen).unwrap_or_default();
        let ecc = rs_remainder(slice, &generator);
        blocks.push((slice.to_vec(), ecc));
        offset += dlen;
    }

    let max_data_len = short_data + usize::from(num_long > 0);
    let mut out = Vec::with_capacity(total_codewords);
    for col in 0..max_data_len {
        for (d, _) in &blocks {
            if let Some(&b) = d.get(col) {
                out.push(b);
            }
        }
    }
    for col in 0..ec_per_block {
        for (_, e) in &blocks {
            if let Some(&b) = e.get(col) {
                out.push(b);
            }
        }
    }
    out
}

#[derive(Clone)]
struct Grid {
    size: usize,
    modules: Vec<bool>,
    function: Vec<bool>,
}

impl Grid {
    fn new(size: usize) -> Self {
        Self {
            size,
            modules: vec![false; size * size],
            function: vec![false; size * size],
        }
    }

    fn set_function(&mut self, x: usize, y: usize, dark: bool) {
        if x < self.size && y < self.size {
            let idx = y * self.size + x;
            if let Some(m) = self.modules.get_mut(idx) {
                *m = dark;
            }
            if let Some(f) = self.function.get_mut(idx) {
                *f = true;
            }
        }
    }

    fn set_data(&mut self, x: usize, y: usize, dark: bool) {
        if x < self.size && y < self.size {
            let idx = y * self.size + x;
            if let Some(m) = self.modules.get_mut(idx) {
                *m = dark;
            }
        }
    }

    fn is_function(&self, x: usize, y: usize) -> bool {
        self.function
            .get(y * self.size + x)
            .copied()
            .unwrap_or(true)
    }

    fn is_dark(&self, x: usize, y: usize) -> bool {
        self.modules
            .get(y * self.size + x)
            .copied()
            .unwrap_or(false)
    }

    fn count_data_modules(&self) -> usize {
        self.function.iter().filter(|&&f| !f).count()
    }
}

fn draw_finder(grid: &mut Grid, cx: usize, cy: usize) {
    for dy in -4isize..=4 {
        for dx in -4isize..=4 {
            let x = cx.checked_add_signed(dx);
            let y = cy.checked_add_signed(dy);
            if let (Some(x), Some(y)) = (x, y)
                && x < grid.size
                && y < grid.size
            {
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                grid.set_function(x, y, dark);
            }
        }
    }
}

fn draw_alignment(grid: &mut Grid, cx: usize, cy: usize) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            if let (Some(x), Some(y)) = (cx.checked_add_signed(dx), cy.checked_add_signed(dy)) {
                let dist = dx.abs().max(dy.abs());
                grid.set_function(x, y, dist != 1);
            }
        }
    }
}

fn place_function_patterns(grid: &mut Grid, version: u8) {
    let size = grid.size;

    // Timing patterns (row 6 and col 6).
    for i in 0..size {
        let dark = i.is_multiple_of(2);
        grid.set_function(6, i, dark);
        grid.set_function(i, 6, dark);
    }

    // Three finder patterns + separators.
    draw_finder(grid, 3, 3);
    draw_finder(grid, size - 4, 3);
    draw_finder(grid, 3, size - 4);

    // Alignment patterns (skip the three corners overlapping finders).
    let pos = alignment_positions(version);
    for (i, &py) in pos.iter().enumerate() {
        for (j, &px) in pos.iter().enumerate() {
            let is_corner = (i == 0 && j == 0)
                || (i == 0 && j + 1 == pos.len())
                || (i + 1 == pos.len() && j == 0);
            if !is_corner {
                draw_alignment(grid, px, py);
            }
        }
    }

    // Reserve format info areas and dark module (drawn with real bits per mask).
    draw_format_bits(grid, Ecc::Low, 0);
    if version >= 7 {
        draw_version_bits(grid, version);
    }
}

fn draw_format_bits(grid: &mut Grid, ecc: Ecc, mask: u8) {
    let data = (ecc.format_bits() << 3) | u16::from(mask & 0b111);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    let bits = ((data << 10) | rem) ^ 0x5412;

    let size = grid.size;
    // Copy 1: around top-left finder.
    for i in 0..=5 {
        grid.set_function(8, i, ((bits >> i) & 1) != 0);
    }
    grid.set_function(8, 7, ((bits >> 6) & 1) != 0);
    grid.set_function(8, 8, ((bits >> 7) & 1) != 0);
    grid.set_function(7, 8, ((bits >> 8) & 1) != 0);
    for i in 9..15 {
        grid.set_function(14 - i, 8, ((bits >> i) & 1) != 0);
    }

    // Copy 2: bottom-left and top-right.
    for i in 0..8 {
        grid.set_function(size - 1 - i, 8, ((bits >> i) & 1) != 0);
    }
    for i in 8..15 {
        grid.set_function(8, size - 15 + i, ((bits >> i) & 1) != 0);
    }
    // Always-dark module at (8, size - 8).
    grid.set_function(8, size - 8, true);
}

fn draw_version_bits(grid: &mut Grid, version: u8) {
    let mut rem = u32::from(version);
    for _ in 0..12 {
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
    }
    let bits = (u32::from(version) << 12) | rem;
    let size = grid.size;
    for i in 0..18 {
        let dark = ((bits >> i) & 1) != 0;
        let a = size - 11 + (i % 3);
        let b = i / 3;
        grid.set_function(a, b, dark);
        grid.set_function(b, a, dark);
    }
}

fn place_codewords(grid: &mut Grid, codewords: &[u8]) {
    let size = grid.size;
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut right = isize::try_from(size).unwrap_or(0) - 1;
    let mut upward = true;

    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..=1isize {
                let Some(x) = right.checked_sub(dx).and_then(|v| usize::try_from(v).ok()) else {
                    continue;
                };
                if !grid.is_function(x, y) {
                    let dark = if bit_idx < total_bits {
                        let byte = codewords.get(bit_idx / 8).copied().unwrap_or(0);
                        ((byte >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    grid.set_data(x, y, dark);
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
}

const fn mask_bit(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => (y / 2 + x / 3).is_multiple_of(2),
        5 => ((x * y) % 2) + ((x * y) % 3) == 0,
        6 => (((x * y) % 2) + ((x * y) % 3)).is_multiple_of(2),
        7 => (((x + y) % 2) + ((x * y) % 3)).is_multiple_of(2),
        _ => false,
    }
}

fn apply_mask(grid: &mut Grid, mask: u8) {
    let size = grid.size;
    for y in 0..size {
        for x in 0..size {
            if !grid.is_function(x, y) && mask_bit(mask, x, y) {
                let idx = y * size + x;
                if let Some(m) = grid.modules.get_mut(idx) {
                    *m = !*m;
                }
            }
        }
    }
}

/// ISO/IEC 18004 Section 7.8.3.1 mask evaluation penalty score.
fn penalty_score(grid: &Grid) -> u32 {
    let size = grid.size;
    let mut score = 0u32;

    // Rule 1: adjacent modules in row/column of same color (5+ -> 3 + (len - 5)).
    for y in 0..size {
        let mut run_color = grid.is_dark(0, y);
        let mut run_len = 1u32;
        for x in 1..size {
            let c = grid.is_dark(x, y);
            if c == run_color {
                run_len += 1;
                if run_len == 5 {
                    score += 3;
                } else if run_len > 5 {
                    score += 1;
                }
            } else {
                run_color = c;
                run_len = 1;
            }
        }
    }
    for x in 0..size {
        let mut run_color = grid.is_dark(x, 0);
        let mut run_len = 1u32;
        for y in 1..size {
            let c = grid.is_dark(x, y);
            if c == run_color {
                run_len += 1;
                if run_len == 5 {
                    score += 3;
                } else if run_len > 5 {
                    score += 1;
                }
            } else {
                run_color = c;
                run_len = 1;
            }
        }
    }

    // Rule 2: 2x2 blocks of same color (+3 each).
    for y in 0..size.saturating_sub(1) {
        for x in 0..size.saturating_sub(1) {
            let c = grid.is_dark(x, y);
            if c == grid.is_dark(x + 1, y)
                && c == grid.is_dark(x, y + 1)
                && c == grid.is_dark(x + 1, y + 1)
            {
                score += 3;
            }
        }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns preceded or followed by 4 light modules (+40).
    const P1: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const P2: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    if size >= 11 {
        for y in 0..size {
            for x in 0..=size - 11 {
                let m1 = P1
                    .iter()
                    .enumerate()
                    .all(|(k, &pat)| grid.is_dark(x + k, y) == pat);
                let m2 = P2
                    .iter()
                    .enumerate()
                    .all(|(k, &pat)| grid.is_dark(x + k, y) == pat);
                if m1 || m2 {
                    score += 40;
                }
            }
        }
        for x in 0..size {
            for y in 0..=size - 11 {
                let m1 = P1
                    .iter()
                    .enumerate()
                    .all(|(k, &pat)| grid.is_dark(x, y + k) == pat);
                let m2 = P2
                    .iter()
                    .enumerate()
                    .all(|(k, &pat)| grid.is_dark(x, y + k) == pat);
                if m1 || m2 {
                    score += 40;
                }
            }
        }
    }

    // Rule 4: balance of dark modules vs 50%.
    let dark = grid.modules.iter().filter(|&&m| m).count();
    let total = size * size;
    let k = dark.saturating_mul(20).abs_diff(total.saturating_mul(10)) / total;
    score += u32::try_from(k).unwrap_or(0) * 10;
    score
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;
    use crate::events::{HostId, TenantId, Timestamp, Uuid7};
    use crate::pki::unlock::{Claims, Operation, Operations, UnlockToken};
    use crate::pki::{KeyPurpose, SignatureAlgorithm, SoftwareSigner};

    /// Independent ISO/IEC 18004 decoder used in tests to mathematically prove
    /// every generated QR matrix unmasks cleanly, has zero Reed-Solomon
    /// syndromes across every block, and decodes back to the exact input text.
    fn decode_and_verify(qr: &QrCode) -> String {
        let size = qr.size();
        let version = qr.version();
        assert_eq!(size, 17 + 4 * usize::from(version));

        // Verify the three 7x7 finder patterns.
        for (ox, oy) in [(0, 0), (size - 7, 0), (0, size - 7)] {
            for dy in 0..7 {
                for dx in 0..7 {
                    let want = dx == 0
                        || dx == 6
                        || dy == 0
                        || dy == 6
                        || ((2..=4).contains(&dx) && (2..=4).contains(&dy));
                    assert_eq!(qr.module(ox + dx, oy + dy), want, "finder ({ox},{oy})");
                }
            }
        }
        // Verify dark module at (8, size - 8).
        assert!(qr.module(8, size - 8));

        // Read format bits copy 1 and verify BCH(15,5) remainder == 0.
        let mut fmt_bits = 0u16;
        for i in 0..=5 {
            if qr.module(8, i) {
                fmt_bits |= 1 << i;
            }
        }
        if qr.module(8, 7) {
            fmt_bits |= 1 << 6;
        }
        if qr.module(8, 8) {
            fmt_bits |= 1 << 7;
        }
        if qr.module(7, 8) {
            fmt_bits |= 1 << 8;
        }
        for i in 9..15 {
            if qr.module(14 - i, 8) {
                fmt_bits |= 1 << i;
            }
        }
        let unmasked_fmt = fmt_bits ^ 0x5412;
        let ecc_bits = (unmasked_fmt >> 13) & 0b11;
        let mask = ((unmasked_fmt >> 10) & 0b111) as u8;
        assert_eq!(ecc_bits, qr.ecc().format_bits());
        assert_eq!(mask, qr.mask());

        // Build function mask to extract unmasked codewords in zigzag order.
        let mut fgrid = Grid::new(size);
        place_function_patterns(&mut fgrid, version);
        let total_codewords = fgrid.count_data_modules() / 8;
        let mut raw_bits = Vec::with_capacity(total_codewords * 8);
        let mut right = isize::try_from(size).unwrap_or(0) - 1;
        let mut upward = true;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for step in 0..size {
                let y = if upward { size - 1 - step } else { step };
                for dx in 0..=1isize {
                    let x = usize::try_from(right - dx).unwrap();
                    if !fgrid.is_function(x, y) {
                        let bit = qr.module(x, y) ^ mask_bit(mask, x, y);
                        raw_bits.push(bit);
                    }
                }
            }
            upward = !upward;
            right -= 2;
        }
        let mut codewords = Vec::with_capacity(total_codewords);
        for chunk in raw_bits.as_chunks::<8>().0.iter().take(total_codewords) {
            let mut b = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit {
                    b |= 1 << (7 - i);
                }
            }
            codewords.push(b);
        }

        // De-interleave blocks and verify Reed-Solomon syndromes == 0 for every block.
        let (ec_per_block, num_blocks) = ecc_params(version, qr.ecc());
        let num_long = total_codewords % num_blocks;
        let num_short = num_blocks - num_long;
        let short_data = (total_codewords / num_blocks) - ec_per_block;
        let mut data_blocks: Vec<Vec<u8>> = (0..num_blocks)
            .map(|i| {
                Vec::with_capacity(if i < num_short {
                    short_data
                } else {
                    short_data + 1
                })
            })
            .collect();
        let mut ec_blocks: Vec<Vec<u8>> = (0..num_blocks)
            .map(|_| Vec::with_capacity(ec_per_block))
            .collect();
        let mut pos = 0usize;
        let max_data = short_data + usize::from(num_long > 0);
        for col in 0..max_data {
            for (i, blk) in data_blocks.iter_mut().enumerate() {
                let cap = if i < num_short {
                    short_data
                } else {
                    short_data + 1
                };
                if col < cap {
                    blk.push(codewords[pos]);
                    pos += 1;
                }
            }
        }
        for _ in 0..ec_per_block {
            for blk in &mut ec_blocks {
                blk.push(codewords[pos]);
                pos += 1;
            }
        }
        assert_eq!(pos, total_codewords);

        // Verify RS syndromes at alpha^0 .. alpha^(ec_per_block - 1).
        for (d, e) in data_blocks.iter().zip(ec_blocks.iter()) {
            let mut full = d.clone();
            full.extend_from_slice(e);
            let mut root = 1u8;
            for s_idx in 0..ec_per_block {
                let mut eval = 0u8;
                for &coeff in &full {
                    eval = gf_mul(eval, root) ^ coeff;
                }
                assert_eq!(eval, 0, "non-zero RS syndrome {s_idx}");
                root = gf_mul(root, 0x02);
            }
        }

        // Concatenate data stream and decode mode + length + payload.
        let mut stream = Vec::new();
        for d in data_blocks {
            stream.extend_from_slice(&d);
        }
        let mut cursor = 0usize;
        let read_bits = |cursor: &mut usize, n: usize| -> u32 {
            let mut val = 0u32;
            for _ in 0..n {
                let b = (stream[*cursor / 8] >> (7 - (*cursor % 8))) & 1;
                val = (val << 1) | u32::from(b);
                *cursor += 1;
            }
            val
        };
        let mode = read_bits(&mut cursor, 4);
        match mode {
            0b0010 => {
                const ALNUM: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
                let count = read_bits(&mut cursor, count_bits(version, true)) as usize;
                let mut out = String::with_capacity(count);
                let mut rem = count;
                while rem >= 2 {
                    let v = read_bits(&mut cursor, 11) as usize;
                    out.push(char::from(ALNUM[v / 45]));
                    out.push(char::from(ALNUM[v % 45]));
                    rem -= 2;
                }
                if rem == 1 {
                    let v = read_bits(&mut cursor, 6) as usize;
                    out.push(char::from(ALNUM[v]));
                }
                out
            }
            0b0100 => {
                let count = read_bits(&mut cursor, count_bits(version, false)) as usize;
                let mut bytes = Vec::with_capacity(count);
                for _ in 0..count {
                    bytes.push(u8::try_from(read_bits(&mut cursor, 8)).unwrap());
                }
                String::from_utf8(bytes).unwrap()
            }
            other => panic!("unexpected QR mode {other:#b}"),
        }
    }

    #[test]
    fn encodes_and_verifies_alphanumeric_and_byte_payloads_across_versions() {
        for payload in [
            "HELLO WORLD",
            "01234-56789-ABCDE-FGHJK",
            "hello lower-case utf8 payload!",
            &"A".repeat(120),
            &"01234-".repeat(80),
            &"x".repeat(450),
            &"0123456789ABCDEFGHJKMNPQRSTVWXYZ-".repeat(30),
        ] {
            let qr = QrCode::encode_text(payload).unwrap();
            assert_eq!(decode_and_verify(&qr), payload);
            // Deterministic rendering.
            assert_eq!(
                qr.render_ascii(),
                QrCode::encode_text(payload).unwrap().render_ascii()
            );
            assert_eq!(
                qr.render_unicode(false),
                QrCode::encode_text(payload).unwrap().render_unicode(false)
            );
            assert!(qr.render_ascii().is_ascii());
        }
    }

    #[test]
    fn encodes_real_signed_ed25519_and_p384_unlock_tokens() {
        for alg in [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::EcdsaP384Sha384,
        ] {
            let mut signer = SoftwareSigner::new();
            let kid = signer.generate(KeyPurpose::UnlockToken, alg).unwrap();
            let mut b = [7u8; 16];
            b[6] = 0x71;
            b[8] = 0x81;
            let id = Uuid7::from_bytes(b).unwrap();
            let now = Timestamp::from_unix_micros(1_795_478_400_000_000).unwrap();
            let exp =
                Timestamp::from_unix_micros(now.unix_micros() + 4 * 3600 * 1_000_000).unwrap();
            let token = UnlockToken::sign(
                Claims {
                    kid,
                    device: HostId(id),
                    tenant: TenantId(id),
                    ops: Operations::new(&[Operation::Stop, Operation::Uninstall]).unwrap(),
                    not_before: now,
                    expires: exp,
                    nonce: [0x42; 16],
                    issuer: id,
                    reason: "Emergency maintenance".to_owned(),
                    ticket: Some("INC-2026-0042".to_owned()),
                    single_use: true,
                },
                &signer,
            )
            .unwrap();
            let text = token.to_text();
            let qr = QrCode::encode_text(&text).unwrap();
            assert_eq!(decode_and_verify(&qr), text);
            let ascii = qr.render_ascii();
            assert!(ascii.contains("##"));
            assert!(ascii.lines().count() == qr.size() + 8);
            let unicode = qr.render_unicode(false);
            assert!(unicode.contains('█') || unicode.contains('▀') || unicode.contains('▄'));
        }
    }

    #[test]
    fn rejects_empty_and_oversized_inputs() {
        assert_eq!(QrCode::encode_text(""), Err(QrError::Empty));
        let huge = "a".repeat(2000);
        assert_eq!(QrCode::encode_text(&huge), Err(QrError::DataTooLong));
    }

    #[test]
    fn total_codewords_match_iso18004_table1() {
        let expected: [(u8, usize); 10] = [
            (1, 26),
            (2, 44),
            (3, 70),
            (4, 100),
            (5, 134),
            (6, 172),
            (7, 196),
            (10, 346),
            (20, 1085),
            (25, 1588),
        ];
        for (v, cw) in expected {
            assert_eq!(total_codewords_for_version(v), cw, "version {v}");
        }
    }
}
