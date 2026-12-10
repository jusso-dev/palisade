//! Fixed A4 layout and embedded monospace font, independent of host fonts and clock.

use std::{collections::BTreeMap, sync::LazyLock};

use miniz_oxide::deflate::compress_to_vec_zlib;

use pdf_writer::{
    Content, Filter, Name, Pdf, Rect, Ref, Str, TextStr,
    types::{CidFontType, FontFlags, SystemInfo, UnicodeCmap},
};

use super::hack;

const FONT: &[u8] = include_bytes!("Hack-Regular.ttf");
static COMPRESSED_FONT: LazyLock<Vec<u8>> = LazyLock::new(|| compress_to_vec_zlib(FONT, 6));
const CATALOG: Ref = Ref::new(1);
const PAGES: Ref = Ref::new(2);
const HEADING: Ref = Ref::new(3);
const BODY: Ref = Ref::new(4);
const CID_FONT: Ref = Ref::new(5);
const DESCRIPTOR: Ref = Ref::new(6);
const PROGRAM: Ref = Ref::new(7);
const TO_UNICODE: Ref = Ref::new(8);
const BODY_NAME: Name = Name(b"Hack-Regular");
const COLLECTION: SystemInfo = SystemInfo {
    registry: Str(b"Adobe"),
    ordering: Str(b"Identity"),
    supplement: 0,
};

fn glyph_index(ch: char) -> Option<u16> {
    let codepoint = u16::try_from(u32::from(ch)).ok()?;
    let index = hack::CODEPOINTS.binary_search(&codepoint).ok()?;
    Some(hack::GLYPHS[index])
}

pub(crate) struct Document {
    title: &'static [u8],
    pdf: Pdf,
    used: BTreeMap<u16, char>,
    pages: Vec<Ref>,
    next: Ref,
    content: Content,
    row: u16,
}

impl Document {
    pub(super) fn new() -> Result<Self, &'static str> {
        Self::with_title(b"Baseline drift report")
    }

    /// A document whose pages carry `title` as their heading.
    pub(crate) fn with_title(title: &'static [u8]) -> Result<Self, &'static str> {
        let mut pdf = Pdf::new();
        pdf.catalog(CATALOG).pages(PAGES);
        pdf.type1_font(HEADING).base_font(Name(b"Helvetica-Bold"));
        pdf.type0_font(BODY)
            .base_font(BODY_NAME)
            .encoding_predefined(Name(b"Identity-H"))
            .descendant_font(CID_FONT)
            .to_unicode(TO_UNICODE);
        pdf.cid_font(CID_FONT)
            .subtype(CidFontType::Type2)
            .base_font(BODY_NAME)
            .system_info(COLLECTION)
            .cid_to_gid_map_predefined(Name(b"Identity"))
            .default_width(602.0)
            .font_descriptor(DESCRIPTOR);
        let [left, bottom, right, top] = hack::BBOX;
        pdf.font_descriptor(DESCRIPTOR)
            .name(BODY_NAME)
            .flags(FontFlags::FIXED_PITCH | FontFlags::SYMBOLIC)
            .bbox(Rect::new(left, bottom, right, top))
            .italic_angle(0.0)
            .ascent(hack::ASCENT)
            .descent(hack::DESCENT)
            .cap_height(hack::CAP_HEIGHT)
            .stem_v(80.0)
            .font_file2(PROGRAM);
        pdf.stream(PROGRAM, &COMPRESSED_FONT)
            .filter(Filter::FlateDecode)
            .pair(
                Name(b"Length1"),
                i32::try_from(FONT.len()).map_err(|_| "Invalid PDF font length")?,
            );
        Ok(Self {
            title,
            pdf,
            used: BTreeMap::new(),
            pages: Vec::new(),
            next: TO_UNICODE.next(),
            content: Content::new(),
            row: 0,
        })
    }

    pub(crate) fn line(&mut self, text: &str) {
        // At 9pt each cell is 5.42pt. Wrap before either margin even for an
        // unbroken path or a sequence of unsupported characters.
        const COLUMNS: usize = 94;
        let mut displayed = String::new();
        let mut original = String::new();
        let mut columns = 0;
        for ch in text.chars() {
            let mut utf8 = [0; 4];
            let literal = ch.encode_utf8(&mut utf8);
            let escape;
            let (visible, width) = if ch.is_ascii_graphic()
                || ch == ' '
                || (!ch.is_control() && glyph_index(ch).is_some())
            {
                (&*literal, 1)
            } else {
                escape = format!("<U+{:04X}>", u32::from(ch));
                (escape.as_str(), escape.len())
            };
            if columns + width > COLUMNS {
                self.row(&displayed, &original);
                displayed.clear();
                original.clear();
                columns = 0;
            }
            displayed.push_str(visible);
            original.push_str(if ch.is_control() { visible } else { literal });
            columns += width;
        }
        self.row(&displayed, &original);
    }

    fn row(&mut self, displayed: &str, original: &str) {
        let mut glyphs = Vec::with_capacity(displayed.len() * 2);
        let mut actual_text = displayed != original;
        for ch in displayed.chars() {
            if let Some(id) = glyph_index(ch) {
                // Multiple code points can share a glyph in this font.
                actual_text |= *self.used.entry(id).or_insert(ch) != ch;
                glyphs.extend(id.to_be_bytes());
            }
        }
        if self.row == 54 {
            self.finish_page();
        }
        let y = 772.0 - 13.5 * f32::from(self.row);
        self.content
            .begin_text()
            .set_font(Name(b"Body"), 9.0)
            .next_line(40.0, y);
        // Keep searchable Unicode even for characters outside the font's coverage.
        if actual_text {
            self.content
                .begin_marked_content_with_properties(Name(b"Span"))
                .properties()
                .actual_text(TextStr(original));
        }
        self.content.show(Str(&glyphs));
        if actual_text {
            self.content.end_marked_content();
        }
        self.content.end_text();
        self.row += 1;
    }

    fn finish_page(&mut self) {
        let page_id = self.next.bump();
        let stream = self.next.bump();
        self.pages.push(page_id);
        let page_number = format!("Page {}", self.pages.len());
        self.content
            .begin_text()
            .set_font(Name(b"Title"), 16.0)
            .next_line(40.0, 802.0)
            .show(Str(self.title))
            .end_text();
        self.content
            .begin_text()
            .set_font(Name(b"Title"), 9.0)
            .next_line(40.0, 28.0)
            .show(Str(page_number.as_bytes()))
            .end_text();
        let content = std::mem::replace(&mut self.content, Content::new()).finish();
        self.pdf
            .stream(stream, &compress_to_vec_zlib(&content, 1))
            .filter(Filter::FlateDecode);
        let mut page = self.pdf.page(page_id);
        page.parent(PAGES)
            .media_box(Rect::new(0.0, 0.0, 595.0, 842.0))
            .contents(stream);
        page.resources()
            .fonts()
            .pair(Name(b"Body"), BODY)
            .pair(Name(b"Title"), HEADING);
        self.row = 0;
    }

    pub(crate) fn finish(mut self) -> Result<Vec<u8>, &'static str> {
        self.finish_page();
        let mut cmap = UnicodeCmap::new(Name(b"Hack-UCS"), COLLECTION);
        for (glyph, ch) in self.used {
            cmap.pair(glyph, ch);
        }
        self.pdf.stream(TO_UNICODE, &cmap.finish());
        let count = i32::try_from(self.pages.len()).map_err(|_| "Too many PDF pages")?;
        self.pdf.pages(PAGES).kids(self.pages).count(count);
        Ok(self.pdf.finish())
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    #[test]
    fn precomputed_metrics_and_glyphs_match_the_bundled_font_version() {
        let digest: [u8; 32] = Sha256::digest(super::FONT).into();
        assert_eq!(
            digest,
            super::hack::FONT_SHA256,
            "run scripts/generate-pdf-font.py with uv"
        );
    }
}
