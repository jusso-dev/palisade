"""Regenerate the bundled Hack font data: uv run scripts/generate-pdf-font.py."""

# /// script
# dependencies = ["fonttools==4.69.1"]
# ///

from hashlib import sha256
from pathlib import Path
from subprocess import run

from fontTools.ttLib import TTFont


directory = Path(__file__).resolve().parents[1] / "crates/palisade-server/src/baseline/pdf"
source = directory / "Hack-Regular.ttf"
with TTFont(source) as font:
    cmap = font.getBestCmap()
    assert all(t.cmap == cmap for t in font["cmap"].tables if t.isUnicode())
    glyphs = {cp: font.getGlyphID(name) for cp, name in cmap.items()}
    # The old format-4 lookup returned glyph 0 for the end-of-table sentinel.
    glyphs[0xFFFF] = 0
    codes = sorted(glyphs)
    head, hhea, os2 = font["head"], font["hhea"], font["OS/2"]
    assert not os2.fsSelection & (1 << 7)  # Hack uses hhea vertical metrics.
    output = directory / "hack.rs"
    output.write_text(f"""// Generated from Hack-Regular.ttf by scripts/generate-pdf-font.py.
#[cfg(test)]
pub(super) const FONT_SHA256: [u8; 32] = {list(sha256(source.read_bytes()).digest())};
const SCALE: f32 = 1000.0 / {head.unitsPerEm}.0;
pub(super) const BBOX: [f32; 4] = [
    {head.xMin}.0 * SCALE, {head.yMin}.0 * SCALE,
    {head.xMax}.0 * SCALE, {head.yMax}.0 * SCALE,
];
pub(super) const ASCENT: f32 = {hhea.ascent}.0 * SCALE;
pub(super) const DESCENT: f32 = {hhea.descent}.0 * SCALE;
pub(super) const CAP_HEIGHT: f32 = {os2.sCapHeight}.0 * SCALE;
pub(super) static CODEPOINTS: [u16; {len(codes)}] = {codes};
pub(super) static GLYPHS: [u16; CODEPOINTS.len()] = {[glyphs[cp] for cp in codes]};
""")
run(["rustfmt", "--edition", "2024", output], check=True)
