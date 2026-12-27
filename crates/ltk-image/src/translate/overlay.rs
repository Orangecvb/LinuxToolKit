//! Locate OCR lines and render a flattened translation inside each source rectangle.
use super::{raster, Result};
use ab_glyph::{point, Font, FontRef, ScaleFont};
use image::{Rgb, RgbImage};
use std::path::Path;

#[derive(Debug)]
pub(super) struct Line {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    pub text: String,
}

pub(super) fn lines(tsv: &str, (width, height): (u32, u32)) -> Result<Vec<Line>> {
    let mut result = Vec::new();
    let mut current = None;
    for row in tsv.lines().skip(1) {
        let fields: Vec<_> = row.splitn(12, '\t').collect();
        if fields.len() != 12 {
            return Err("malformed OCR record".into());
        }
        match fields[0] {
            "4" => {
                let x = fields[6].parse::<u32>()?;
                let y = fields[7].parse::<u32>()?;
                let w = fields[8].parse::<u32>()?;
                let h = fields[9].parse::<u32>()?;
                if w == 0 || h == 0 || w > width.saturating_sub(x) || h > height.saturating_sub(y) {
                    return Err("invalid OCR rectangle".into());
                }
                if result.len() >= 128 {
                    return Err("more than 128 OCR lines; crop the image first".into());
                }
                result.push(Line {
                    x,
                    y,
                    w,
                    h,
                    text: String::new(),
                });
                current = Some(fields[1..5].to_vec());
            }
            "5" => {
                if current.as_deref() != Some(&fields[1..5]) {
                    return Err("invalid OCR line group".into());
                }
                let line = result.last_mut().ok_or("missing OCR line")?;
                let word = fields[11].trim();
                if word.is_empty() {
                    continue;
                }
                if !line.text.is_empty()
                    && (line.text.ends_with(|c: char| c.is_ascii_alphanumeric())
                        || word.starts_with(|c: char| c.is_ascii_alphanumeric()))
                {
                    line.text.push(' ')
                }
                line.text.push_str(word);
            }
            _ => {}
        }
    }
    result.retain(|line| !line.text.is_empty());
    if result.is_empty() {
        return Err("no text recognized".into());
    }
    Ok(result)
}

pub(super) fn draw(
    img: &mut RgbImage,
    lines: &[Line],
    translations: &[String],
    font_path: &Path,
) -> Result<()> {
    let data = raster::read(font_path, 32 << 20)?;
    let primary = FontRef::try_from_slice(&data)?;
    let fallback_data = raster::read(
        Path::new("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        8 << 20,
    )
    .ok();
    let fallback = fallback_data
        .as_deref()
        .and_then(|d| FontRef::try_from_slice(d).ok());
    if lines.len() != translations.len() {
        return Err("incomplete translation".into());
    }
    for (line, label) in lines.iter().zip(translations) {
        if label.trim().is_empty() || label.chars().count() > 1024 {
            return Err("empty or oversized translated line".into());
        }
        let mut spans = Vec::new();
        let mut advance = 0.;
        let mut max_ascent = f32::NEG_INFINITY;
        let mut max_descent = f32::INFINITY;
        for c in label.chars() {
            let font = if primary.glyph_id(c).0 != 0 {
                &primary
            } else {
                fallback.as_ref().ok_or("missing fallback font")?
            };
            let id = font.glyph_id(c);
            if id.0 == 0 {
                return Err("missing glyph for translation; select another --font".into());
            }
            let unit = font.as_scaled(1.);
            let length = unit.h_advance(id);
            if !length.is_finite() || length < 0. {
                return Err("invalid font metrics".into());
            }
            max_ascent = max_ascent.max(unit.ascent());
            max_descent = max_descent.min(unit.descent());
            spans.push((font, id, advance));
            advance += length;
        }
        let line_height = max_ascent - max_descent;
        if !advance.is_finite() || advance <= 0. || !line_height.is_finite() || line_height <= 0. {
            return Err("invalid font metrics".into());
        }
        let size = (line.w as f32 / advance)
            .min(line.h as f32 / line_height)
            .min(96.)
            * 0.94;
        if !size.is_finite() || size < 6. {
            return Err(
                "translation does not fit the OCR line; use a shorter glossary term".into(),
            );
        }
        let baseline = (line.h as f32 + (max_ascent + max_descent) * size) / 2.;
        if !baseline.is_finite() {
            return Err("invalid font metrics".into());
        }
        let mut tile = RgbImage::from_pixel(line.w, line.h, Rgb([255; 3]));
        for (font, id, offset) in spans {
            let x = (line.w as f32 - advance * size) / 2. + offset * size;
            if let Some(glyph) =
                font.outline_glyph(id.with_scale_and_position(size, point(x, baseline)))
            {
                let bounds = glyph.px_bounds();
                let left = bounds.min.x.floor() as i32;
                let top = bounds.min.y.floor() as i32;
                let right = bounds.max.x.ceil() as i32;
                let bottom = bounds.max.y.ceil() as i32;
                if left < 0 || top < 0 || right > line.w as i32 || bottom > line.h as i32 {
                    return Err(
                        "translation does not fit the OCR line; use a shorter glossary term".into(),
                    );
                }
                glyph.draw(|i, j, a| {
                    let x = (left + i as i32) as u32;
                    let y = (top + j as i32) as u32;
                    if let Some(p) = tile.get_pixel_mut_checked(x, y) {
                        *p = Rgb([(255. - a * 232.) as u8; 3]);
                    }
                });
            }
        }
        image::imageops::replace(img, &tile, line.x.into(), line.y.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const EXAMPLE:&str="header\n4\t1\t1\t1\t1\t0\t5\t7\t80\t18\t-1\t\n5\t1\t1\t1\t1\t1\t5\t7\t15\t18\t96\tOpen\n5\t1\t1\t1\t1\t2\t25\t7\t60\t18\t95\twindow";
    #[test]
    fn reject_invalid_ocr_bounds_and_words() -> Result<()> {
        let boxes = lines(EXAMPLE, (100, 30))?;
        assert_eq!(boxes[0].text, "Open window");
        assert!(lines(EXAMPLE, (84, 30)).is_err());
        assert!(lines(&EXAMPLE.replace("80", "4294967295"), (100, 30)).is_err());
        assert!(lines(
            "header\n5\t1\t1\t1\t1\t2\t25\t7\t60\t18\t95\tword",
            (100, 30)
        )
        .is_err());
        Ok(())
    }
}
