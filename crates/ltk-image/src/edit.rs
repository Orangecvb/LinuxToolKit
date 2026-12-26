//! Replay a bounded command list, undoing commands before rasterization.
use super::Result;
use ab_glyph::{point, Font, FontRef, PxScale, ScaleFont};
use image::{Rgb, RgbImage};
use std::path::Path;

const RED: Rgb<u8> = Rgb([232, 45, 38]);

fn line(img: &mut RgbImage, start: (f32, f32), end: (f32, f32)) {
    let (dx, dy) = (end.0 - start.0, end.1 - start.1);
    let steps = dx.abs().max(dy.abs()).ceil().max(1.) as i32;
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let x = (start.0 + t * dx).round() as i32;
        let y = (start.1 + t * dy).round() as i32;
        for j in y - 1..=y + 1 {
            for k in x - 1..=x + 1 {
                if let Some(p) = img.get_pixel_mut_checked(k as u32, j as u32) {
                    *p = RED;
                }
            }
        }
    }
}

fn text(img: &mut RgbImage, x: u32, y: u32, label: &str, font: &FontRef<'_>) -> Result<()> {
    if label.is_empty() || label.chars().count() > 256 {
        return Err("label must contain 1..256 characters".into());
    }
    let scale = PxScale::from(28.);
    let scaled = font.as_scaled(scale);
    let mut cursor = point(x as f32, y as f32 + scaled.ascent());
    for c in label.chars() {
        let id = font.glyph_id(c);
        if id.0 == 0 {
            return Err("missing glyph in selected font".into());
        }
        let glyph = id.with_scale_and_position(scale, cursor);
        cursor.x += scaled.h_advance(id);
        if cursor.x > img.width() as f32 {
            return Err("text exceeds image width".into());
        }
        if let Some(outline) = font.outline_glyph(glyph) {
            let bounds = outline.px_bounds();
            if bounds.min.x < 0.
                || bounds.min.y < 0.
                || bounds.max.x > img.width() as f32
                || bounds.max.y > img.height() as f32
            {
                return Err("text exceeds image bounds".into());
            }
            outline.draw(|i, j, a| {
                if let Some(p) =
                    img.get_pixel_mut_checked(i + bounds.min.x as u32, j + bounds.min.y as u32)
                {
                    for (v, r) in p.0.iter_mut().zip(RED.0) {
                        *v = (*v as f32 * (1. - a) + r as f32 * a) as u8;
                    }
                }
            });
        }
    }
    Ok(())
}

pub(crate) fn apply(
    img: &mut RgbImage,
    commands: &[String],
    font_path: Option<&Path>,
) -> Result<()> {
    if commands.len() > 128 {
        return Err("too many operations".into());
    }
    let mut ops = Vec::new();
    for cmd in commands {
        if cmd == "undo" {
            ops.pop().ok_or("nothing to undo")?;
        } else {
            ops.push(cmd);
        }
    }
    let font_data = if ops.iter().any(|op| op.starts_with("text,")) {
        Some(super::raster::read(
            font_path.ok_or("text requires --font with a trusted system font")?,
            32 << 20,
        )?)
    } else {
        None
    };
    let font = font_data
        .as_deref()
        .map(FontRef::try_from_slice)
        .transpose()?;
    for op in ops {
        let mut args = op.splitn(4, ',');
        let kind = args.next().ok_or("missing operation")?;
        let x: u32 = args.next().ok_or("missing x")?.parse()?;
        let y: u32 = args.next().ok_or("missing y")?.parse()?;
        let rest = args.next().ok_or("missing arguments")?;
        if x >= img.width() || y >= img.height() {
            return Err("origin outside image".into());
        }
        if kind == "text" {
            text(img, x, y, rest, font.as_ref().ok_or("missing font")?)?;
            continue;
        }
        let (a, b) = rest.split_once(',').ok_or("expected two coordinates")?;
        let (w, h) = (a.parse::<u32>()?, b.parse::<u32>()?);
        if kind == "arrow" {
            if w >= img.width() || h >= img.height() || (x, y) == (w, h) {
                return Err("invalid arrow endpoint".into());
            }
            let start = (x as f32, y as f32);
            let end = (w as f32, h as f32);
            let (dx, dy) = (end.0 - start.0, end.1 - start.1);
            let factor = (16. / dx.hypot(dy)).min(0.45);
            line(img, start, end);
            for side in [-0.5, 0.5] {
                line(
                    img,
                    end,
                    (
                        end.0 - factor * (dx + side * dy),
                        end.1 - factor * (dy - side * dx),
                    ),
                );
            }
            continue;
        }
        if !matches!(kind, "mask" | "mosaic")
            || w == 0
            || h == 0
            || w > img.width() - x
            || h > img.height() - y
        {
            return Err("unknown operation or invalid rectangle".into());
        }
        for top in (y..y + h).step_by(16) {
            for left in (x..x + w).step_by(16) {
                let right = (left + 16).min(x + w);
                let bottom = (top + 16).min(y + h);
                let mut color = [0u32; 3];
                if kind == "mosaic" {
                    for j in top..bottom {
                        for i in left..right {
                            for (sum, v) in color.iter_mut().zip(img.get_pixel(i, j).0) {
                                *sum += u32::from(v);
                            }
                        }
                    }
                }
                let p = Rgb(color.map(|v| (v / ((right - left) * (bottom - top))) as u8));
                for j in top..bottom {
                    for i in left..right {
                        img.put_pixel(i, j, p);
                    }
                }
            }
        }
    }
    Ok(())
}
