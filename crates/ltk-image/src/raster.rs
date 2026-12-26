//! Decode bounded local files and export only flattened RGB pixels.
use super::Result;
use image::{ImageDecoder, ImageFormat, ImageReader, Limits, RgbImage};
use std::{
    fs::OpenOptions,
    io::{Cursor, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const MAX_PIXELS: u64 = 32 * 1024 * 1024;
const EDGE: u32 = 32768;

pub(crate) fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit {
        return Err("expected bounded regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("file grew beyond limit".into());
    }
    Ok(bytes)
}

pub(crate) fn dimensions(w: u32, h: u32) -> Result<()> {
    if w == 0 || h == 0 || w > EDGE || h > EDGE || u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err("image dimensions exceed limits".into());
    }
    Ok(())
}

pub(crate) fn load(path: &Path) -> Result<RgbImage> {
    let data = read(path, 32 << 20)?;
    let mut reader = ImageReader::new(Cursor::new(data)).with_guessed_format()?;
    if !matches!(reader.format(), Some(ImageFormat::Png | ImageFormat::Jpeg)) {
        return Err("only PNG and JPEG supported".into());
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(EDGE);
    limits.max_image_height = Some(EDGE);
    limits.max_alloc = Some(128 << 20);
    reader.limits(limits);
    let decoder = reader.into_decoder()?;
    let (w, h) = decoder.dimensions();
    dimensions(w, h)?;
    if decoder.total_bytes() > 128 << 20 {
        return Err("decoded image too large".into());
    }
    let decoded = image::DynamicImage::from_decoder(decoder)?;
    if !decoded.color().has_alpha() {
        return Ok(decoded.into_rgb8());
    }
    let rgba = decoded.into_rgba8();
    Ok(RgbImage::from_fn(w, h, |x, y| {
        let p = rgba.get_pixel(x, y);
        image::Rgb(std::array::from_fn(|i| {
            255 - (((255 - u16::from(p[i])) * u16::from(p[3])) / 255) as u8
        }))
    }))
}

pub(crate) fn export(img: &RgbImage, path: &Path) -> Result<()> {
    publish(path, super::check_cancelled, |file| {
        img.write_to(file, ImageFormat::Png)?;
        Ok(())
    })
}

pub(crate) fn publish(
    path: &Path,
    before_publish: impl FnOnce() -> Result<()>,
    write: impl FnOnce(&mut std::fs::File) -> Result<()>,
) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    write(tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    before_publish()?;
    tmp.persist_noclobber(path)?;
    Ok(())
}

// Match whole rows with KMP. Multiple valid overlaps imply ambiguous scroll distance.
fn overlap(a: &RgbImage, b: &RgbImage) -> Result<usize> {
    let stride = b.width() as usize * 3;
    let rows: Vec<_> = b.as_raw().chunks_exact(stride).collect();
    let mut prefix = vec![0; rows.len()];
    let advance = |mut k: usize, row: &[u8], prefix: &[usize]| {
        while k > 0 && (k == rows.len() || rows[k] != row) {
            k = prefix[k - 1];
        }
        k + usize::from(rows[k] == row)
    };
    for i in 1..rows.len() {
        prefix[i] = advance(prefix[i - 1], rows[i], &prefix);
    }
    let tail = a.as_raw().len().saturating_sub(b.as_raw().len());
    let k = a.as_raw()[tail..]
        .chunks_exact(stride)
        .fold(0, |k, row| advance(k, row, &prefix));
    if k < 8
        || k == rows.len()
        || k == a.height() as usize
        || prefix[k - 1] >= 8
        || prefix[k - 1] * 2 >= k
    {
        return Err("missing, duplicate or ambiguous overlap (need 8 unique matching rows)".into());
    }
    Ok(k)
}

pub(crate) fn stitch(a: RgbImage, b: RgbImage) -> Result<RgbImage> {
    if a.width() != b.width() {
        return Err("scroll widths differ".into());
    }
    let skip = overlap(&a, &b)?;
    let (w, h) = (a.width(), a.height() + b.height() - skip as u32);
    dimensions(w, h)?;
    let mut pixels = a.into_raw();
    pixels.extend_from_slice(&b.as_raw()[skip * w as usize * 3..]);
    RgbImage::from_raw(w, h, pixels).ok_or("invalid assembled size".into())
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Crop([u32; 4]);

impl std::str::FromStr for Crop {
    type Err = &'static str;
    fn from_str(raw: &str) -> std::result::Result<Self, Self::Err> {
        let mut fields = raw.split(',');
        let mut values = [0; 4];
        for v in &mut values {
            *v = fields
                .next()
                .ok_or("expected x,y,width,height")?
                .parse()
                .map_err(|_| "invalid crop coordinate")?;
        }
        if fields.next().is_some() || values[2] == 0 || values[3] == 0 {
            return Err("expected x,y,positive width,positive height");
        }
        Ok(Crop(values))
    }
}

pub(crate) fn crop(img: RgbImage, rect: Option<Crop>) -> Result<RgbImage> {
    let Some(Crop([x, y, w, h])) = rect else {
        return Ok(img);
    };
    if w > img.width().saturating_sub(x) || h > img.height().saturating_sub(y) {
        return Err("crop exceeds image bounds".into());
    }
    Ok(image::imageops::crop_imm(&img, x, y, w, h).to_image())
}
