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
    read_regular(file, limit)
}

fn read_regular(file: std::fs::File, limit: u64) -> Result<Vec<u8>> {
    // File metadata is an fstat of the already-open descriptor, not another path lookup.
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
    decode(read(path, 32 << 20)?, None)
}

fn decode(data: Vec<u8>, expected: Option<ImageFormat>) -> Result<RgbImage> {
    let mut reader = ImageReader::new(Cursor::new(data)).with_guessed_format()?;
    if !matches!(reader.format(), Some(ImageFormat::Png | ImageFormat::Jpeg)) {
        return Err("only PNG and JPEG supported".into());
    }
    if expected.is_some() && reader.format() != expected {
        return Err("image format does not match the strict preview extension".into());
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

// Strict local preview is a separate, fail-closed path used by the Hub. The
// existing CLI's read(), load(), OCR, and editing behavior remains unchanged.
#[cfg(any(feature = "desktop-gui", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrictKind {
    Text,
    Png,
    Jpeg,
}

#[cfg(any(feature = "desktop-gui", test))]
fn strict_kind(path: &Path) -> Result<StrictKind> {
    use std::path::Component;
    let raw = path
        .to_str()
        .ok_or("strict preview requires a UTF-8 path")?;
    if !path.is_absolute()
        || raw.len() > 4095
        || raw.chars().any(char::is_control)
        || path.components().any(|part| part == Component::ParentDir)
        || ["/proc", "/sys", "/dev", "/run"]
            .iter()
            .any(|root| path.starts_with(root))
    {
        return Err("strict preview requires an absolute, bounded, non-special local path".into());
    }
    match path
        .extension()
        .and_then(|v| v.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("txt") => Ok(StrictKind::Text),
        Some("png") => Ok(StrictKind::Png),
        Some("jpg" | "jpeg") => Ok(StrictKind::Jpeg),
        _ => Err("strict preview supports only PNG, JPG/JPEG, and TXT".into()),
    }
}

#[cfg(any(feature = "desktop-gui", test))]
fn strict_read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use rustix::fs::{self, FileType, Mode, OFlags, ResolveFlags, CWD};
    // One kernel path resolution rejects symlinks in *all* components, including
    // magic links. Do not fall back on older kernels or unsupported filesystems.
    // Mount crossings remain possible: local removable media are valid sources.
    let fd = fs::openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?;
    if FileType::from_raw_mode(fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err("strict preview requires a regular file".into());
    }
    // Reject common remote and opaque user-space filesystem types. This is an
    // extra defense after opening, not proof of network isolation: a remote
    // filesystem's open itself may block, and other types need not be local.
    // FUSE-backed disks (including ntfs-3g) are conservatively not supported.
    let magic = fs::fstatfs(&fd)?.f_type as u32;
    if matches!(
        magic,
        0x6969
            | 0xff534d42
            | 0xfe534d42
            | 0x517b
            | 0x65735546
            | 0x01021997
            | 0x00c36400
            | 0x5346414f
            | 0x564c
            | 0x73757245
            | 0x0187
            | 0x9fa0
            | 0x62656572
            | 0x1cd1
    ) {
        return Err(
            "strict preview does not support this network, FUSE, or special filesystem".into(),
        );
    }
    read_regular(std::fs::File::from(fd), limit)
}

#[cfg(any(feature = "desktop-gui", test))]
pub(crate) enum StrictContent {
    Text(String),
    Image(RgbImage),
}

#[cfg(any(feature = "desktop-gui", test))]
pub(crate) fn strict_load(path: &Path) -> Result<StrictContent> {
    match strict_kind(path)? {
        StrictKind::Text => {
            let bytes = strict_read(path, 1 << 20)?;
            let text =
                String::from_utf8(bytes).map_err(|_| "strict preview requires valid UTF-8 text")?;
            if text.contains('\0') {
                return Err("binary document".into());
            }
            Ok(StrictContent::Text(text))
        }
        StrictKind::Png => strict_image(path, ImageFormat::Png),
        StrictKind::Jpeg => strict_image(path, ImageFormat::Jpeg),
    }
}

#[cfg(any(feature = "desktop-gui", test))]
fn strict_image(path: &Path, format: ImageFormat) -> Result<StrictContent> {
    let data = strict_read(path, 32 << 20)?;
    // Do not reflect image parser error payloads back to callers or readiness logs.
    let decoded = decode(data, Some(format))
        .map_err(|_| "strict preview could not decode a bounded image matching its extension")?;
    Ok(StrictContent::Image(decoded))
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod strict_preview_tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn strict_paths_reject_unsafe_or_unsupported_spellings() {
        for path in [
            "relative.txt",
            "/tmp/../fixture.txt",
            "/proc/test.txt",
            "/sys/file.PNG",
            "/dev/shm/file.txt",
            "/run/file.jpg",
            "/tmp/line\n.txt",
            "/tmp/x.svg",
            "/tmp/x.md",
        ] {
            assert!(strict_kind(Path::new(path)).is_err(), "{path:?}");
        }
        let long = format!("/{}.txt", "x".repeat(4096));
        assert!(strict_kind(Path::new(&long)).is_err());
        assert_eq!(
            strict_kind(Path::new("/tmp/one.PnG")).unwrap(),
            StrictKind::Png
        );
        assert_eq!(
            strict_kind(Path::new("/tmp/one.JPEG")).unwrap(),
            StrictKind::Jpeg
        );
        assert_eq!(
            strict_kind(Path::new("/tmp/one.TXT")).unwrap(),
            StrictKind::Text
        );
    }

    #[test]
    fn strict_read_rejects_parent_and_final_symlinks_fifo_and_bad_text() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let dir = temp.path().join("real");
        fs::create_dir(&dir).unwrap();
        let text = dir.join("valid.TXT");
        fs::write(&text, "fixture 文本").unwrap();
        assert!(
            matches!(strict_load(&text).unwrap(), StrictContent::Text(s) if s == "fixture 文本")
        );
        symlink(&text, temp.path().join("link.txt")).unwrap();
        symlink(&dir, temp.path().join("parent-link")).unwrap();
        assert!(strict_load(&temp.path().join("link.txt")).is_err());
        assert!(strict_load(&temp.path().join("parent-link/valid.TXT")).is_err());
        let fifo = temp.path().join("fifo.txt");
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
        assert!(strict_load(&fifo).is_err());
        let directory = temp.path().join("directory.txt");
        fs::create_dir(&directory).unwrap();
        assert!(strict_load(&directory).is_err());
        let invalid = temp.path().join("bad.txt");
        fs::write(&invalid, b"binary\0value").unwrap();
        assert!(strict_load(&invalid).is_err());
        fs::write(&invalid, [0xff]).unwrap();
        assert!(strict_load(&invalid).is_err());
        let large = temp.path().join("large.txt");
        fs::File::create(&large)
            .unwrap()
            .set_len((1 << 20) + 1)
            .unwrap();
        assert!(strict_load(&large).is_err());
    }

    #[test]
    fn strict_image_decodes_rgba_and_rejects_bad_format_and_size() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let png = temp.path().join("valid.PNG");
        let rgba = image::RgbaImage::from_pixel(2, 1, image::Rgba([0, 0, 0, 0]));
        rgba.save_with_format(&png, ImageFormat::Png).unwrap();
        let StrictContent::Image(img) = strict_load(&png).unwrap() else {
            panic!("expected decoded image");
        };
        assert_eq!(img.dimensions(), (2, 1));
        assert_eq!(*img.get_pixel(0, 0), image::Rgb([255, 255, 255]));
        let jpg = temp.path().join("valid.JpG");
        img.save_with_format(&jpg, ImageFormat::Jpeg).unwrap();
        assert!(
            matches!(strict_load(&jpg).unwrap(), StrictContent::Image(im) if im.dimensions()==(2,1))
        );
        let invalid = temp.path().join("bad.png");
        fs::write(&invalid, b"not a PNG").unwrap();
        assert!(strict_load(&invalid).is_err());
        fs::copy(&png, &jpg).unwrap();
        assert!(strict_load(&jpg).is_err());
        let large = temp.path().join("large.png");
        fs::File::create(&large)
            .unwrap()
            .set_len((32 << 20) + 1)
            .unwrap();
        assert!(strict_load(&large).is_err());
    }
}
