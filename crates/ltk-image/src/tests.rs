use super::*;
use image::{Rgb, RgbImage, Rgba, RgbaImage};
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn portal_original_requires_opt_in() {
    assert!(Cli::try_parse_from(["ltk-image", "capture", "-o", "a.png"]).is_err());
}

fn frame(offset: u32, height: u32) -> RgbImage {
    RgbImage::from_fn(20, height, |x, y| Rgb([x as u8, (offset + y) as u8, 255]))
}

#[test]
fn scroll_reconstructs_each_row_once() -> Result<()> {
    let first = raster::stitch(frame(0, 30), frame(20, 30))?;
    assert_eq!(raster::stitch(first, frame(42, 30))?, frame(0, 72));
    Ok(())
}

#[test]
fn inconsistent_or_repeated_scroll_is_refused() {
    assert!(raster::stitch(frame(0, 20), frame(0, 20)).is_err());
    assert!(raster::stitch(frame(0, 20), frame(13, 20)).is_err());
    assert!(raster::stitch(frame(0, 20), RgbImage::new(30, 20)).is_err());
    let mut a = frame(0, 30);
    let mut b = frame(40, 30);
    for i in 0..12 {
        for x in 0..20 {
            a.put_pixel(x, 18 + i, Rgb([0; 3]));
            b.put_pixel(x, i, Rgb([0; 3]));
        }
    }
    assert!(raster::stitch(a, b).is_err());
}

#[test]
fn private_flattened_export_preserves_no_hidden_rgb() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src = dir.path().join("src.png");
    let dst = dir.path().join("out.png");
    RgbaImage::from_pixel(20, 20, Rgba([42, 45, 87, 0])).save(&src)?;
    let mut img = raster::load(&src)?;
    edit::apply(&mut img, &["mask,0,0,10,10".into()], None)?;
    raster::export(&img, &dst)?;
    assert_eq!(dst.metadata()?.permissions().mode() & 0o777, 0o600);
    assert!(raster::export(&frame(0, 20), &dst).is_err());
    let out = image::open(dst)?;
    assert_eq!(out.color(), image::ColorType::Rgb8);
    assert_eq!(
        out.to_rgb8(),
        RgbImage::from_fn(20, 20, |x, y| Rgb(
            [if x < 10 && y < 10 { 0 } else { 255 }; 3]
        ))
    );
    Ok(())
}

#[test]
fn bounded_decoding_rejects_hostile_inputs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("bad.png");
    std::fs::write(&file, b"\x89PNG\r\n\x1a\ninvalid")?;
    assert!(raster::load(&file).is_err());
    RgbImage::new(32769, 1).save(&file)?;
    assert!(raster::load(&file).is_err());
    frame(0, 20).save(&file)?;
    let link = dir.path().join("link");
    symlink(&file, &link)?;
    assert!(raster::load(&link).is_err());
    std::fs::File::create(&file)?.set_len((32 << 20) + 1)?;
    assert!(raster::load(&file).is_err());
    Ok(())
}

#[test]
fn edit_bounds_mosaic_arrow_undo() -> Result<()> {
    let mut img = frame(0, 20);
    for bad in [
        "undo",
        "mask,0,0,0,10",
        "mask,1,1,4294967295,1",
        "arrow,1,1,20,20",
        "text,1,1,x",
    ] {
        assert!(edit::apply(&mut img, &[bad.into()], None).is_err());
    }
    edit::apply(
        &mut img,
        &[
            "mosaic,0,0,16,16".into(),
            "mask,0,0,20,20".into(),
            "undo".into(),
        ],
        None,
    )?;
    assert_eq!(*img.get_pixel(0, 0), Rgb([7, 7, 255]));
    assert_eq!(*img.get_pixel(16, 15), Rgb([16, 15, 255]));
    edit::apply(&mut img, &["arrow,0,0,19,19".into()], None)?;
    assert_eq!(*img.get_pixel(19, 19), Rgb([232, 45, 38]));
    Ok(())
}

#[test]
fn reject_short_repeating_borders() {
    for period in [1, 2, 4] {
        let mut a = frame(0, 30);
        let mut b = frame(40, 30);
        for i in 0..8 {
            for x in 0..20 {
                let p = Rgb([(i % period) as u8; 3]);
                a.put_pixel(x, 22 + i, p);
                b.put_pixel(x, i, p);
            }
        }
        assert!(raster::stitch(a, b).is_err());
    }
}

#[test]
fn crop_scroll_excludes_fixed_bars() -> Result<()> {
    let rect = Some("1,2,18,26".parse()?);
    let mut a = frame(0, 30);
    let mut b = frame(14, 30);
    for i in 0..20 {
        a.put_pixel(i, 29, Rgb([1; 3]));
        b.put_pixel(i, 0, Rgb([1; 3]));
    }
    let long = raster::stitch(raster::crop(a, rect)?, raster::crop(b, rect)?)?;
    assert_eq!(
        long,
        raster::crop(frame(0, 44), Some("1,2,18,40".parse()?))?
    );
    for bad in ["0,0,0,5", "1,1,1", "-1,2,3,4", "0,0,1,2,3"] {
        assert!(bad.parse::<raster::Crop>().is_err());
    }
    assert!(raster::crop(frame(0, 30), Some("4294967295,0,2,2".parse()?)).is_err());
    Ok(())
}
