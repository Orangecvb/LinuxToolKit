//! Read GNOME geometry without changing settings or acquiring any screen pixels.
use super::{raster, Result};
use image::{imageops, RgbImage};
use std::{collections::HashMap, time::Duration};
use zbus::{zvariant::OwnedValue, Connection, Proxy};

type Props = HashMap<String, OwnedValue>;
type Id = (String, String, String, String);
type Mode = (String, i32, i32, f64, f64, Vec<f64>, Props);
type Physical = (Id, Vec<Mode>, Props);
type Logical = (i32, i32, f64, u32, bool, Vec<Id>, Props);
type State = (u32, Vec<Physical>, Vec<Logical>, Props);

#[derive(Debug, PartialEq)]
pub(crate) struct Monitor {
    x: i64,
    y: i64,
    w: u32,
    h: u32,
    native: (u32, u32),
    scale: f64,
}

impl Monitor {
    pub(crate) fn title(&self, n: usize) -> String {
        format!(
            "选择第 {n} 块屏幕的截图 · {}×{} · 坐标 ({}, {})",
            self.native.0, self.native.1, self.x, self.y
        )
    }
}

fn layout((_, devices, logical, props): State) -> Result<Vec<Monitor>> {
    let mode = u32::try_from(
        props
            .get("layout-mode")
            .ok_or("unknown display coordinate system")?,
    )?;
    if !matches!(mode, 1 | 2) || logical.is_empty() || logical.len() > 16 {
        return Err("unsupported GNOME layout".into());
    }
    let mut screens = Vec::new();
    for (x, y, scale, transform, _, ids, _) in logical {
        if ids.len() != 1 || !(1.0..=8.0).contains(&scale) || transform > 7 {
            return Err("mirroring or unsupported display transform".into());
        }
        let (_, modes, _) = devices
            .iter()
            .find(|d| d.0 == ids[0])
            .ok_or("missing monitor")?;
        let (_, width, height, ..) = modes
            .iter()
            .find(|m| m.6.get("is-current").and_then(|v| bool::try_from(v).ok()) == Some(true))
            .ok_or("unknown active mode")?;
        let mut native = (u32::try_from(*width)?, u32::try_from(*height)?);
        if transform % 2 == 1 {
            native = (native.1, native.0);
        }
        raster::dimensions(native.0, native.1)?;
        // Mutter layout-mode 1 uses logical coordinates, mode 2 physical pixels.
        let size = |v: u32| {
            if mode == 1 {
                (f64::from(v) / scale).round() as u32
            } else {
                v
            }
        };
        screens.push(Monitor {
            x: x.into(),
            y: y.into(),
            w: size(native.0),
            h: size(native.1),
            native,
            scale,
        });
    }
    screens.sort_by_key(|s| (s.x, s.y));
    Ok(screens)
}

pub(crate) fn current() -> Result<Vec<Monitor>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let conn = Connection::session().await?;
                let bus = "org.gnome.Mutter.DisplayConfig";
                let proxy = Proxy::new(&conn, bus, "/org/gnome/Mutter/DisplayConfig", bus).await?;
                layout(proxy.call("GetCurrentState", &()).await?)
            })
            .await?
        })
}

pub(crate) fn print(screens: &[Monitor]) {
    for (i, s) in screens.iter().enumerate() {
        println!(
            "{}: origin=({}, {}) size={}x{} native={}x{} scale={}",
            i + 1,
            s.x,
            s.y,
            s.w,
            s.h,
            s.native.0,
            s.native.1,
            s.scale
        );
    }
}

pub(crate) fn compose(
    screens: &[Monitor],
    frames: impl ExactSizeIterator<Item = Result<RgbImage>>,
) -> Result<RgbImage> {
    if frames.len() != screens.len() || screens.is_empty() {
        return Err("provide one full-screen image per monitor in layout order".into());
    }
    let left = screens.iter().map(|s| s.x).min().ok_or("missing screen")?;
    let top = screens.iter().map(|s| s.y).min().ok_or("missing screen")?;
    let mut w = 0;
    let mut h = 0;
    for (i, s) in screens.iter().enumerate() {
        raster::dimensions(s.w, s.h)?;
        if screens[..i].iter().any(|p| {
            s.x < p.x + i64::from(p.w)
                && p.x < s.x + i64::from(s.w)
                && s.y < p.y + i64::from(p.h)
                && p.y < s.y + i64::from(s.h)
        }) {
            return Err("overlapping monitors".into());
        }
        w = w.max(u32::try_from(s.x - left + i64::from(s.w))?);
        h = h.max(u32::try_from(s.y - top + i64::from(s.h))?);
    }
    raster::dimensions(w, h)?;
    let mut canvas = RgbImage::new(w, h);
    for (s, frame) in screens.iter().zip(frames) {
        let img = frame?;
        let img = if img.dimensions() == (s.w, s.h) {
            img
        } else if img.dimensions() == s.native {
            imageops::resize(&img, s.w, s.h, imageops::FilterType::Triangle)
        } else {
            return Err("screen image size differs from current monitor layout".into());
        };
        imageops::replace(&mut canvas, &img, s.x - left, s.y - top);
    }
    Ok(canvas)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgb;

    fn state(mode: u32, transform: u32, scale: f64) -> State {
        let id = ("screen".into(), String::new(), String::new(), String::new());
        let props = Props::from([("is-current".into(), true.into())]);
        let physical = (
            id.clone(),
            vec![("mode".into(), 12, 6, 60., 1., vec![1., 2.], props)],
            Props::new(),
        );
        let logical = (-4, 2, scale, transform, true, vec![id], Props::new());
        (
            1,
            vec![physical],
            vec![logical],
            Props::from([("layout-mode".into(), mode.into())]),
        )
    }

    #[test]
    fn rotated_fractional_and_physical_sizes() -> Result<()> {
        let s = layout(state(1, 1, 1.5))?;
        assert_eq!((s[0].w, s[0].h), (4, 8));
        let s = layout(state(2, 0, 2.))?;
        assert_eq!((s[0].w, s[0].h), (12, 6));
        assert!(layout(state(3, 0, 1.)).is_err());
        assert!(layout(state(1, 0, f64::NAN)).is_err());
        Ok(())
    }

    #[test]
    fn mixed_dpi_negative_origin_black_gap() -> Result<()> {
        let mut screens = layout(state(1, 0, 2.))?;
        screens.push(Monitor {
            x: 2,
            y: 1,
            w: 4,
            h: 4,
            native: (4, 4),
            scale: 1.,
        });
        let red = Rgb([255, 0, 0]);
        let blue = Rgb([0, 0, 255]);
        let images = [
            Ok(RgbImage::from_pixel(12, 6, red)),
            Ok(RgbImage::from_pixel(4, 4, blue)),
        ];
        let result = compose(&screens, images.into_iter())?;
        assert_eq!(result.dimensions(), (10, 4));
        assert_eq!(result.get_pixel(0, 0), &Rgb([0; 3]));
        assert_eq!(result.get_pixel(5, 1), &red);
        assert_eq!(result.get_pixel(6, 1), &blue);
        Ok(())
    }

    #[test]
    fn reject_mismatch_overlap_and_excessive_canvas() -> Result<()> {
        let mut screens = layout(state(1, 0, 2.))?;
        assert!(compose(&screens, std::iter::empty()).is_err());
        assert!(compose(&screens, std::iter::once(Ok(RgbImage::new(5, 6)))).is_err());
        screens.extend(layout(state(1, 0, 1.))?);
        let frames = || (0..2).map(|_| Ok(RgbImage::new(12, 6)));
        assert!(compose(&screens, frames()).is_err());
        screens[1].x = i32::MAX.into();
        assert!(compose(&screens, frames()).is_err());
        Ok(())
    }
}
