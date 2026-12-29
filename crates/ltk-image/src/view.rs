//! Local read-only preview. Window stacking is controlled by the desktop.
use super::Result;
use slint::{ComponentHandle, Rgb8Pixel, SharedPixelBuffer};
use std::path::Path;

use i_slint_backend_winit::{winit::dpi::LogicalPosition, WinitWindowAccessor};
use ltk_preview_ui::Preview;
pub(crate) fn show(path: &Path, strict_local: bool, report_ready: bool) -> Result<()> {
    if report_ready && !strict_local {
        return Err("readiness requires strict local preview".into());
    }
    // Strict validation and decoding precede creation of any preview window.
    let strict_content = if strict_local {
        Some(super::raster::strict_load(path)?)
    } else {
        None
    };
    let ui = Preview::new()?;
    let weak = ui.as_weak();
    ui.on_window_menu(move || {
        if let Some(ui) = weak.upgrade() {
            ui.window().with_winit_window(|window| {
                window.show_window_menu(LogicalPosition::new(16.0, 44.0));
            });
        }
    });
    if let Some(content) = strict_content {
        match content {
            super::raster::StrictContent::Text(text) => {
                ui.set_document(true);
                ui.set_contents(text.into());
            }
            super::raster::StrictContent::Image(img) => set_image(&ui, &img),
        }
        ui.show()?;
        if report_ready {
            use std::io::Write;
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(b"LTK_PREVIEW_READY_V1\n")?;
            stdout.flush()?;
        }
        slint::run_event_loop()?;
        ui.hide()?;
        return Ok(());
    }
    let ext = path
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(ext.as_str(), "txt" | "md" | "csv" | "json" | "toml" | "log") {
        let bytes = super::raster::read(path, 1 << 20)?;
        let text = std::str::from_utf8(&bytes)?;
        if text.contains('\0') {
            return Err("binary document".into());
        }
        ui.set_document(true);
        ui.set_contents(text.into());
    } else {
        let img = super::raster::load(path)?;
        set_image(&ui, &img);
    }
    ui.run()?;
    Ok(())
}

fn set_image(ui: &Preview, img: &image::RgbImage) {
    let pixels =
        SharedPixelBuffer::<Rgb8Pixel>::clone_from_slice(img.as_raw(), img.width(), img.height());
    ui.set_picture(slint::Image::from_rgb8(pixels));
}
