//! Local read-only preview. Window stacking is controlled by the desktop.
use super::Result;
use slint::{ComponentHandle, Rgb8Pixel, SharedPixelBuffer};
use std::path::Path;

use i_slint_backend_winit::{winit::dpi::LogicalPosition, WinitWindowAccessor};
use ltk_preview_ui::Preview;
pub(crate) fn show(path: &Path) -> Result<()> {
    let ui = Preview::new()?;
    let weak = ui.as_weak();
    ui.on_window_menu(move || {
        if let Some(ui) = weak.upgrade() {
            ui.window().with_winit_window(|window| {
                window.show_window_menu(LogicalPosition::new(16.0, 44.0));
            });
        }
    });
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
        let pixels = SharedPixelBuffer::<Rgb8Pixel>::clone_from_slice(
            img.as_raw(),
            img.width(),
            img.height(),
        );
        ui.set_picture(slint::Image::from_rgb8(pixels));
    }
    ui.run()?;
    Ok(())
}
