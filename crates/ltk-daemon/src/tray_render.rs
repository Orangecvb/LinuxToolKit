//! Bounded tray data sent to the GNOME Shell renderer.

use crate::tray::{
    bounded_menu, item_proxy, item_text, read_property, Item, MenuEntry, ITEM_INTERFACE,
    MENU_INTERFACE,
};
use zbus::{zvariant::Value, Connection, Proxy};

const MAX_SOURCE_EDGE: i32 = 128;
const MAX_RENDER_EDGE: usize = 64;
const MAX_VARIANTS: usize = 16;
const MAX_PNG_BYTES: usize = 20 * 1024;

pub(crate) type Icon = (String, String, String, Vec<u8>, bool);

pub(crate) async fn icon(connection: &Connection, item: Item) -> Result<Icon, String> {
    let properties = item_proxy(connection, &item, "org.freedesktop.DBus.Properties").await?;
    let (id, title, status, theme) = tokio::join!(
        item_text(&properties, "Id"),
        item_text(&properties, "Title"),
        item_text(&properties, "Status"),
        item_text(&properties, "IconName"),
    );
    let mut name = title.unwrap_or_default();
    let id = id.unwrap_or_default();
    if name.is_empty() {
        name = if id.is_empty() {
            "Tray application".into()
        } else {
            id.clone()
        };
    }
    // Use installed theme names only. App-provided search paths and files never reach Shell.
    let theme = theme
        .ok()
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        })
        .unwrap_or_default();
    let png = if theme.is_empty() {
        let pixmaps = read_property(&properties, ITEM_INTERFACE, "IconPixmap")
            .await
            .unwrap_or_default();
        encode_pixmap(pixmaps).unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok((
        id,
        name,
        theme,
        png,
        status.is_ok_and(|status| status == "Passive"),
    ))
}

fn encode_pixmap(pixmaps: Vec<(i32, i32, Vec<u8>)>) -> Option<Vec<u8>> {
    if pixmaps.len() > MAX_VARIANTS {
        return None;
    }
    let (width, height, argb) = pixmaps
        .into_iter()
        .filter(|(width, height, bytes)| {
            (1..=MAX_SOURCE_EDGE).contains(width)
                && (1..=MAX_SOURCE_EDGE).contains(height)
                && bytes.len() == (*width as usize * *height as usize * 4)
        })
        .min_by_key(|(w, h, _)| {
            let edge = (*w).max(*h) as usize;
            (edge < MAX_RENDER_EDGE, edge.abs_diff(MAX_RENDER_EDGE))
        })?;
    let (width, height) = (width as usize, height as usize);
    let scale = width.max(height).max(MAX_RENDER_EDGE);
    let output_width = (width * MAX_RENDER_EDGE / scale).max(1);
    let output_height = (height * MAX_RENDER_EDGE / scale).max(1);
    let mut rgba = Vec::with_capacity(output_width * output_height * 4);
    for y in 0..output_height {
        for x in 0..output_width {
            let at = (y * height / output_height * width + x * width / output_width) * 4;
            rgba.extend_from_slice(&[argb[at + 1], argb[at + 2], argb[at + 3], argb[at]]);
        }
    }
    let mut bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut bytes, output_width as u32, output_height as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(&rgba).ok()?;
        writer.finish().ok()?;
    }
    (bytes.len() <= MAX_PNG_BYTES).then_some(bytes)
}

pub(crate) async fn menu(connection: &Connection, item: Item) -> Result<String, String> {
    let (_, _, root) = bounded_menu(connection, &item).await?;
    serde_json::to_string(&root.children).map_err(|error| error.to_string())
}

fn clickable(entry: &MenuEntry, id: i32) -> bool {
    entry.visible
        && entry.enabled
        && if entry.children.is_empty() {
            entry.id == id && entry.label_type != "separator"
        } else {
            entry.children.iter().any(|entry| clickable(entry, id))
        }
}

pub(crate) async fn action(
    connection: &Connection,
    item: Item,
    action: &str,
    coord: (i32, i32),
    detail: i32,
) -> Result<(), String> {
    if action == "menu-click" {
        let (path, _, root) = bounded_menu(connection, &item).await?;
        if !root.children.iter().any(|entry| clickable(entry, detail)) {
            return Err("The requested tray menu entry is unavailable.".into());
        }
        let proxy = Proxy::new(connection, item.owner, path, MENU_INTERFACE)
            .await
            .map_err(|error| error.to_string())?;
        return proxy
            .call("Event", &(detail, "clicked", Value::I32(0), 0_u32))
            .await
            .map_err(|error| error.to_string());
    }
    let proxy = item_proxy(connection, &item, ITEM_INTERFACE).await?;
    match action {
        "activate" => proxy.call("Activate", &coord).await,
        "secondary_activate" => proxy.call("SecondaryActivate", &coord).await,
        "context_menu" => proxy.call("ContextMenu", &coord).await,
        "scroll" if detail != 0 && (-1200..=1200).contains(&detail) => {
            let orientation = if coord.0 == 0 {
                "vertical"
            } else {
                "horizontal"
            };
            proxy.call("Scroll", &(detail, orientation)).await
        }
        _ => return Err("Invalid tray action.".into()),
    }
    .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_payload_shape_and_caps_the_encoded_dimensions() {
        assert!(encode_pixmap(vec![(129, 32, vec![0; 129 * 32 * 4])]).is_none());
        assert!(encode_pixmap(vec![(2, 2, vec![0; 15])]).is_none());
        assert!(encode_pixmap(vec![(1, 1, vec![0; 4]); 17]).is_none());
        let bytes = encode_pixmap(vec![(128, 32, vec![127; 128 * 32 * 4])]).unwrap_or_default();
        assert_eq!(
            bytes.get(16..24),
            Some([0, 0, 0, 64, 0, 0, 0, 16].as_slice())
        );
        assert!(bytes.len() <= MAX_PNG_BYTES);
    }
}
