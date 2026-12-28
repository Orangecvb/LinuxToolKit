//! Fontconfig catalog scanning (including TTC/OTC multi-face fonts) and search.

use crate::error::{FontError, Result};
use crate::exec::{executable_exists, run_bounded};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Absolute path of the Fontconfig list tool on supported distributions.
pub const FC_LIST_PATH: &str = "/usr/bin/fc-list";
/// Maximum stdout captured from `fc-list`.
const MAX_FC_LIST_BYTES: usize = 32 * 1024 * 1024;
/// Maximum number of faces retained from one scan.
pub const MAX_CATALOG_FACES: usize = 20_000;
/// Command timeout for `fc-list`.
const FC_LIST_TIMEOUT: Duration = Duration::from_secs(30);

/// One face exposed by Fontconfig (a TTC file contributes one face per `index`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontFace {
    /// Absolute font file path.
    pub file: String,
    /// Face index within the font file (0 for single-face TTF/OTF; TTC uses 0..n).
    pub index: u32,
    /// Primary family name.
    pub family: String,
    /// All family aliases reported by Fontconfig (English + localized names).
    pub families: Vec<String>,
    /// Style string reported by Fontconfig (`Regular`, `Bold`, `Medium`, ...).
    pub style: String,
    /// Fontconfig weight value (`80` = regular, `200` = bold).
    pub weight: u32,
    /// Fontconfig width value (`100` = normal).
    pub width: u32,
    /// Fontconfig slant (`0` = upright, `100` = italic, `110` = oblique).
    pub slant: u32,
    /// Fontconfig spacing (absent for proportional fonts; `100` = monospace).
    pub spacing: Option<u32>,
    /// Whether the face advertises any Chinese language tag.
    pub supports_chinese: bool,
    /// Whether the face belongs to a TrueType/OpenType collection (`.ttc`/`.otc`).
    pub is_collection: bool,
}

/// Family-level grouping used for selection UI and search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontFamily {
    /// Primary family name.
    pub family: String,
    /// Aliases (localized names such as `微软雅黑`).
    pub aliases: Vec<String>,
    /// Faces belonging to this family.
    pub faces: Vec<FontFace>,
    /// Number of collection faces among `faces`.
    pub collection_faces: usize,
}

/// Result of scanning installed system/user fonts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontCatalog {
    /// All scanned faces (bounded by [`MAX_CATALOG_FACES`]).
    pub faces: Vec<FontFace>,
}

/// Maps a Fontconfig weight value to a Pango-compatible weight name.
pub fn weight_name(weight: u32) -> &'static str {
    match weight {
        0..=39 => "Thin",
        40..=49 => "ExtraLight",
        50..=54 => "Light",
        55..=74 => "SemiLight",
        75..=79 => "Book",
        80..=99 => "Regular",
        100..=179 => "Medium",
        180..=199 => "SemiBold",
        200..=204 => "Bold",
        205..=209 => "ExtraBold",
        _ => "Black",
    }
}

/// Maps a Fontconfig slant value to a Pango style keyword.
pub fn slant_name(slant: u32) -> Option<&'static str> {
    match slant {
        0 => None,
        100 => Some("Italic"),
        110 => Some("Oblique"),
        _ => Some("Oblique"),
    }
}

/// Maps Fontconfig's standard width values to Pango stretch names.
pub fn stretch_name(width: u32) -> Option<&'static str> {
    match width {
        50 => Some("Ultra-Condensed"),
        63 => Some("Extra-Condensed"),
        75 => Some("Condensed"),
        87 => Some("Semi-Condensed"),
        113 => Some("Semi-Expanded"),
        125 => Some("Expanded"),
        150 => Some("Extra-Expanded"),
        200 => Some("Ultra-Expanded"),
        _ => None,
    }
}

/// Parses `fc-list --format` tab-separated output into a catalog.
pub fn parse_fc_list_output(output: &str) -> FontCatalog {
    let mut faces = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in output.lines() {
        if faces.len() >= MAX_CATALOG_FACES {
            break;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 9 {
            continue;
        }
        let file = fields[0].trim();
        if file.is_empty() {
            continue;
        }
        let index = fields[1].trim().parse::<u32>().unwrap_or(0);
        let families: Vec<String> = fields[2]
            .split(',')
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
            .collect();
        let Some(family) = families.first().cloned() else {
            continue;
        };
        let style = fields[3].trim().to_string();
        let weight = fields[4].trim().parse::<u32>().unwrap_or(80);
        let width = fields[5].trim().parse::<u32>().unwrap_or(100);
        let slant = fields[6].trim().parse::<u32>().unwrap_or(0);
        let spacing = fields[7].trim().parse::<u32>().ok();
        let langs = fields[8];
        let supports_chinese = langs
            .split('|')
            .any(|tag| tag == "zh" || tag.starts_with("zh-") || tag == "cmn" || tag == "yue");
        let key = format!("{file}\u{1f}{index}\u{1f}{family}\u{1f}{style}");
        if !seen.insert(key) {
            continue;
        }
        let lower = file.to_ascii_lowercase();
        let is_collection = lower.ends_with(".ttc") || lower.ends_with(".otc");
        faces.push(FontFace {
            file: file.to_string(),
            index,
            family,
            families,
            style,
            weight,
            width,
            slant,
            spacing,
            supports_chinese,
            is_collection,
        });
    }
    FontCatalog { faces }
}

impl FontCatalog {
    /// Runs `fc-list` and scans installed fonts, marking multi-face collections.
    pub fn scan() -> Result<Self> {
        let program = if executable_exists(FC_LIST_PATH) {
            FC_LIST_PATH
        } else {
            "fc-list"
        };
        let format = "--format=%{file}\t%{index}\t%{family}\t%{style}\t%{weight}\t%{width}\t%{slant}\t%{spacing}\t%{lang}\n";
        let output = run_bounded(program, &[format], FC_LIST_TIMEOUT, MAX_FC_LIST_BYTES)
            .map_err(FontError::Tool)?;
        if !output.success {
            return Err(FontError::Tool(format!(
                "fc-list failed: {}",
                output.stderr.trim()
            )));
        }
        let mut catalog = parse_fc_list_output(&output.stdout);
        mark_collections(&mut catalog.faces);
        Ok(catalog)
    }

    /// Returns family-grouped entries sorted by family name.
    pub fn families(&self) -> Vec<FontFamily> {
        let mut map: std::collections::BTreeMap<String, FontFamily> =
            std::collections::BTreeMap::new();
        for face in &self.faces {
            let entry = map
                .entry(face.family.clone())
                .or_insert_with(|| FontFamily {
                    family: face.family.clone(),
                    aliases: Vec::new(),
                    faces: Vec::new(),
                    collection_faces: 0,
                });
            for alias in &face.families {
                if alias != &entry.family && !entry.aliases.contains(alias) {
                    entry.aliases.push(alias.clone());
                }
            }
            if face.is_collection {
                entry.collection_faces += 1;
            }
            entry.faces.push(face.clone());
        }
        map.into_values().collect()
    }

    /// Case-insensitive search over family names (English + localized), style, and file name.
    pub fn search(&self, query: &str, limit: usize) -> Vec<FontFace> {
        let limit = limit.clamp(1, 500);
        let needle = query.trim().to_lowercase();
        let mut out = Vec::new();
        for face in &self.faces {
            if out.len() >= limit {
                break;
            }
            if needle.is_empty()
                || face.family.to_lowercase().contains(&needle)
                || face
                    .families
                    .iter()
                    .any(|alias| alias.to_lowercase().contains(&needle))
                || face.style.to_lowercase().contains(&needle)
                || face.file.to_lowercase().contains(&needle)
            {
                out.push(face.clone());
            }
        }
        out
    }
    /// Returns faces that advertise Chinese language support or carry CJK characters in their family name.
    pub fn filter_chinese(&self) -> Vec<&FontFace> {
        self.faces
            .iter()
            .filter(|face| {
                face.supports_chinese
                    || contains_cjk_char(&face.family)
                    || face.families.iter().any(|alias| contains_cjk_char(alias))
            })
            .collect()
    }

    /// Returns faces classified as monospace via Fontconfig spacing (`100`/`110`) or family naming.
    pub fn filter_monospace(&self) -> Vec<&FontFace> {
        self.faces
            .iter()
            .filter(|face| {
                matches!(face.spacing, Some(100) | Some(110))
                    || looks_monospace_name(&face.family)
                    || face
                        .families
                        .iter()
                        .any(|alias| looks_monospace_name(alias))
            })
            .collect()
    }
}

fn contains_cjk_char(text: &str) -> bool {
    text.chars().any(|c| {
        ('\u{4e00}'..='\u{9fff}').contains(&c)
            || ('\u{3400}'..='\u{4dbf}').contains(&c)
            || ('\u{f900}'..='\u{faff}').contains(&c)
    })
}

fn looks_monospace_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("mono")
        || lower.contains("console")
        || lower.contains("consolas")
        || lower.contains("courier")
        || lower.contains("fixed")
}

fn mark_collections(faces: &mut [FontFace]) {
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for face in faces.iter() {
        *counts.entry(face.file.clone()).or_insert(0) += 1;
    }
    for face in faces.iter_mut() {
        if counts.get(&face.file).copied().unwrap_or(0) > 1 {
            face.is_collection = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn face(
        family: &str,
        aliases: &[&str],
        spacing: Option<u32>,
        supports_chinese: bool,
    ) -> FontFace {
        FontFace {
            file: format!("/usr/share/fonts/{family}.ttf"),
            index: 0,
            family: family.to_string(),
            families: aliases.iter().map(|s| (*s).to_string()).collect(),
            style: "Regular".to_string(),
            weight: 80,
            width: 100,
            slant: 0,
            spacing,
            supports_chinese,
            is_collection: false,
        }
    }

    #[test]
    fn filter_chinese_matches_lang_flag_and_cjk_names() {
        let catalog = FontCatalog {
            faces: vec![
                face("Noto Sans CJK SC", &["Noto Sans CJK SC"], None, true),
                face(
                    "Microsoft YaHei",
                    &["Microsoft YaHei", "微软雅黑"],
                    None,
                    false,
                ),
                face("思源黑体", &["思源黑体"], None, false),
                face("Ubuntu", &["Ubuntu"], None, false),
            ],
        };
        let names: Vec<&str> = catalog
            .filter_chinese()
            .into_iter()
            .map(|f| f.family.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["Noto Sans CJK SC", "Microsoft YaHei", "思源黑体"]
        );
    }

    #[test]
    fn filter_monospace_matches_spacing_and_mono_naming() {
        let catalog = FontCatalog {
            faces: vec![
                face("Liberation Serif", &["Liberation Serif"], Some(100), false),
                face("CharCell", &["CharCell"], Some(110), false),
                face("JetBrains Mono", &["JetBrains Mono"], None, false),
                face("Consolas", &["Consolas"], None, false),
                face("Courier New", &["Courier New"], None, false),
                face("Ubuntu", &["Ubuntu"], Some(0), false),
            ],
        };
        let names: Vec<&str> = catalog
            .filter_monospace()
            .into_iter()
            .map(|f| f.family.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "Liberation Serif",
                "CharCell",
                "JetBrains Mono",
                "Consolas",
                "Courier New",
            ]
        );
    }
}
