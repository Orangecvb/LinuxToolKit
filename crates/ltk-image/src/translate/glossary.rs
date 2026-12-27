//! Literal terminology stays local. Only unmatched spans go to a translator.
use super::{raster, Result};
use std::{collections::HashMap, path::Path};

pub(super) struct Glossary(Vec<(String, String)>);

enum Part {
    Fixed(String),
    Request(usize),
}

pub(super) struct Plan {
    lines: Vec<Vec<Part>>,
    pub requests: Vec<String>,
}

fn word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

impl Glossary {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self(Vec::new()));
        };
        let data = raster::read(path, 128 << 10)?;
        Self::parse(std::str::from_utf8(&data)?)
    }

    fn parse(data: &str) -> Result<Self> {
        let mut terms = HashMap::new();
        for line in data.lines().filter(|s| !s.trim().is_empty()) {
            let (key, value) = line
                .split_once('\t')
                .ok_or("expected source TAB translation")?;
            if [key, value].iter().any(|s| {
                s.is_empty() || s.len() > 256 || s.trim() != *s || s.contains(char::is_control)
            }) {
                return Err("invalid glossary entry".into());
            }
            if terms.insert(key.to_owned(), value.to_owned()).is_some() || terms.len() > 512 {
                return Err("duplicate glossary key or more than 512 terms".into());
            }
        }
        let mut terms: Vec<_> = terms.into_iter().collect();
        terms.sort_unstable_by_key(|(k, _)| std::cmp::Reverse(k.len()));
        Ok(Self(terms))
    }

    pub fn plan(&self, lines: &[String]) -> Result<Plan> {
        let mut plan = Plan {
            lines: Vec::new(),
            requests: Vec::new(),
        };
        let mut total = 0;
        for line in lines {
            let mut parts = Vec::new();
            let mut start = 0;
            let mut i = 0;
            while i < line.len() {
                if let Some((key, value)) = self.0.iter().find(|(key, _)| {
                    line[i..].starts_with(key)
                        && !(key.starts_with(word) && line[..i].ends_with(word))
                        && !(key.ends_with(word) && line[i + key.len()..].starts_with(word))
                }) {
                    plan.span(&mut parts, &line[start..i])?;
                    total += value.len();
                    if total > 128 << 10 {
                        return Err("glossary expansion too large".into());
                    }
                    parts.push(Part::Fixed(value.clone()));
                    i += key.len();
                    start = i;
                } else {
                    i += line[i..]
                        .chars()
                        .next()
                        .ok_or("invalid text boundary")?
                        .len_utf8();
                }
            }
            plan.span(&mut parts, &line[start..])?;
            plan.lines.push(parts);
        }
        Ok(plan)
    }
}

impl Plan {
    fn span(&mut self, parts: &mut Vec<Part>, text: &str) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        let trimmed = text.trim();
        if !trimmed.contains(char::is_alphabetic) {
            parts.push(Part::Fixed(text.into()));
            return Ok(());
        }
        let before = text.len() - text.trim_start().len();
        if before > 0 {
            parts.push(Part::Fixed(text[..before].into()));
        }
        let idx = self
            .requests
            .iter()
            .position(|v| v == trimmed)
            .unwrap_or_else(|| {
                self.requests.push(trimmed.to_owned());
                self.requests.len() - 1
            });
        if self.requests.len() > 128 {
            return Err("too many translation segments".into());
        }
        parts.push(Part::Request(idx));
        let end = before + trimmed.len();
        if end < text.len() {
            parts.push(Part::Fixed(text[end..].into()));
        }
        Ok(())
    }

    pub fn finish(self, translated: &[String]) -> Result<Vec<String>> {
        let mut bytes = 0usize;
        self.lines
            .into_iter()
            .map(|parts| {
                let mut line = String::new();
                for part in parts {
                    let s = match &part {
                        Part::Fixed(value) => value,
                        Part::Request(id) => translated.get(*id).ok_or("missing translation")?,
                    };
                    bytes += s.len();
                    if bytes > 256 << 10 {
                        return Err("translation too large".into());
                    }
                    line.push_str(s);
                }
                Ok(line)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn longest_terms_stay_private() -> Result<()> {
        let g = Glossary::parse("Open\t打开\nOpen File\t打开文件\n测试\tTest")?;
        let p = g.plan(&[
            "Open File / Open 测试！".into(),
            "Opening Opening".into(),
            "Opening Opening".into(),
        ])?;
        assert_eq!(p.requests, ["Opening Opening"]);
        assert_eq!(
            p.finish(&["正在打开".into()])?,
            ["打开文件 / 打开 Test！", "正在打开", "正在打开"]
        );
        assert!(Glossary::parse("a\tb\na\tc").is_err());
        Ok(())
    }
}
