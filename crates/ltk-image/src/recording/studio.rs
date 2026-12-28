//! Post-production studio for local recordings.
//!
//! The studio only reads the source recording: crop, aspect-preserving automatic
//! scaling, an opt-in keystroke overlay, preview frames and exports all produce
//! new private files. Recovered interrupted recordings are guarded by a circuit
//! breaker so repeated failure attempts stop instead of looping.
use super::{output, output::Destination, Crop, Result};
use clap::Args;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::process::Command;

const MAX_SIDE: u32 = 8192;
const MAX_PIXELS: u64 = 16 * 1024 * 1024;
const KEY_TRACK_LIMIT: u64 = 256 << 10;
const MAX_KEY_EVENTS: usize = 2048;
const DEFAULT_KEY_SECONDS: f64 = 1.0;
const PARTIAL_PREFIX: &str = ".ltk-recording-";
const RECOVERY_STATE: &str = ".recovery-state";
const MAX_RECOVERY_FAILURES: u32 = 3;

#[derive(Args)]
pub(crate) struct Studio {
    /// Local Matroska recording, including a recoverable interrupted file.
    input: PathBuf,
    /// New private edited video: .mkv, .mp4, .gif or .webp.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Crop x,y,width,height in source pixels before scaling and overlays.
    #[arg(long, value_name = "X,Y,WIDTH,HEIGHT")]
    crop: Option<Crop>,
    /// Scale to this height and compute the width automatically from the aspect ratio.
    #[arg(long, value_name = "PIXELS", value_parser = clap::value_parser!(u32).range(2..=8192), conflicts_with = "width")]
    height: Option<u32>,
    /// Scale to this width and compute the height automatically from the aspect ratio.
    #[arg(long, value_name = "PIXELS", value_parser = clap::value_parser!(u32).range(2..=8192))]
    width: Option<u32>,
    /// Opt-in JSONL keystroke track shown by the on-screen key display.
    #[arg(long, value_name = "FILE")]
    keys: Option<PathBuf>,
    /// Trusted local TrueType font for keystroke labels.
    #[arg(
        long,
        default_value = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    )]
    font: PathBuf,
    /// Timestamp in seconds of the preview frame.
    #[arg(long, default_value_t = 0.0, value_parser = parse_timestamp, requires = "preview")]
    at: f64,
    /// Write the edited frame at --at to a new private PNG.
    #[arg(long, value_name = "PNG")]
    preview: Option<PathBuf>,
}

fn parse_timestamp(value: &str) -> std::result::Result<f64, String> {
    let seconds: f64 = value
        .parse()
        .map_err(|_| "expected seconds as a decimal number".to_owned())?;
    if !seconds.is_finite() || !(0.0..=86400.0).contains(&seconds) {
        return Err("timestamp must be between 0 and 86400 seconds".to_owned());
    }
    Ok(seconds)
}

pub(super) async fn run(options: Studio) -> Result<()> {
    if options.output.is_none() && options.preview.is_none() {
        return Err("specify --output, --preview, or both".into());
    }
    let destination = options
        .output
        .as_deref()
        .map(Destination::new)
        .transpose()?;
    let preview = options
        .preview
        .as_deref()
        .map(PreviewDestination::new)
        .transpose()?;
    let recovery = Recovery::detect(&options.input);
    if let Some(recovery) = &recovery {
        recovery.ensure_closed()?;
    }
    let source = match probe_video(&options.input) {
        Ok(source) => source,
        Err(error) => {
            if let Some(recovery) = &recovery {
                if is_media_failure(error.as_ref()) {
                    recovery.record_failure();
                }
            }
            return Err(error);
        }
    };
    let plan = Plan::compute(source, options.crop, options.height, options.width)?;
    let keys = match &options.keys {
        Some(path) => KeyTrack::load(path)?,
        None => KeyTrack::default(),
    };
    if keys.skipped_sensitive > 0 {
        eprintln!(
            "Skipped {} sensitive keystroke events.",
            keys.skipped_sensitive
        );
    }
    let filter = plan.video_filter(&keys, &options.font)?;
    let filter = (!filter.is_empty()).then_some(filter.as_str());
    if let Some(destination) = &destination {
        output::check_encoder(destination.format, filter.is_some())?;
    }
    if let Some(preview) = &preview {
        preview_frame(&options.input, options.at, filter, preview, &plan).await?;
        eprintln!("Preview frame saved to {}", preview.path.display());
    }
    if let Some(destination) = &destination {
        export_guarded(&options.input, destination, filter).await?;
        eprintln!("Exported video saved to {}", destination.path.display());
    }
    Ok(())
}

/// Export one recording while preserving the source file and bounding retries.
pub(super) async fn export_guarded(
    input: &Path,
    destination: &Destination,
    filter: Option<&str>,
) -> Result<()> {
    let recovery = Recovery::detect(input);
    if let Some(recovery) = &recovery {
        recovery.ensure_closed()?;
    }
    let before = digest(input)?;
    let result = output::export(input, destination, filter, || {
        if digest(input)? != before {
            return Err("the source recording changed during export".into());
        }
        Ok(())
    })
    .await;
    if let Some(recovery) = &recovery {
        match &result {
            Ok(()) => recovery.record_success(),
            Err(error) if is_media_failure(error.as_ref()) => recovery.record_failure(),
            Err(_) => (),
        }
    }
    result
}

fn is_media_failure(error: &(dyn std::error::Error + 'static)) -> bool {
    let message = error.to_string();
    message.starts_with("FFmpeg") || message.starts_with("FFprobe")
}

struct Plan {
    crop: Option<Crop>,
    natural: (u32, u32),
    width: u32,
    height: u32,
}

impl Plan {
    fn compute(
        source: (u32, u32),
        crop: Option<Crop>,
        height: Option<u32>,
        width: Option<u32>,
    ) -> Result<Self> {
        check_dimensions(source.0, source.1)?;
        let natural = match crop {
            Some(region) => {
                region.margins(source.0, source.1)?;
                (region.width, region.height)
            }
            None => source,
        };
        if height.is_some_and(|height| height % 2 != 0) || width.is_some_and(|width| width % 2 != 0)
        {
            return Err("--height and --width must be even numbers of pixels".into());
        }
        let (width, height) = match (width, height) {
            (None, None) => natural,
            (Some(width), None) => (width, proportional(natural.1, width, natural.0)),
            (None, Some(height)) => (proportional(natural.0, height, natural.1), height),
            (Some(_), Some(_)) => return Err("choose either --width or --height".into()),
        };
        check_dimensions(width, height)?;
        Ok(Self {
            crop,
            natural,
            width,
            height,
        })
    }

    fn video_filter(&self, keys: &KeyTrack, font: &Path) -> Result<String> {
        let mut filters: Vec<String> = Vec::new();
        if let Some(crop) = self.crop {
            filters.push(format!(
                "crop={}:{}:{}:{}",
                crop.width, crop.height, crop.x, crop.y
            ));
        }
        if (self.width, self.height) != self.natural {
            filters.push(format!(
                "scale={}:{}:flags=lanczos",
                self.width, self.height
            ));
        }
        if !keys.events.is_empty() {
            let font = check_font(font)?;
            let size = (self.height / 22).clamp(14, 48);
            let margin = (size / 2).max(8);
            let border = (size / 4).max(4);
            for event in &keys.events {
                filters.push(format!(
                    "drawtext=fontfile='{font}':text='{}':expansion=none:fontsize={size}:fontcolor=white:box=1:boxcolor=black@0.55:boxborderw={border}:x={margin}:y=h-th-{margin}:enable='between(t,{:.3},{:.3})'",
                    event.label, event.at, event.until
                ));
            }
        }
        Ok(filters.join(","))
    }
}

fn check_dimensions(width: u32, height: u32) -> Result<()> {
    if !(2..=MAX_SIDE).contains(&width)
        || !(2..=MAX_SIDE).contains(&height)
        || u64::from(width) * u64::from(height) > MAX_PIXELS
    {
        return Err(
            "video dimensions must be 2-8192 px per side with at most 16 megapixels".into(),
        );
    }
    Ok(())
}

fn proportional(source: u32, target: u32, source_other: u32) -> u32 {
    let scaled = (f64::from(source) * f64::from(target) / f64::from(source_other)).round() as u32;
    (scaled & !1).max(2)
}

fn check_font(path: &Path) -> Result<String> {
    let text = path.to_str().ok_or("keystroke font path must be UTF-8")?;
    if text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\'' | ':' | ',' | '\\' | ';' | '[' | ']' | '='))
    {
        return Err("keystroke font path contains filtergraph characters".into());
    }
    if !path.metadata()?.is_file() {
        return Err("keystroke font must be a local file".into());
    }
    Ok(text.to_owned())
}

fn probe_video(input: &Path) -> Result<(u32, u32)> {
    if !input.metadata()?.is_file() {
        return Err("choose a local Matroska recording file".into());
    }
    let output = std::process::Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-protocol_whitelist",
            "file",
            "-f",
            "matroska",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=width,height",
            "-of",
            "csv=p=0:s=x",
        ])
        .arg(input)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "FFprobe could not read the recording: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    let stdout = String::from_utf8(output.stdout)?;
    let line = stdout
        .lines()
        .next()
        .ok_or("the recording has no video stream")?;
    let (width, height) = line.split_once('x').ok_or("unexpected FFprobe output")?;
    let width: u32 = width.parse()?;
    let height: u32 = height.parse()?;
    if width == 0 || height == 0 {
        return Err("the recording reports empty video dimensions".into());
    }
    Ok((width, height))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    t: f64,
    label: String,
    #[serde(default)]
    duration: Option<f64>,
    #[serde(default)]
    sensitive: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct KeyEvent {
    at: f64,
    until: f64,
    label: String,
}

#[derive(Default)]
struct KeyTrack {
    events: Vec<KeyEvent>,
    skipped_sensitive: usize,
}

impl KeyTrack {
    fn load(path: &Path) -> Result<Self> {
        let bytes = crate::raster::read(path, KEY_TRACK_LIMIT)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "keystroke track must be UTF-8")?;
        let mut track = Self::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let raw: RawKey = serde_json::from_str(line)
                .map_err(|error| format!("keystroke track line {}: {error}", index + 1))?;
            if !raw.t.is_finite() || !(0.0..=86400.0).contains(&raw.t) {
                return Err(format!(
                    "keystroke track line {}: time must be 0-86400 seconds",
                    index + 1
                )
                .into());
            }
            let duration = raw.duration.unwrap_or(DEFAULT_KEY_SECONDS);
            if !duration.is_finite() || !(0.05..=10.0).contains(&duration) {
                return Err(format!(
                    "keystroke track line {}: duration must be 0.05-10 seconds",
                    index + 1
                )
                .into());
            }
            if raw.sensitive {
                track.skipped_sensitive += 1;
                continue;
            }
            if !valid_label(&raw.label) {
                return Err(format!(
                    "keystroke track line {}: label must be 1-24 ASCII letters, digits, space or + - _ = / .",
                    index + 1
                )
                .into());
            }
            if track.events.len() >= MAX_KEY_EVENTS {
                return Err(format!("keystroke track exceeds {MAX_KEY_EVENTS} events").into());
            }
            track.events.push(KeyEvent {
                at: raw.t,
                until: raw.t + duration,
                label: raw.label,
            });
        }
        track
            .events
            .sort_by(|left, right| left.at.total_cmp(&right.at));
        Ok(track)
    }
}

fn valid_label(label: &str) -> bool {
    let length = label.chars().count();
    (1..=24).contains(&length)
        && label.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, ' ' | '+' | '-' | '_' | '=' | '/' | '.')
        })
}

struct Recovery {
    state: PathBuf,
}

impl Recovery {
    fn detect(input: &Path) -> Option<Self> {
        let directory = input.parent()?;
        let name = directory.file_name()?.to_str()?;
        name.starts_with(PARTIAL_PREFIX).then(|| Self {
            state: directory.join(RECOVERY_STATE),
        })
    }

    fn failures(&self) -> u32 {
        let mut text = String::new();
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&self.state)
        else {
            return 0;
        };
        if file.take(16).read_to_string(&mut text).is_err() {
            return 0;
        }
        text.trim().parse().unwrap_or(0)
    }

    fn ensure_closed(&self) -> Result<()> {
        let failures = self.failures();
        if failures >= MAX_RECOVERY_FAILURES {
            return Err(format!(
                "recovery circuit open after {failures} failed attempts; inspect the recording and remove {} to retry",
                self.state.display()
            )
            .into());
        }
        Ok(())
    }

    fn record_failure(&self) {
        let failures = self.failures().saturating_add(1).min(MAX_RECOVERY_FAILURES);
        if let Err(err) = write_private(&self.state, format!("{failures}\n").as_bytes()) {
            eprintln!(
                "warning: failed to persist recovery failure count at {}: {err}",
                self.state.display()
            );
        }
    }

    fn record_success(&self) {
        match fs::remove_file(&self.state) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                eprintln!(
                    "warning: failed to clear recovery state at {}: {err}",
                    self.state.display()
                );
            }
        }
    }
}

fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    file.write_all(contents)
}

struct PreviewDestination {
    path: PathBuf,
    parent: PathBuf,
}

impl PreviewDestination {
    fn new(path: &Path) -> Result<Self> {
        if path.extension().and_then(|part| part.to_str()) != Some("png") {
            return Err("preview path must end with .png".into());
        }
        if path.symlink_metadata().is_ok() {
            return Err("output path already exists".into());
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()?;
        let path = parent.join(path.file_name().ok_or("missing preview file name")?);
        output::check_space(&parent)?;
        Ok(Self { path, parent })
    }

    fn publish(&self, staged: &Path) -> Result<()> {
        File::open(staged)?.sync_all()?;
        fs::hard_link(staged, &self.path)?;
        File::open(&self.parent)?.sync_all()?;
        Ok(())
    }
}

async fn preview_frame(
    input: &Path,
    at: f64,
    filter: Option<&str>,
    destination: &PreviewDestination,
    plan: &Plan,
) -> Result<()> {
    let input = input.canonicalize()?;
    let stage = tempfile::NamedTempFile::new_in(&destination.parent)?;
    let mut command = Command::new("ffmpeg");
    command.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostdin",
        "-y",
        "-protocol_whitelist",
        "file",
        "-f",
        "matroska",
        "-i",
    ]);
    command.arg(&input);
    command.args([
        "-map",
        "0:v:0",
        "-map_metadata",
        "-1",
        "-map_chapters",
        "-1",
        "-an",
        "-ss",
        &format!("{at:.3}"),
        "-frames:v",
        "1",
    ]);
    if let Some(filter) = filter {
        command.args(["-vf", filter]);
    }
    command
        .args(["-f", "image2", "-c:v", "png"])
        .arg(stage.path());
    command.stdin(Stdio::null()).kill_on_drop(true);
    let output = command.output().await?;
    if !output.status.success() {
        return Err(format!(
            "FFmpeg could not render the preview frame: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    verify_png(stage.path(), plan.width, plan.height)?;
    destination.publish(stage.path())
}

fn verify_png(path: &Path, width: u32, height: u32) -> Result<()> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 24];
    file.read_exact(&mut header)?;
    if &header[..8] != b"\x89PNG\r\n\x1a\n" || &header[12..16] != b"IHDR" {
        return Err("FFmpeg did not produce a PNG preview".into());
    }
    let actual_width = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    let actual_height = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
    if (actual_width, actual_height) != (width, height) {
        return Err(format!(
            "preview is {actual_width}x{actual_height}, expected {width}x{height}"
        )
        .into());
    }
    Ok(())
}

fn digest(path: &Path) -> Result<[u8; 32]> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err("choose a local Matroska recording file".into());
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hasher.finalize());
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_font(dir: &Path) -> Result<PathBuf> {
        let path = dir.join("font.ttf");
        fs::write(&path, b"font")?;
        Ok(path)
    }

    #[test]
    fn plan_computes_crop_and_automatic_scale() -> Result<()> {
        let plan = Plan::compute((640, 360), Some("40,20,300,200".parse()?), Some(100), None)?;
        assert_eq!((plan.width, plan.height), (150, 100));
        let cropped = plan.video_filter(&KeyTrack::default(), Path::new("unused"))?;
        assert_eq!(cropped, "crop=300:200:40:20,scale=150:100:flags=lanczos");
        let plan = Plan::compute((640, 360), None, None, Some(320))?;
        assert_eq!((plan.width, plan.height), (320, 180));
        assert_eq!(
            plan.video_filter(&KeyTrack::default(), Path::new("unused"))?,
            "scale=320:180:flags=lanczos"
        );
        let untouched = Plan::compute((640, 360), None, None, None)?;
        assert_eq!(
            untouched.video_filter(&KeyTrack::default(), Path::new("unused"))?,
            ""
        );
        assert!(Plan::compute((640, 360), Some("600,0,100,10".parse()?), None, None).is_err());
        assert!(Plan::compute((640, 360), None, Some(1), None).is_err());
        assert!(Plan::compute((640, 360), None, Some(101), None).is_err());
        assert!(Plan::compute((640, 360), None, None, Some(321)).is_err());
        assert!(Plan::compute((640, 360), None, Some(4320), Some(7680)).is_err());
        assert!(Plan::compute((640, 360), None, Some(4000), Some(4000)).is_err());
        Ok(())
    }

    #[test]
    fn keystroke_track_skips_sensitive_events_and_validates_labels() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let font = temp_font(dir.path())?;
        let track = dir.path().join("keys.jsonl");
        fs::write(
            &track,
            concat!(
                "{\"t\":1.0,\"label\":\"Ctrl+C\"}\n",
                "{\"t\":0.5,\"label\":\"hunter2\",\"sensitive\":true}\n",
                "{\"t\":0.2,\"label\":\"A\",\"duration\":0.5}\n",
                "\n",
            ),
        )?;
        let keys = KeyTrack::load(&track)?;
        assert_eq!(keys.events.len(), 2);
        assert_eq!(keys.skipped_sensitive, 1);
        assert_eq!(
            keys.events[0],
            KeyEvent {
                at: 0.2,
                until: 0.7,
                label: "A".into()
            }
        );
        let plan = Plan::compute((640, 360), None, None, None)?;
        let filter = plan.video_filter(&keys, &font)?;
        assert!(filter.contains("expansion=none"));
        assert!(filter.contains("text='A'"));
        assert!(filter.contains("text='Ctrl+C'"));
        assert!(filter.contains("enable='between(t,0.200,0.700)'"));
        assert!(filter.find("text='A'") < filter.find("text='Ctrl+C'"));
        assert!(!filter.contains("hunter2"));
        for label in ["\"'\",", "a:b", "%{pts}", &"x".repeat(25)] {
            fs::write(&track, format!("{{\"t\":0,\"label\":\"{label}\"}}\n"))?;
            assert!(
                KeyTrack::load(&track).is_err(),
                "label {label} must be rejected"
            );
        }
        Ok(())
    }

    #[test]
    fn recovery_breaker_stops_after_repeated_failures() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scratch = dir.path().join(".ltk-recording-test");
        fs::create_dir(&scratch)?;
        let input = scratch.join("recording.mkv");
        fs::write(&input, b"partial")?;
        assert!(Recovery::detect(Path::new("recording.mkv")).is_none());
        assert!(Recovery::detect(&dir.path().join("plain/recording.mkv")).is_none());
        let recovery = Recovery::detect(&input).ok_or("expected recovery context")?;
        recovery.ensure_closed()?;
        for _ in 0..MAX_RECOVERY_FAILURES {
            recovery.record_failure();
        }
        let error = recovery.ensure_closed().err().ok_or("breaker must open")?;
        assert!(error.to_string().contains("recovery circuit open"));
        recovery.record_success();
        recovery.ensure_closed()?;
        Ok(())
    }

    fn ffmpeg_ready() -> bool {
        std::process::Command::new("ffmpeg")
            .arg("-version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn testsrc_sample(dir: &Path) -> Result<PathBuf> {
        let path = dir.join("sample.mkv");
        let status = std::process::Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-nostdin",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=320x180:rate=10:duration=1",
                "-c:v",
                "libvpx",
                "-f",
                "matroska",
            ])
            .arg(&path)
            .status()?;
        if !status.success() {
            return Err("could not generate the studio fixture".into());
        }
        Ok(path)
    }

    #[tokio::test]
    async fn preview_and_export_leave_the_source_untouched() -> Result<()> {
        if !ffmpeg_ready() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let source = testsrc_sample(dir.path())?;
        let before = digest(&source)?;
        let dimensions = probe_video(&source)?;
        assert_eq!(dimensions, (320, 180));
        let font = temp_font(dir.path())?;
        let keys = dir.path().join("keys.jsonl");
        fs::write(
            &keys,
            "{\"t\":0.2,\"label\":\"Ctrl+C\",\"duration\":0.5}\n{\"t\":0.3,\"label\":\"secret\",\"sensitive\":true}\n",
        )?;
        let plan = Plan::compute(dimensions, Some("10,10,200,100".parse()?), Some(50), None)?;
        let track = KeyTrack::load(&keys)?;
        let filter = plan.video_filter(&track, &font)?;
        let filter = (!filter.is_empty()).then_some(filter.as_str());
        assert!(filter.is_some_and(|value| value.contains("drawtext=")));

        let plain_plan = Plan::compute(dimensions, Some("10,10,200,100".parse()?), Some(50), None)?;
        let plain = plain_plan.video_filter(&KeyTrack::default(), &font)?;
        let with_keys_png = dir.path().join("keys.png");
        let plain_png = dir.path().join("plain.png");
        let late_png = dir.path().join("late.png");
        let late_plain_png = dir.path().join("late-plain.png");
        preview_frame(
            &source,
            0.3,
            filter,
            &PreviewDestination::new(&with_keys_png)?,
            &plan,
        )
        .await?;
        preview_frame(
            &source,
            0.3,
            Some(&plain),
            &PreviewDestination::new(&plain_png)?,
            &plan,
        )
        .await?;
        preview_frame(
            &source,
            0.9,
            filter,
            &PreviewDestination::new(&late_png)?,
            &plan,
        )
        .await?;
        preview_frame(
            &source,
            0.9,
            Some(&plain),
            &PreviewDestination::new(&late_plain_png)?,
            &plan,
        )
        .await?;
        let with_keys = crate::raster::load(&with_keys_png)?;
        let plain_image = crate::raster::load(&plain_png)?;
        assert_eq!((with_keys.width(), with_keys.height()), (100, 50));
        assert!(verify_png(&with_keys_png, 100, 50).is_ok());
        assert!(verify_png(&with_keys_png, 640, 360).is_err());
        assert_ne!(with_keys.as_raw(), plain_image.as_raw());
        let late = crate::raster::load(&late_png)?;
        let late_plain = crate::raster::load(&late_plain_png)?;
        assert_eq!(late.as_raw(), late_plain.as_raw(), "overlay must expire");

        let destination = Destination::new(&dir.path().join("edited.mp4"))?;
        export_guarded(&source, &destination, filter).await?;
        assert_eq!(digest(&source)?, before);
        let exported = fs::metadata(&destination.path)?;
        assert!(exported.len() > 0);
        assert_eq!(exported.permissions().mode() & 0o777, 0o600);
        assert!(PreviewDestination::new(&with_keys_png).is_err());

        let recovered_dir = dir.path().join(".ltk-recording-ok");
        fs::create_dir(&recovered_dir)?;
        let recovered = recovered_dir.join("recording.mkv");
        fs::copy(&source, &recovered)?;
        let taken = Destination::new(&dir.path().join("taken.mp4"))?;
        fs::write(&taken.path, b"created after preflight")?;
        assert!(export_guarded(&recovered, &taken, None).await.is_err());
        assert!(
            !recovered_dir.join(RECOVERY_STATE).exists(),
            "a non-media failure must not trip the breaker"
        );
        let ok = Destination::new(&dir.path().join("recovered.mp4"))?;
        export_guarded(&recovered, &ok, None).await?;
        assert!(!recovered_dir.join(RECOVERY_STATE).exists());
        Ok(())
    }

    #[tokio::test]
    async fn broken_recovery_opens_the_circuit_and_keeps_the_source() -> Result<()> {
        if !ffmpeg_ready() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let scratch = dir.path().join(".ltk-recording-broken");
        fs::create_dir(&scratch)?;
        let input = scratch.join("recording.mkv");
        fs::write(&input, b"not a recording")?;
        let before = digest(&input)?;
        let destination = Destination::new(&dir.path().join("out.mp4"))?;
        for _ in 0..MAX_RECOVERY_FAILURES {
            assert!(export_guarded(&input, &destination, None).await.is_err());
            assert!(destination.path.symlink_metadata().is_err());
        }
        let error = export_guarded(&input, &destination, None)
            .await
            .err()
            .ok_or("breaker must open")?;
        assert!(error.to_string().contains("recovery circuit open"));
        assert_eq!(digest(&input)?, before);
        Ok(())
    }
}
