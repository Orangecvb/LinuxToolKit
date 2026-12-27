use super::Result;
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::{NamedTempFile, TempDir};
use tokio::signal::unix::{signal, SignalKind};

const FREE_RESERVE: u64 = 256 * 1024 * 1024;

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum Format {
    Mkv,
    Mp4,
    Gif,
    Webp,
}

impl Format {
    pub fn from_path(path: &Path) -> Result<Self> {
        match path.extension().and_then(|part| part.to_str()) {
            Some("mkv") => Ok(Self::Mkv),
            Some("mp4") => Ok(Self::Mp4),
            Some("gif") => Ok(Self::Gif),
            Some("webp") => Ok(Self::Webp),
            _ => Err("output extension must be .mkv, .mp4, .gif, or .webp".into()),
        }
    }

    fn export_args(self) -> &'static [&'static str] {
        match self {
            Self::Mkv => &["-map", "0:a:0?", "-c", "copy", "-f", "matroska"],
            Self::Mp4 => &[
                "-map",
                "0:a:0?",
                "-c:v",
                "libx264",
                "-preset",
                "veryfast",
                "-vf",
                "pad=ceil(iw/2)*2:ceil(ih/2)*2",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "aac",
                "-movflags",
                "+faststart",
                "-f",
                "mp4",
            ],
            Self::Gif => &[
                "-an",
                "-vf",
                "fps=15,split[a][b];[a]palettegen[p];[b][p]paletteuse",
                "-loop",
                "0",
                "-f",
                "gif",
            ],
            Self::Webp => &[
                "-an",
                "-vf",
                "fps=15",
                "-c:v",
                "libwebp_anim",
                "-quality",
                "80",
                "-loop",
                "0",
                "-f",
                "webp",
            ],
        }
    }

    pub fn supports_audio(self) -> bool {
        matches!(self, Self::Mkv | Self::Mp4)
    }
}

pub(super) struct Destination {
    pub path: PathBuf,
    pub parent: PathBuf,
    pub format: Format,
}

impl Destination {
    pub fn new(path: &Path) -> Result<Self> {
        let format = Format::from_path(path)?;
        if path.symlink_metadata().is_ok() {
            return Err("output path already exists".into());
        }
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()?;
        let destination = Self {
            path: parent.join(path.file_name().ok_or("missing output file name")?),
            parent,
            format,
        };
        check_space(&destination.parent)?;
        Ok(destination)
    }

    pub fn publish(&self, input: &Path) -> Result<()> {
        File::open(input)?.sync_all()?;
        fs::hard_link(input, &self.path)?;
        File::open(&self.parent)?.sync_all()?;
        Ok(())
    }
}

pub(super) struct Scratch {
    dir: TempDir,
    pub path: PathBuf,
    pub file: File,
}

impl Scratch {
    pub fn new(destination: &Destination) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix(".ltk-recording-")
            .tempdir_in(&destination.parent)?;
        let path = dir.path().join("recording.mkv");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        File::open(dir.path())?.sync_all()?;
        File::open(&destination.parent)?.sync_all()?;
        Ok(Self { dir, path, file })
    }

    pub fn preserve(self) {
        if self
            .file
            .metadata()
            .is_ok_and(|metadata| metadata.len() > 0)
        {
            let path = self.dir.keep().join("recording.mkv");
            eprintln!("Unpublished recording retained at {}", path.display());
        }
    }
}

pub(super) fn check_space(path: &Path) -> Result<()> {
    let space = rustix::fs::statvfs(path)?;
    if space.f_bavail.saturating_mul(space.f_frsize) < FREE_RESERVE {
        return Err("insufficient free disk space (recording requires a 256 MiB reserve)".into());
    }
    Ok(())
}

pub(super) fn check_encoder(format: Format) -> Result<()> {
    if format == Format::Mkv {
        return Ok(());
    }
    let encoders = Command::new("ffmpeg")
        .args(["-hide_banner", "-encoders"])
        .output()?;
    if !encoders.status.success() {
        return Err("FFmpeg encoder probe failed".into());
    }
    let encoders = String::from_utf8(encoders.stdout)?;
    let required: &[&str] = match format {
        Format::Mkv => &[],
        Format::Mp4 => &["libx264", "aac"],
        Format::Gif => &["gif"],
        Format::Webp => &["libwebp_anim"],
    };
    for &encoder in required {
        if !encoders
            .lines()
            .any(|line| line.split_whitespace().nth(1) == Some(encoder))
        {
            return Err(format!("FFmpeg encoder {encoder} is unavailable").into());
        }
    }
    Ok(())
}

pub(super) async fn export(input: &Path, destination: &Destination) -> Result<()> {
    if !input.metadata()?.is_file() {
        return Err("choose a local Matroska recording file".into());
    }
    let input = input.canonicalize()?;
    let stage = NamedTempFile::new_in(&destination.parent)?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut encoder = tokio::process::Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-abort_on",
            "empty_output_stream",
            "-y",
            "-filter_threads",
            "2",
            "-protocol_whitelist",
            "file",
            "-f",
            "matroska",
            "-i",
        ])
        .arg(input)
        .args([
            "-map",
            "0:v:0",
            "-map_metadata",
            "-1",
            "-map_chapters",
            "-1",
            "-threads",
            "4",
        ])
        .args(destination.format.export_args())
        .arg(stage.path())
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut disk_check = tokio::time::interval(std::time::Duration::from_secs(1));
    let status = loop {
        let interruption = tokio::select! {
            biased;
            _ = sigint.recv() => Err("export interrupted".into()),
            _ = sigterm.recv() => Err("export interrupted".into()),
            status = encoder.wait() => break status?,
            _ = disk_check.tick() => check_space(&destination.parent),
        };
        if let Err(error) = interruption {
            let _ = encoder.kill().await;
            return Err(error);
        }
    };
    if !status.success() || stage.as_file().metadata()?.len() == 0 {
        return Err(format!("FFmpeg did not produce a usable export ({status})").into());
    }
    destination.publish(stage.path())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_output_is_never_overwritten() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let destination = Destination::new(&dir.path().join("result.mkv"))?;
        let staged = dir.path().join("staged");
        fs::write(&staged, b"new recording")?;
        fs::write(&destination.path, b"created after preflight")?;
        assert!(destination.publish(&staged).is_err());
        assert_eq!(fs::read(&destination.path)?, b"created after preflight");
        assert_eq!(fs::read(&staged)?, b"new recording");
        Ok(())
    }
}
