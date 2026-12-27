//! Offline OCR via a bounded, separately executable Tesseract 5 worker.
use super::{raster, Result};
use image::{ImageFormat, RgbImage};
use sha2::{Digest, Sha256};
use std::{
    io::{Cursor, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_OUTPUT: usize = 1024 * 1024;
// Ubuntu noble tesseract-ocr-{chi-sim,eng} 1:4.1.0-2.
const CHI_SIM: &str = "a5fcb6f0db1e1d6d8522f39db4e848f05984669172e584e8d76b6b3141e1f730";
const ENG: &str = "7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2";

#[derive(clap::Args)]
pub(crate) struct Options {
    /// Local PNG or JPEG.
    input: PathBuf,
    /// New private UTF-8 file. A grid produces TSV.
    #[arg(short, long)]
    output: PathBuf,
    #[command(flatten)]
    source: Source,
    /// Region x,y,width,height in source pixels.
    #[arg(long)]
    crop: Option<raster::Crop>,
    /// Uniform table rows x columns, for example 3x4. Maximum 64 cells.
    #[arg(long,value_parser=parse_grid)]
    grid: Option<(u32, u32)>,
    /// Total recognition deadline in seconds.
    #[arg(long,default_value_t=30,value_parser=clap::value_parser!(u64).range(1..=120))]
    timeout: u64,
}

#[derive(clap::Args, Clone)]
pub(crate) struct Source {
    /// Trusted Tesseract executable.
    #[arg(long, default_value = "/usr/bin/tesseract")]
    engine: PathBuf,
    /// Directory containing verified .traineddata files.
    #[arg(long, default_value = "/usr/share/tesseract-ocr/5/tessdata")]
    tessdata: PathBuf,
    /// Repeat for multiple languages. Use NAME=SHA256 for additional trusted models.
    #[arg(long = "lang", num_args = 1)]
    languages: Vec<String>,
}

fn parse_grid(value: &str) -> std::result::Result<(u32, u32), &'static str> {
    let (r, c) = value.split_once('x').ok_or("expected ROWSxCOLUMNS")?;
    let r = r.parse::<u32>().map_err(|_| "invalid rows")?;
    let c = c.parse::<u32>().map_err(|_| "invalid columns")?;
    if !(1..=64).contains(&r.saturating_mul(c)) {
        return Err("expected 1..64 cells");
    }
    Ok((r, c))
}

fn model(spec: &str) -> Result<(&str, &str)> {
    let (name, pin) = match spec {
        "eng" => ("eng", ENG),
        "chi_sim" => ("chi_sim", CHI_SIM),
        _ => spec
            .split_once('=')
            .ok_or("provide a trusted model checksum as NAME=SHA256")?,
    };
    if name.is_empty()
        || name.len() > 32
        || !name.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'_')
        || pin.len() != 64
        || !pin.bytes().all(|v| v.is_ascii_hexdigit())
    {
        return Err("invalid language or checksum".into());
    }
    Ok((name, pin))
}

fn prepare(options: &Source, dest: &Path) -> Result<String> {
    if options.languages.len() > 4 {
        return Err("at most four OCR languages".into());
    }
    let mut names = Vec::new();
    for spec in &options.languages {
        let (name, pin) = model(spec)?;
        if names.contains(&name) {
            return Err("duplicate OCR language".into());
        }
        let filename = format!("{name}.traineddata");
        let bytes = raster::read(&options.tessdata.join(&filename), 64 << 20)?;
        if bytes.is_empty() || !format!("{:x}", Sha256::digest(&bytes)).eq_ignore_ascii_case(pin) {
            return Err(format!("model checksum mismatch: {name}").into());
        }
        // Only expose the bytes actually checked, never a mutable source path.
        std::fs::write(dest.join(filename), bytes)?;
        names.push(name);
    }
    Ok(names.join("+"))
}

struct Worker<'a> {
    stop: Option<&'a std::sync::atomic::AtomicBool>,
    engine: &'a Path,
    models: &'a Path,
    languages: String,
    deadline: tokio::time::Instant,
}

impl Worker<'_> {
    fn check(&self) -> Result<()> {
        super::check_cancelled()?;
        if self
            .stop
            .is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire))
        {
            return Err("translation cancelled".into());
        }
        if tokio::time::Instant::now() >= self.deadline {
            return Err("OCR timed out".into());
        }
        Ok(())
    }
    async fn text(&self, img: &RgbImage) -> Result<String> {
        self.invoke(img, false).await
    }

    async fn invoke(&self, img: &RgbImage, tsv: bool) -> Result<String> {
        self.check()?;
        let mut png = Cursor::new(Vec::new());
        img.write_to(&mut png, ImageFormat::Png)?;
        self.check()?;
        let mut cmd = tokio::process::Command::new(self.engine);
        cmd.env_clear()
            .env("OMP_THREAD_LIMIT", "1")
            .env("LC_ALL", "C")
            .arg("stdin")
            .arg("stdout")
            .arg("--tessdata-dir")
            .arg(self.models)
            .args(["-l", &self.languages, "--psm", if tsv { "11" } else { "6" }]);
        if tsv {
            cmd.args(["-c", "tessedit_create_tsv=1"]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut input = child.stdin.take().ok_or("missing OCR input")?;
        let mut output = child
            .stdout
            .take()
            .ok_or("missing OCR output")?
            .take((MAX_OUTPUT + 1) as u64);
        let mut bytes = Vec::new();
        let write = async move {
            input.write_all(png.get_ref()).await?;
            input.shutdown().await
        };
        let (_, count) = tokio::try_join!(write, output.read_to_end(&mut bytes))?;
        if count > MAX_OUTPUT {
            return Err("OCR result too large".into());
        }
        if !child.wait().await?.success() {
            return Err("OCR worker failed".into());
        }
        Ok(String::from_utf8(bytes)?)
    }

    async fn recognize(&self, img: &RgbImage, grid: Option<(u32, u32)>) -> Result<String> {
        let Some((rows, cols)) = grid else {
            return self.text(img).await;
        };
        let (w, h) = img.dimensions();
        if w < cols || h < rows {
            return Err("grid exceeds image".into());
        }
        let mut result = String::new();
        for r in 0..rows {
            for c in 0..cols {
                let (x, y) = (w * c / cols, h * r / rows);
                let cell = image::imageops::crop_imm(
                    img,
                    x,
                    y,
                    w * (c + 1) / cols - x,
                    h * (r + 1) / rows - y,
                )
                .to_image();
                let text = self.text(&cell).await?;
                if c > 0 {
                    result.push('\t')
                }
                result.push_str(&safe_cell(&text));
                if result.len() >= MAX_OUTPUT {
                    return Err("table too large".into());
                }
            }
            result.push('\n');
        }
        Ok(result)
    }
}

fn safe_cell(text: &str) -> String {
    let cleaned = text.replace(|c: char| c.is_control() || c == '\u{feff}', " ");
    let mut value = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if value.starts_with(['"', '=', '+', '-', '@', '＝', '＋', '－', '＠']) {
        value.insert(0, '\'');
    }
    value
}

fn prepare_source(options: &mut Source) -> Result<(tempfile::TempDir, String)> {
    if options.languages.is_empty() {
        options.languages = vec!["chi_sim".into(), "eng".into()];
    }
    let models = tempfile::Builder::new()
        .prefix("ltk-ocr-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    options.engine = options.engine.canonicalize()?;
    let languages = prepare(options, models.path())?;
    Ok((models, languages))
}

pub(crate) async fn tsv(
    source: &mut Source,
    img: &RgbImage,
    deadline: tokio::time::Instant,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<String> {
    let (models, languages) = prepare_source(source)?;
    Worker {
        stop: Some(stop),
        engine: &source.engine,
        models: models.path(),
        languages,
        deadline,
    }
    .invoke(img, true)
    .await
}

pub(crate) fn run(mut options: Options) -> Result<()> {
    let (runtime, cancelled) = super::interruptible_runtime()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(options.timeout);
    let img = raster::crop(raster::load(&options.input)?, options.crop)?;
    let (models, languages) = prepare_source(&mut options.source)?;
    let worker = Worker {
        stop: None,
        engine: &options.source.engine,
        models: models.path(),
        languages,
        deadline,
    };
    worker.check()?;
    let result = runtime.block_on(async {
        tokio::select! {
            biased;
            _=cancelled=>Err("OCR cancelled".into()),
            _=tokio::time::sleep_until(deadline)=>Err("OCR timed out".into()),
            result=worker.recognize(&img,options.grid)=>result,
        }
    })?;
    worker.check()?;
    raster::publish(
        &options.output,
        || worker.check(),
        |file| {
            file.write_all(result.as_bytes())?;
            Ok(())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_models_only() {
        assert!(model("eng").is_ok());
        assert!(model("chi_sim").is_ok());
        assert!(model(&format!("jpn={ENG}")).is_ok());
        for name in ["../eng", "eng+chi_sim", "-l", "abc/def", ""] {
            assert!(model(&format!("{name}={ENG}")).is_err());
        }
        assert!(model("eng=abc").is_err());
    }

    #[test]
    fn bounded_grid_and_safe_tsv() {
        assert_eq!(parse_grid("8x8"), Ok((8, 8)));
        for bad in ["9x8", "0x1", "-1x4", "1x4294967295", "1x2x3"] {
            assert!(parse_grid(bad).is_err());
        }
        assert_eq!(safe_cell(" \t\u{feff}=1+2\n"), "'=1+2");
        for attack in ["\"=1+2\"", "＠x", "\0＋SUM", "\u{feff}\"abc"] {
            assert!(safe_cell(attack).starts_with('\''));
        }
        assert_eq!(safe_cell("A\tB\nC"), "A B C");
    }

    #[test]
    fn verify_before_copy() -> Result<()> {
        let src = tempfile::tempdir()?;
        let dst = tempfile::tempdir()?;
        let mut options = Source {
            engine: PathBuf::new(),
            tessdata: src.path().to_owned(),
            languages: vec!["eng".into()],
        };
        let file = "eng.traineddata";
        std::fs::write(src.path().join(file), b"test")?;
        assert!(prepare(&options, dst.path()).is_err());
        assert!(!dst.path().join(file).exists());
        options.languages = vec![format!("eng={:x}", Sha256::digest(b"test"))];
        assert_eq!(prepare(&options, dst.path())?, "eng");
        std::fs::write(src.path().join(file), b"different")?;
        assert_eq!(std::fs::read(dst.path().join(file))?, b"test");
        Ok(())
    }
}
