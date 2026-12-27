//! Loopback only. These tests require no real key, model or remote service.
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn command(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ltk-image"));
    cmd.current_dir(dir)
        .args(["translate", "text", "-o", "out"]);
    cmd
}
fn fixture() -> Result<tempfile::TempDir> {
    let d = tempfile::tempdir()?;
    fs::write(d.path().join("text"), "LocalTerm Hello")?;
    fs::write(d.path().join("glossary"), "LocalTerm\t本地术语")?;
    fs::write(d.path().join("key"), "test-key-42")?;
    fs::set_permissions(d.path().join("key"), fs::Permissions::from_mode(0o600))?;
    Ok(d)
}

fn server(reply: &'static str) -> Result<(String, thread::JoinHandle<Result<String>>)> {
    let s = TcpListener::bind("127.0.0.1:0")?;
    s.set_nonblocking(true)?;
    let url = format!("http://{}/translate", s.local_addr()?);
    let handle = thread::spawn(move || {
        for _ in 0..300 {
            if let Ok((mut stream, _)) = s.accept() {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                let mut reader = BufReader::new(&stream);
                let mut length = 0;
                let mut header = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(n) = line.to_lowercase().strip_prefix("content-length: ") {
                        length = n.trim().parse::<usize>()?;
                    }
                    header.push_str(&line);
                }
                assert!(header.starts_with("POST /translate HTTP/"));
                assert!(!header.contains("test-key-42"));
                let mut body = vec![0; length];
                reader.read_exact(&mut body)?;
                stream.write_all(reply.as_bytes())?;
                return Ok(String::from_utf8(body)?);
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err("no request received".into())
    });
    Ok((url, handle))
}

#[test]
fn require_consent_and_secure_endpoint_before_connect() -> Result<()> {
    let d = fixture()?;
    let s = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/translate", s.local_addr()?);
    let output = command(d.path()).args(["--endpoint", &url]).output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-network"));
    for invalid in [
        "http://example.net",
        "https://user:dummy@example.org",
        "https://example.org/?key=dummy",
    ] {
        let result = command(d.path())
            .args(["--endpoint", invalid, "--allow-network"])
            .output()?;
        assert!(!result.status.success());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("dummy"));
    }
    symlink("key", d.path().join("link"))?;
    fs::set_permissions(d.path().join("key"), fs::Permissions::from_mode(0o644))?;
    for name in ["key", "link"] {
        assert!(!command(d.path())
            .args(["--endpoint", &url, "--allow-network", "--key-file", name])
            .output()?
            .status
            .success());
    }
    s.set_nonblocking(true)?;
    assert!(s.accept().is_err());
    assert!(!d.path().join("out").exists());
    Ok(())
}

#[test]
fn glossary_stays_local_and_response_is_private() -> Result<()> {
    let d = fixture()?;
    let (url, handle) =
        server("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"translatedText\":\"你好\"}")?;
    let output = command(d.path())
        .args([
            "--allow-network",
            "--endpoint",
            &url,
            "--key-file",
            "key",
            "--glossary",
            "glossary",
        ])
        .output()?;
    let body = handle.join().map_err(|_| "mock failed")??;
    assert_eq!(
        body,
        "q=Hello&source=en&target=zh&format=text&api_key=test-key-42"
    );
    assert!(output.status.success());
    let file = d.path().join("out");
    assert_eq!(fs::read_to_string(&file)?, "本地术语 你好");
    assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("test-key-42"));
    Ok(())
}

#[test]
fn echoed_keys_and_redirects_fail_closed() -> Result<()> {
    for reply in ["HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"translatedText\":\"test-key-42\"}",
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1\r\nConnection: close\r\n\r\n{\"translatedText\":\"wrong\"}"]{
        let d=fixture()?;
        let (url,handle)=server(reply)?;
        let output=command(d.path()).args(["--allow-network","--endpoint",&url,"--key-file","key"]).output()?;
        handle.join().map_err(|_|"mock failed")??;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("test-key-42"));
        assert!(!d.path().join("out").exists());
    }
    Ok(())
}

fn worker(dir: &Path, script: &str) -> Result<Command> {
    let engine = dir.join("engine");
    fs::write(&engine, script)?;
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700))?;
    let mut cmd = command(dir);
    cmd.args(["--local", "./engine", "--packages", "."]);
    Ok(cmd)
}

#[test]
fn api_failure_falls_back_without_leaking_key() -> Result<()> {
    let d = fixture()?;
    let (url, handle) = server("HTTP/1.1 503 Failed\r\nConnection: close\r\n\r\ntest-key-42")?;
    let mut cmd = worker(
        d.path(),
        "#!/bin/sh\ncat > received\nprintf 'local result'\n",
    )?;
    let result = cmd
        .args(["--allow-network", "--endpoint", &url, "--key-file", "key"])
        .output()?;
    handle.join().map_err(|_| "mock failed")??;
    assert!(result.status.success());
    assert_eq!(
        fs::read_to_string(d.path().join("received"))?,
        "LocalTerm Hello"
    );
    assert_eq!(fs::read_to_string(d.path().join("out"))?, "local result");
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        "translation backend: local-fallback\n"
    );
    Ok(())
}

#[test]
fn stopped_translation_never_publishes() -> Result<()> {
    for cancel in [true, false] {
        let d = fixture()?;
        let child = worker(d.path(), "#!/bin/sh\necho $$ > pid\nexec /bin/sleep 8\n")?
            .args(["--timeout", if cancel { "6" } else { "1" }])
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = d.path().join("pid");
        for _ in 0..200 {
            if pid.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        if cancel {
            assert!(Command::new("/bin/kill")
                .arg("-INT")
                .arg(child.id().to_string())
                .status()?
                .success())
        }
        let response = child.wait_with_output()?;
        assert!(!response.status.success());
        assert!(
            String::from_utf8_lossy(&response.stderr).contains(if cancel {
                "cancelled"
            } else {
                "timed out"
            })
        );
        assert!(!d.path().join("out").exists());
        let worker_id = fs::read_to_string(pid)?.trim().parse::<u32>()?;
        let exe = std::path::PathBuf::from(format!("/proc/{worker_id}/exe"));
        for _ in 0..50 {
            if !exe.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!exe.exists());
    }
    Ok(())
}

#[test]
fn image_pipeline_translates_ocr_lines_and_publishes_private_png() -> Result<()> {
    let d = fixture()?;
    image::RgbImage::from_pixel(160, 50, image::Rgb([250, 250, 250]))
        .save(d.path().join("screen.png"))?;
    let model = b"ocr-model-fixture";
    fs::write(d.path().join("eng.traineddata"), model)?;
    let lang = format!("eng={:x}", Sha256::digest(model));

    let ocr = d.path().join("ocr");
    fs::write(
        &ocr,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > ocr.args\ncat >/dev/null\nprintf 'level\\tpage_num\\tblock_num\\tpar_num\\tline_num\\tword_num\\tleft\\ttop\\twidth\\theight\\tconf\\ttext\\n'\nprintf '4\\t1\\t1\\t1\\t1\\t0\\t5\\t5\\t110\\t30\\t-1\\t\\n'\nprintf '5\\t1\\t1\\t1\\t1\\t1\\t5\\t5\\t50\\t30\\t96\\tOpen\\n'\nprintf '5\\t1\\t1\\t1\\t1\\t2\\t58\\t5\\t55\\t30\\t95\\twindow\\n'\n",
    )?;
    fs::set_permissions(&ocr, fs::Permissions::from_mode(0o700))?;
    let engine = d.path().join("argos");
    fs::write(&engine, "#!/bin/sh\ncat > received\nprintf '打开窗口\\n'\n")?;
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700))?;

    let result = Command::new(env!("CARGO_BIN_EXE_ltk-image"))
        .current_dir(d.path())
        .args([
            "translate",
            "screen.png",
            "--image",
            "--lang",
            &lang,
            "--engine",
            "./ocr",
            "--tessdata",
            ".",
            "--local",
            "./argos",
            "--packages",
            ".",
            "-o",
            "out.png",
        ])
        .output()?;
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        "translation backend: local\n"
    );
    assert_eq!(
        fs::read_to_string(d.path().join("received"))?,
        "Open window"
    );
    let ocr_args = fs::read_to_string(d.path().join("ocr.args"))?;
    assert!(ocr_args.contains("tessedit_create_tsv=1"));
    assert!(ocr_args.lines().any(|arg| arg == "11"));
    let out_path = d.path().join("out.png");
    assert_eq!(out_path.metadata()?.permissions().mode() & 0o777, 0o600);
    let rendered = image::open(&out_path)?.to_rgb8();
    assert_eq!(rendered.dimensions(), (160, 50));
    assert_eq!(rendered.get_pixel(0, 0).0, [250, 250, 250]);
    let dark = rendered
        .enumerate_pixels()
        .filter(|(x, y, pixel)| (5..115).contains(x) && (5..35).contains(y) && pixel.0[0] < 200)
        .count();
    assert!(
        dark > 20,
        "translated text was not rendered: {dark} dark pixels"
    );
    Ok(())
}
