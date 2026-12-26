//! Verify cancellation against an isolated, slow worker without installing language packs.
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::PermissionsExt, process::Command, time::Duration};

#[test]
fn cancelled_and_expired_workers_leave_no_result() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let script = root.join("worker");
    fs::write(
        &script,
        "#!/bin/sh\necho $$ > worker.pid\nexec /bin/sleep 8\n",
    )?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
    fs::write(root.join("test.traineddata"), b"fixture")?;
    let lang = format!("test={:x}", Sha256::digest(b"fixture"));
    image::RgbImage::new(64, 64).save(root.join("image.png"))?;
    for signal in [true, false] {
        let child = Command::new(env!("CARGO_BIN_EXE_ltk-image"))
            .current_dir(root)
            .args([
                "ocr",
                "image.png",
                "--lang",
                &lang,
                "--tessdata",
                ".",
                "--engine",
                "./worker",
                "--timeout",
                if signal { "5" } else { "1" },
                "-o",
                "out.txt",
            ])
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let pid_file = root.join("worker.pid");
        if signal {
            for _ in 0..200 {
                if pid_file.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(pid_file.exists());
            assert!(Command::new("/bin/kill")
                .arg("-INT")
                .arg(child.id().to_string())
                .status()?
                .success());
        }
        let result = child.wait_with_output()?;
        assert!(!result.status.success());
        let msg = String::from_utf8_lossy(&result.stderr);
        assert!(
            msg.contains(if signal { "cancelled" } else { "timed out" }),
            "{msg}"
        );
        assert!(!root.join("out.txt").exists());
        let pid = fs::read_to_string(&pid_file)?.trim().parse::<u32>()?;
        let proc = std::path::PathBuf::from(format!("/proc/{pid}/exe"));
        for _ in 0..100 {
            if !proc.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!proc.exists());
        fs::remove_file(pid_file)?;
    }
    Ok(())
}
