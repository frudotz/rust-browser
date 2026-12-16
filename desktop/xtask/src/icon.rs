//! The app icon. An .icns is generated from the first of the app's own icons
//! (`app/assets/app-icons/mono.svg`, the one `app_icon.rs` calls the default)
//! with macOS's own tools, so no binary has to live in the repository.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::Context;

use crate::EXECUTABLE;

/// The sizes `iconutil` expects, as (points, scale).
const SIZES: &[(u32, u32)] = &[
    (16, 1),
    (16, 2),
    (32, 1),
    (32, 2),
    (128, 1),
    (128, 2),
    (256, 1),
    (256, 2),
    (512, 1),
    (512, 2),
];

fn iconset_files() -> impl Iterator<Item = (String, u32)> {
    SIZES.iter().map(|&(points, scale)| {
        let suffix = if scale == 1 { "" } else { "@2x" };
        (
            format!("icon_{points}x{points}{suffix}.png"),
            points * scale,
        )
    })
}

fn run(command: &mut Command) -> anyhow::Result<()> {
    let output = command
        .output()
        .with_context(|| format!("could not run {:?}", command.get_program()))?;
    anyhow::ensure!(
        output.status.success(),
        "{:?} failed: {}",
        command.get_program(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Returns the directory to hand cef-rs as resources: it wants the icon at
/// `mac/<executable>.icns` there, and sets `CFBundleIconFile` when it is.
pub fn build(target: &Path) -> anyhow::Result<PathBuf> {
    let svg = Path::new(env!("CARGO_MANIFEST_DIR")).join("../app/assets/app-icons/mono.svg");
    let work = target.join("icon");
    let _ = fs::remove_dir_all(&work);
    let iconset = work.join("Orbit.iconset");
    fs::create_dir_all(&iconset)?;
    let resources = work.join("resources");
    fs::create_dir_all(resources.join("mac"))?;

    let master = work.join("master.png");
    run(Command::new("sips")
        .args(["-s", "format", "png", "-z", "1024", "1024"])
        .arg(&svg)
        .arg("--out")
        .arg(&master))?;
    for (file, pixels) in iconset_files() {
        run(Command::new("sips")
            .args(["-z", &pixels.to_string(), &pixels.to_string()])
            .arg(&master)
            .arg("--out")
            .arg(iconset.join(file)))?;
    }
    run(Command::new("iconutil")
        .args(["-c", "icns"])
        .arg(&iconset)
        .arg("-o")
        .arg(resources.join(format!("mac/{EXECUTABLE}.icns"))))?;
    Ok(resources)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_iconset_has_the_names_iconutil_wants() {
        let files: Vec<(String, u32)> = iconset_files().collect();
        assert_eq!(files.len(), 10);
        assert!(files.contains(&("icon_16x16.png".to_string(), 16)));
        assert!(files.contains(&("icon_16x16@2x.png".to_string(), 32)));
        assert!(files.contains(&("icon_512x512@2x.png".to_string(), 1024)));
    }
}
