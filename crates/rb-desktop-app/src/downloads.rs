use crate::Result;
use rb_core::crypto::sha256_hex;
use rb_desktop::shell::{DownloadNotice, Locale};
use rb_storage::downloads::{SavedDownload, save_quarantined_download};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

/// Never hand untrusted files to an OS application. Open is a bounded plain-text preview.
#[derive(Default)]
pub struct DownloadManager(Vec<SavedDownload>);

impl DownloadManager {
    pub fn save(
        &mut self,
        dir: &Path,
        filename: &str,
        source: &str,
        body: impl Read,
    ) -> Result<()> {
        fs::create_dir_all(dir)?;
        self.0.push(save_quarantined_download(
            dir,
            filename,
            source,
            body,
            64 * 1024 * 1024,
        )?);
        Ok(())
    }
    pub fn notices(&self) -> impl Iterator<Item = DownloadNotice> + '_ {
        self.0
            .iter()
            .map(|d| DownloadNotice::from_saved(d, Locale::En))
    }
    pub fn reveal(&self, index: usize) -> Result<PathBuf> {
        let item = self.0.get(index).ok_or("Unknown download")?;
        if !item.path.symlink_metadata()?.is_file() || item.path.canonicalize()? != item.path {
            return Err("Download path changed".into());
        }
        Ok(item.path.clone())
    }
    pub fn open(&self, index: usize) -> Result<String> {
        let path = self.reveal(index)?;
        let item = &self.0[index];
        let mut data = Vec::new();
        fs::File::open(path)?.take(65537).read_to_end(&mut data)?;
        if data.len() > 65536 || sha256_hex(&data) != item.sha256_hex {
            return Err("Preview unavailable for changed or large files".into());
        }
        Ok(std::str::from_utf8(&data)?.escape_default().to_string())
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
}
