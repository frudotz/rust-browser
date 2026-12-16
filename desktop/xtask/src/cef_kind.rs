//! Which kind of CEF went into a bundle. Stock CEF cannot play H.264 or AAC,
//! and lacks our patches, so a signed release refuses it unless told
//! otherwise, and any other release says out loud which one it got.

use std::{fmt, path::Path};

use anyhow::Context;

/// Left in the framework's Resources by scripts/build-cef-codecs.sh.
pub const MARKER: &str = "orbit-cef-build.json";

#[derive(Debug, PartialEq)]
pub enum CefKind {
    Stock,
    Codecs { version: String },
}

impl fmt::Display for CefKind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            CefKind::Stock => write!(f, "stock build, without H.264, AAC or HEVC"),
            CefKind::Codecs { version } => {
                write!(f, "{version}, built with proprietary codecs")
            }
        }
    }
}

/// `framework` can be flat or versioned, `Resources` is at its root in both.
pub fn read(framework: &Path) -> anyhow::Result<CefKind> {
    let marker = framework.join("Resources").join(MARKER);
    if !marker.exists() {
        return Ok(CefKind::Stock);
    }
    let text = std::fs::read_to_string(&marker)?;
    let build: serde_json::Value =
        serde_json::from_str(&text).with_context(|| marker.display().to_string())?;
    let version = build["cef_version"].as_str().unwrap_or("unknown version");
    anyhow::ensure!(
        build["proprietary_codecs"] == true,
        "{} does not say proprietary_codecs",
        marker.display()
    );
    Ok(CefKind::Codecs {
        version: version.to_string(),
    })
}

/// Passed to `release` to sign stock CEF anyway, for trying a signed build
/// without the codec build at hand. Never for one that goes out.
pub const ALLOW_STOCK_FLAG: &str = "--allow-stock-cef";

/// Whether a release may go out with `kind`. A signed one is what people get,
/// so stock CEF there is an error unless `allow_stock`; `CEF_PATH` falls back
/// to stock CEF without a word, which would otherwise ship it by accident.
/// An ad-hoc one only gets the warning returned.
pub fn check_release(
    kind: &CefKind,
    signed: bool,
    allow_stock: bool,
) -> anyhow::Result<Option<String>> {
    if *kind != CefKind::Stock {
        return Ok(None);
    }
    let what = "this release has stock CEF: no H.264, AAC or HEVC, and none of the \
                patches in docs/codecs.md. Build CEF with scripts/build-cef-codecs.sh \
                and point CEF_PATH at it";
    anyhow::ensure!(
        !signed || allow_stock,
        "{what}, or pass {ALLOW_STOCK_FLAG} for a signed build that must not go out"
    );
    Ok(Some(format!("warning: {what}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_framework_without_the_marker_is_stock() {
        let dir = crate::test_dir("cef_kind_stock");
        assert_eq!(read(&dir).unwrap(), CefKind::Stock);
    }

    #[test]
    fn the_marker_names_the_codec_build() {
        let dir = crate::test_dir("cef_kind_codecs");
        fs::create_dir_all(dir.join("Resources")).unwrap();
        fs::write(
            dir.join("Resources").join(MARKER),
            r#"{"cef_version": "156.0.15", "proprietary_codecs": true}"#,
        )
        .unwrap();
        let kind = read(&dir).unwrap();
        assert_eq!(
            kind,
            CefKind::Codecs {
                version: "156.0.15".into()
            }
        );
        assert!(kind.to_string().contains("proprietary codecs"));
    }

    #[test]
    fn a_signed_release_refuses_stock_cef_unless_told() {
        assert!(check_release(&CefKind::Stock, true, false).is_err());
        let message = check_release(&CefKind::Stock, true, false)
            .unwrap_err()
            .to_string();
        assert!(message.contains(ALLOW_STOCK_FLAG), "{message}");
        assert!(check_release(&CefKind::Stock, true, true)
            .unwrap()
            .is_some());
    }

    #[test]
    fn an_ad_hoc_release_only_warns_about_stock_cef() {
        let warning = check_release(&CefKind::Stock, false, false).unwrap();
        assert!(warning.is_some_and(|warning| warning.contains("stock CEF")));
    }

    #[test]
    fn the_codec_build_passes_quietly() {
        let codecs = CefKind::Codecs {
            version: "156.0.15".into(),
        };
        for (signed, allow) in [(true, false), (true, true), (false, false)] {
            assert_eq!(check_release(&codecs, signed, allow).unwrap(), None);
        }
    }

    #[test]
    fn a_marker_that_does_not_say_codecs_is_an_error() {
        let dir = crate::test_dir("cef_kind_broken");
        fs::create_dir_all(dir.join("Resources")).unwrap();
        fs::write(dir.join("Resources").join(MARKER), "{}").unwrap();
        assert!(read(&dir).is_err());
    }
}
