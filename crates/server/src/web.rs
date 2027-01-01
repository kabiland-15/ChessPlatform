//! The reference web board, served from the same process. It is only static files and calls nothing but `/api/v1`.
//!
//! The files live in `web-client/` at the root of the workspace. A release build embeds them in the binary, so the
//! server is one file. A debug build reads them from disk, so an edit shows up on reload.

use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web-client"]
struct Assets;

/// The board's page, for working out which inline scripts it may run.
pub fn index_html() -> String {
    Assets::get("index.html")
        .map(|file| String::from_utf8_lossy(&file.data).into_owned())
        .unwrap_or_default()
}

/// The file at `path` (no leading slash), or `None`. Never cached: the board is a few small files, and a stale script
/// after an upgrade is worse than a few extra requests.
pub fn serve(path: &str) -> Option<Response> {
    if path.is_empty() {
        return None;
    }
    let file = Assets::get(path)?;
    Some(
        (
            [
                (CONTENT_TYPE, file.metadata.mimetype().to_string()),
                (CACHE_CONTROL, "no-store".to_string()),
            ],
            file.data.into_owned(),
        )
            .into_response(),
    )
}
