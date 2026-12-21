use axum::{
    body::Body,
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        StatusCode, Uri,
    },
    response::{IntoResponse, Response},
};
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "frontend/dist"]
struct Asset;

fn mime_for(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "json" => "application/json; charset=utf-8",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn response_for_asset(path: &str) -> Option<Response> {
    let file = Asset::get(path)?;
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Some(
        (
            StatusCode::OK,
            [(CONTENT_TYPE, mime_for(path)), (CACHE_CONTROL, cache)],
            Body::from(file.data.into_owned()),
        )
            .into_response(),
    )
}

pub async fn serve_index() -> Response {
    response_for_asset("index.html").unwrap_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Frontend non compilé (index.html manquant)",
        )
            .into_response()
    })
}

pub async fn serve_spa(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path == "api" || path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            [(CONTENT_TYPE, "application/json; charset=utf-8")],
            Body::from(r#"{"error":"Endpoint API introuvable"}"#),
        )
            .into_response();
    }

    if !path.is_empty() {
        if let Some(resp) = response_for_asset(path) {
            return resp;
        }
    }

    serve_index().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_expected_mime_types() {
        assert_eq!(mime_for("index.html"), "text/html; charset=utf-8");
        assert_eq!(
            mime_for("assets/index-abc.js"),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(mime_for("assets/style.css"), "text/css; charset=utf-8");
        assert_eq!(mime_for("favicon.svg"), "image/svg+xml");
    }
}
