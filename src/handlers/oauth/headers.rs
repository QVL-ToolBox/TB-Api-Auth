use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;

pub async fn with_authorize_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    forbid_storage(headers);
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

pub async fn with_token_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    forbid_storage(headers);
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn forbid_storage(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}
