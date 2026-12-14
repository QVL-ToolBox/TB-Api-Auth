use crate::config::oauth::form_action_source;
use axum::http::header;
use axum::response::{Html, IntoResponse, Response};

pub struct ConfirmationPage<'a> {
    pub client_name: &'a str,
    pub account_email: &'a str,
    pub form_action: &'a str,
    pub request_id: &'a str,
    pub redirect_uri: &'a str,
}

impl ConfirmationPage<'_> {
    fn content_security_policy(&self) -> String {
        format!(
            "default-src 'none'; form-action 'self' {}; frame-ancestors 'none'; base-uri 'none'",
            form_action_source(self.redirect_uri)
        )
    }

    fn render(&self) -> String {
        let client_name = escape_html(self.client_name);
        let account_email = escape_html(self.account_email);
        let form_action = escape_html(self.form_action);
        let request_id = escape_html(self.request_id);
        format!(
            r#"<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Autoriser {client_name}</title>
</head>
<body>
<h1>Autoriser {client_name}</h1>
<p>L'application {client_name} demande l'accès au compte {account_email}.</p>
<p>Si ce n'est pas votre compte ou si vous n'avez pas lancé cette connexion, refusez.</p>
<form method="post" action="{form_action}">
<input type="hidden" name="request_id" value="{request_id}">
<button type="submit" name="decision" value="allow">Autoriser</button>
<button type="submit" name="decision" value="deny">Refuser</button>
</form>
</body>
</html>
"#
        )
    }
}

impl IntoResponse for ConfirmationPage<'_> {
    fn into_response(self) -> Response {
        let headers = [
            (header::X_FRAME_OPTIONS, "DENY".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                self.content_security_policy(),
            ),
        ];
        (headers, Html(self.render())).into_response()
    }
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}
