//! Notices to the person of this computer, which Agent Coordination shows.

use serde_json::{json, Value};

/// How many characters `notice.post` takes in a title. It refuses a longer one,
/// and then the person hears nothing.
const MAX_TITLE: usize = 120;

/// The parameters of `notice.post` for something the person should look at.
/// `text` names devices, and the name of a rented server can be long. A text that
/// doesn't fit into a title is cut there and stands whole in the body.
pub(crate) fn attention(text: &str, key: String) -> Value {
    let mut params = json!({"title": text, "severity": "attention", "key": key});
    if text.chars().count() > MAX_TITLE {
        let start: String = text.chars().take(MAX_TITLE - 1).collect();
        params["title"] = json!(format!("{}…", start.trim_end()));
        params["body"] = json!(text);
    }
    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_text_is_cut_in_the_title_and_whole_in_the_body() {
        let short = "ü".repeat(MAX_TITLE);
        assert_eq!(
            attention(&short, "k".into()),
            json!({"title": short, "severity": "attention", "key": "k"})
        );
        let long = format!("{} end", "ü".repeat(MAX_TITLE));
        let params = attention(&long, "k".into());
        assert_eq!(params["title"].as_str().unwrap().chars().count(), MAX_TITLE);
        assert!(params["title"].as_str().unwrap().ends_with('…'));
        assert_eq!(params["body"], json!(long));
    }
}
