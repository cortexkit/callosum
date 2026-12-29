use serde_json::Value;

/// Why a call to another local module has no response body.
#[derive(Debug)]
pub struct LocalManagementCallError {
    pub code: Option<String>,
    pub message: String,
    /// What the module sent along with its code.
    pub detail: Option<Value>,
}

impl LocalManagementCallError {
    pub(super) fn untyped(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
            detail: None,
        }
    }
}

impl From<subc_client_rs::CallError> for LocalManagementCallError {
    fn from(error: subc_client_rs::CallError) -> Self {
        Self {
            code: error.code().map(str::to_owned),
            message: error.to_string(),
            detail: match error {
                subc_client_rs::CallError::Module(body) => body.detail,
                _ => None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_call_error_preserves_terminal_code_without_parsing_message() {
        let mut body = subc_protocol::ErrorBody::new("scope_ended", "epoch is no longer live");
        body.detail = Some(serde_json::json!({"epoch": 3}));
        let error = subc_client_rs::CallError::Module(body);
        let display = error.to_string();
        let classified = LocalManagementCallError::from(error);
        assert_eq!(classified.code.as_deref(), Some("scope_ended"));
        assert_eq!(classified.message, display);
        assert_eq!(classified.detail, Some(serde_json::json!({"epoch": 3})));
    }
}
