//! How the name of a paired device is shown.

/// Filter a stored paired-device name for display: strip invisible or
/// disguising characters, and treat a blank result or a bare fingerprint as
/// no name at all. `devices_read` serves the stored names that its callers
/// filter this way; `computers_read` and `device_names` apply it directly.
pub fn paired_display_name(name: &str, fingerprint: &str) -> Option<String> {
    let name = fed_core::pairing::display_safe(name);
    (!name.trim().is_empty() && name != fingerprint).then_some(name)
}
