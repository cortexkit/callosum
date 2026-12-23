use super::*;

#[test]
fn one_address_gives_the_whole_account_connection() {
    for (address, insecure, control, relay) in [
        (
            "https://account.example",
            false,
            "wss://account.example/v1/ws",
            "wss://account.example",
        ),
        (
            "https://account.example:8443/",
            true,
            "wss://account.example:8443/v1/ws",
            "wss://account.example:8443",
        ),
        (
            "http://127.0.0.1:8787",
            true,
            "ws://127.0.0.1:8787/v1/ws",
            "ws://127.0.0.1:8787",
        ),
    ] {
        let config = RendezvousConfig::for_service(address, insecure).unwrap();
        assert_eq!(config.control_url, control);
        assert_eq!(config.relay_base_url, relay);
        let plain = address.starts_with("http:");
        assert_eq!(config.allow_insecure_relay, plain, "{address}");
        assert_eq!(config.allow_insecure_enrollment, plain, "{address}");
        // The same rules that a computer's settings file must meet.
        assert_eq!(normalize_control_url(&config.control_url).unwrap(), control);
        validate_relay_base_url(&config.relay_base_url, plain).unwrap();
    }
}

#[test]
fn anything_but_a_plain_https_address_is_refused_without_repeating_it() {
    use ServiceAddressError::{Credentials, MoreThanHost, NotAnAddress, NotEncrypted};
    for (address, insecure, expected) in [
        ("http://secret.example", false, NotEncrypted),
        ("wss://secret.example", true, NotAnAddress),
        ("secret.example", true, NotAnAddress),
        ("https://", false, NotAnAddress),
        ("https://secret@account.example", false, Credentials),
        ("https://:secret@account.example", false, Credentials),
        ("https://account.example/secret", false, MoreThanHost),
        ("https://account.example/v1/ws", false, MoreThanHost),
        ("https://account.example?secret", false, MoreThanHost),
        ("https://account.example/#secret", false, MoreThanHost),
    ] {
        let error = RendezvousConfig::for_service(address, insecure).unwrap_err();
        assert_eq!(error, expected, "{address}");
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("secret"), "{text}");
        }
    }
}
