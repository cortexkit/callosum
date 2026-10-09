//! Lexical filtering for source guards: prose must not stand in for code.

/// Mask comments and literals without moving code offsets or line boundaries.
pub(crate) fn code(source: &str) -> String {
    mask(source, true)
}

/// SQL and logging guards need literal contents, but never comment contents.
pub(crate) fn without_comments(source: &str) -> String {
    mask(source, false)
}

fn mask(source: &str, mask_literals: bool) -> String {
    let bytes = source.as_bytes();
    let mut result = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let comment = bytes[i..].starts_with(b"//") || bytes[i..].starts_with(b"/*");
        if bytes[i..].starts_with(b"//") {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i..].starts_with(b"/*") {
            i += 2;
            let mut depth = 1;
            while i < bytes.len() && depth > 0 {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if bytes[i] == b'r' && raw_string_end(bytes, i).is_some() {
            i = raw_string_end(bytes, i).unwrap();
        } else if bytes[i] == b'"' {
            i = quoted_end(bytes, i, b'"').unwrap_or(bytes.len());
        } else if bytes[i] == b'\''
            && quoted_end(bytes, i, b'\'').is_some_and(|end| {
                // `'a'` and `'\n'` are character literals: one character or one
                // escape between the quotes. A lifetime such as `'a` followed by
                // a later quote has a longer body, so it is left as code.
                let body = &source[i + 1..end - 1];
                body.starts_with('\\') || body.chars().count() == 1
            })
        {
            i = quoted_end(bytes, i, b'\'').unwrap();
        } else {
            i += 1;
            continue;
        }
        if comment || mask_literals {
            for byte in &mut result[start..i] {
                if *byte != b'\n' && *byte != b'\r' {
                    *byte = b' ';
                }
            }
        }
    }
    String::from_utf8(result).expect("masking complete literals preserves UTF-8")
}

fn quoted_end(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
        } else if bytes[i] == quote {
            return Some(i + 1);
        } else {
            i += 1;
        }
    }
    None
}

fn raw_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut quote = start + 1;
    while bytes.get(quote) == Some(&b'#') {
        quote += 1;
    }
    if bytes.get(quote) != Some(&b'"') {
        return None;
    }
    let hashes = quote - start - 1;
    let mut i = quote + 1;
    while i < bytes.len() {
        if bytes[i] == b'"'
            && bytes
                .get(i + 1..i + 1 + hashes)
                .is_some_and(|tail| tail.iter().all(|b| *b == b'#'))
        {
            return Some(i + 1 + hashes);
        }
        i += 1;
    }
    Some(bytes.len())
}

#[test]
fn masks_nested_comments_and_escaped_raw_byte_and_character_literals() {
    let source = "/* outer /* nested */ drop(permit); */\n\
                  // drop(permit);\n\
                  let a = \"escaped \\\" drop(permit);\";\n\
                  let b = br##\"/* drop(permit); */\"##;\n\
                  let c = '\"'; let life: &'a str;\n\
                  drop(permit);";
    let filtered = code(source);
    assert_eq!(filtered.len(), source.len());
    assert_eq!(filtered.matches('\n').count(), source.matches('\n').count());
    assert_eq!(filtered.matches("drop(permit);").count(), 1);
    assert!(filtered.contains("&'a str"));
    let comments_only = without_comments(source);
    assert_eq!(comments_only.matches("drop(permit);").count(), 3);
}
