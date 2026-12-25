#![allow(clippy::unwrap_used)]

use super::{nonce, parameters};

#[test]
fn query_parameters_have_one_reading() {
    let names = ["iss", "jti"];
    let read = |query| parameters(Some(query), &names).ok();
    let some = |text: &str| Some(text.to_owned());
    assert_eq!(read("iss=a%20b&jti=%C3%A9"), Some(vec![some("a b"), some("é")]));
    assert_eq!(read("jti=1"), Some(vec![None, some("1")]));
    assert_eq!(read(""), Some(vec![None, None]));
    // A plus sign is itself, because only HTML forms use it for a space.
    assert_eq!(read("iss=a+b"), Some(vec![some("a+b"), None]));
    for bad in ["iss=a&iss=b", "other=1", "iss", "iss=%", "iss=%2", "iss=%zz", "iss=%+1", "iss=%FF"] {
        assert_eq!(read(bad), None, "{bad}");
    }
    assert_eq!(nonce(None).unwrap(), None);
    assert_eq!(nonce(Some(&format!("nonce={}", "ab".repeat(32)))).unwrap(), Some([0xab; 32]));
    for bad in ["nonce=ab".to_owned(), format!("nonce={}", "AB".repeat(32)), "x=1".to_owned()] {
        assert!(nonce(Some(&bad)).is_err(), "{bad}");
    }
}
