#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
//! REQ-AUD-003, 008

use super::Head;
use serde_json::json;

#[test]
fn a_changed_record_breaks_the_chain() {
    let mut head = Head::default();
    let mut texts = vec![];
    for number in 0..4 {
        let (text, next) = head.append(json!({"z": number, "a": "\u{2028}\u{1}\"é"})).unwrap();
        assert_eq!(head.follow(&text), Some(next));
        texts.push(text);
        head = next;
    }
    let first = &texts[0];
    assert!(first.starts_with(r#"{"a":"#));
    assert!(first.contains(&format!(r#""prev_sha512":"{}","record_index":1"#, "0".repeat(128))));

    let walk = |texts: &[String]| texts.iter().try_fold(Head::default(), |head, text| head.follow(text));
    assert_eq!(walk(&texts), Some(head));
    let changed = |change: &dyn Fn(&mut Vec<String>)| {
        let mut texts = texts.clone();
        change(&mut texts);
        walk(&texts)
    };
    assert!(changed(&|texts| texts[1] = texts[1].replace(r#""z":1"#, r#""z":7"#)).is_none());
    assert!(changed(&|texts| drop(texts.remove(1))).is_none());
    assert!(changed(&|texts| texts.swap(1, 2)).is_none());
    assert!(changed(&|texts| texts.insert(2, texts[1].clone())).is_none());
    assert!(changed(&|texts| drop(texts.remove(0))).is_none());
    // Nothing inside a chain shows that its end is missing. The head that a caller saved shows it.
    assert_ne!(changed(&|texts| drop(texts.pop())), Some(head));
}
