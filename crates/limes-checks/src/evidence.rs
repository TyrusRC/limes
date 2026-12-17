//! Evidence is stored with the finding and shown to people, so it is bounded: short strings, short lists, shallow
//! nesting. Facts come from the internet and are attacker-influenced.

use serde_json::{Map, Value};

const MAX_STRING_CHARS: usize = 200;
const MAX_ITEMS: usize = 10;
const MAX_DEPTH: usize = 3;

pub(crate) fn capped(value: &Value) -> Value {
    cap(value, 0)
}

fn cap(value: &Value, depth: usize) -> Value {
    match value {
        Value::String(text) => Value::String(text.chars().take(MAX_STRING_CHARS).collect()),
        Value::Array(items) if depth < MAX_DEPTH => Value::Array(
            items
                .iter()
                .take(MAX_ITEMS)
                .map(|item| cap(item, depth + 1))
                .collect(),
        ),
        Value::Object(fields) if depth < MAX_DEPTH => {
            let kept: Map<String, Value> = fields
                .iter()
                .take(MAX_ITEMS)
                .map(|(key, item)| {
                    (
                        key.chars().take(MAX_STRING_CHARS).collect(),
                        cap(item, depth + 1),
                    )
                })
                .collect();
            Value::Object(kept)
        }
        Value::Array(_) | Value::Object(_) => Value::Null,
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn long_strings_and_lists_are_cut() {
        let value = json!({ "text": "é".repeat(500), "list": (0..50).collect::<Vec<_>>() });
        let kept = capped(&value);
        assert_eq!(
            kept["text"].as_str().map(|text| text.chars().count()),
            Some(200)
        );
        assert_eq!(kept["list"].as_array().map(Vec::len), Some(10));
    }
}
