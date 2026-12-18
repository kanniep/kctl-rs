//! JSON-Schema strict-mode normalization and stable prompt-cache keys.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use serde_json::{Value, json};

use crate::types::Message;

/// Normalize a tool parameter schema for OpenAI strict constrained decoding:
/// every object sets additionalProperties=false and lists all properties in
/// required; previously-optional properties become nullable (type [T, "null"])
/// so the model can still omit them semantically.
///
/// Recurses through properties, items, $defs/definitions, and anyOf/oneOf/allOf
/// combinators. Non-object schemas pass through unchanged.
pub fn strictify(schema: &Value) -> Value {
    let mut out = schema.clone();
    strictify_in_place(&mut out);
    out
}

fn strictify_in_place(v: &mut Value) {
    let Some(obj) = v.as_object_mut() else {
        return;
    };
    let is_object =
        obj.get("type").and_then(Value::as_str) == Some("object") || obj.contains_key("properties");
    if is_object {
        obj.insert("additionalProperties".into(), json!(false));
        let required: Vec<String> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
            let keys: Vec<String> = props.keys().cloned().collect();
            for key in &keys {
                if let Some(prop) = props.get_mut(key) {
                    if !required.contains(key) {
                        make_nullable(prop);
                    }
                    strictify_in_place(prop);
                }
            }
            obj.insert("required".into(), json!(keys));
        } else {
            obj.insert("properties".into(), json!({}));
            obj.insert("required".into(), json!([]));
        }
    }
    for combinator in ["anyOf", "oneOf", "allOf"] {
        if let Some(arr) = obj.get_mut(combinator).and_then(Value::as_array_mut) {
            for sub in arr {
                strictify_in_place(sub);
            }
        }
    }
    if let Some(items) = obj.get_mut("items") {
        strictify_in_place(items);
    }
    for defs in ["$defs", "definitions"] {
        if let Some(map) = obj.get_mut(defs).and_then(Value::as_object_mut) {
            for sub in map.values_mut() {
                strictify_in_place(sub);
            }
        }
    }
}

fn make_nullable(v: &mut Value) {
    let Some(obj) = v.as_object_mut() else {
        return;
    };
    match obj.get("type") {
        Some(Value::String(t)) if t != "null" => {
            let t = t.clone();
            obj.insert("type".into(), json!([t, "null"]));
        }
        Some(Value::Array(types)) => {
            let mut types = types.clone();
            if !types.iter().any(|t| t.as_str() == Some("null")) {
                types.push(json!("null"));
            }
            obj.insert("type".into(), Value::Array(types));
        }
        _ => {
            if let Some(arr) = obj.get_mut("enum").and_then(Value::as_array_mut)
                && !arr.iter().any(|t| t.is_null())
            {
                arr.push(Value::Null);
            }
        }
    }
}

/// Stable cache-affinity key for the OpenAI Responses prompt_cache_key routing
/// hint: a deterministic hash of the model plus the system prompt prefix, so
/// every turn of a conversation routes to the same cache-warmed backend
/// without leaking conversation content into the key.
pub fn cache_key(model: &str, messages: &[Message]) -> String {
    let mut hasher = DefaultHasher::new();
    model.hash(&mut hasher);
    for m in messages {
        if m.role == crate::types::Role::System {
            m.content.hash(&mut hasher);
        }
    }
    format!("kctl-{:016x}", hasher.finish())
}
