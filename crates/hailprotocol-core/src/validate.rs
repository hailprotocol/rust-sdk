//! Small helpers for checking JSON values with the same verdicts as the JSON
//! Schemas of the specification. Used by [`crate::schema`].

use std::fmt;

use serde_json::{Map, Value};

/// A value that does not match a schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    /// JSON pointer of the offending value.
    pub path: String,
    /// What was wrong.
    pub reason: String,
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        write!(f, "{path}: {}", self.reason)
    }
}

impl std::error::Error for Invalid {}

/// Result of a check.
pub type Check = Result<(), Invalid>;

/// Builds an [`Invalid`].
pub fn fail(path: &str, reason: impl Into<String>) -> Check {
    Err(Invalid {
        path: path.to_owned(),
        reason: reason.into(),
    })
}

/// Path of a member.
pub fn at(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}

/// Path of an array item.
pub fn idx(path: &str, i: usize) -> String {
    format!("{path}/{i}")
}

/// The value as an object.
pub fn object<'a>(v: &'a Value, path: &str) -> Result<&'a Map<String, Value>, Invalid> {
    v.as_object().ok_or_else(|| Invalid {
        path: path.to_owned(),
        reason: "must be an object".into(),
    })
}

/// The value as an array with a length range.
pub fn array<'a>(
    v: &'a Value,
    path: &str,
    min: usize,
    max: usize,
) -> Result<&'a Vec<Value>, Invalid> {
    let list = v.as_array().ok_or_else(|| Invalid {
        path: path.to_owned(),
        reason: "must be an array".into(),
    })?;
    if list.len() < min || list.len() > max {
        return Err(Invalid {
            path: path.to_owned(),
            reason: format!("must have {min} to {max} items"),
        });
    }
    Ok(list)
}

/// No two items are equal.
pub fn unique(list: &[Value], path: &str) -> Check {
    for (i, item) in list.iter().enumerate() {
        if list[..i].contains(item) {
            return fail(&idx(path, i), "repeats an earlier item");
        }
    }
    Ok(())
}

/// The listed members are present.
pub fn required(map: &Map<String, Value>, path: &str, keys: &[&str]) -> Check {
    for key in keys {
        if !map.contains_key(*key) {
            return fail(path, format!("missing {key}"));
        }
    }
    Ok(())
}

/// No members other than the listed ones.
pub fn only(map: &Map<String, Value>, path: &str, keys: &[&str]) -> Check {
    for key in map.keys() {
        if !keys.contains(&key.as_str()) {
            return fail(&at(path, key), "is not allowed here");
        }
    }
    Ok(())
}

/// A string, with a length range in code points.
pub fn string<'a>(v: &'a Value, path: &str, min: usize, max: usize) -> Result<&'a str, Invalid> {
    let s = v.as_str().ok_or_else(|| Invalid {
        path: path.to_owned(),
        reason: "must be a string".into(),
    })?;
    let n = s.chars().count();
    if n < min || n > max {
        return Err(Invalid {
            path: path.to_owned(),
            reason: format!("must have {min} to {max} characters"),
        });
    }
    Ok(s)
}

/// A string that passes `ok`.
pub fn string_with(v: &Value, path: &str, what: &str, ok: impl Fn(&str) -> bool) -> Check {
    match v.as_str() {
        Some(s) if ok(s) => Ok(()),
        Some(_) => fail(path, format!("must be {what}")),
        None => fail(path, "must be a string"),
    }
}

/// One of the listed strings.
pub fn one_of(v: &Value, path: &str, allowed: &[&str]) -> Check {
    match v.as_str() {
        Some(s) if allowed.contains(&s) => Ok(()),
        _ => fail(path, format!("must be one of {}", allowed.join(", "))),
    }
}

/// An integer (JSON Schema meaning: any number with no fraction) in a range.
pub fn integer(v: &Value, path: &str, min: i128, max: i128) -> Result<i128, Invalid> {
    let n = if let Some(i) = v.as_i64() {
        Some(i128::from(i))
    } else if let Some(u) = v.as_u64() {
        Some(i128::from(u))
    } else {
        v.as_f64()
            .filter(|f| f.fract() == 0.0 && f.abs() < 1e30)
            .map(|f| f as i128)
    };
    match n {
        Some(n) if n >= min && n <= max => Ok(n),
        Some(_) => Err(Invalid {
            path: path.to_owned(),
            reason: format!("must be between {min} and {max}"),
        }),
        None => Err(Invalid {
            path: path.to_owned(),
            reason: "must be an integer".into(),
        }),
    }
}

/// A number in a range.
pub fn number(v: &Value, path: &str, min: f64, max: f64) -> Check {
    match v.as_f64() {
        Some(n) if n >= min && n <= max => Ok(()),
        Some(_) => fail(path, format!("must be between {min} and {max}")),
        None => fail(path, "must be a number"),
    }
}

/// A boolean.
pub fn boolean(v: &Value, path: &str) -> Check {
    if v.is_boolean() {
        Ok(())
    } else {
        fail(path, "must be a boolean")
    }
}

/// Runs `check` on the member if it is present.
pub fn opt(
    map: &Map<String, Value>,
    path: &str,
    key: &str,
    check: impl FnOnce(&Value, &str) -> Check,
) -> Check {
    match map.get(key) {
        Some(v) => check(v, &at(path, key)),
        None => Ok(()),
    }
}
