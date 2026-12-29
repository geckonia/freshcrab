use super::*;

/// Parse the `Reviewers` list from a `workflow.config` body
/// (JSON with comments and trailing commas, as the scmsync
/// workflow files carry it). The list is an array of plain
/// logins, or a dict whose keys are plain logins; absent means
/// no workflow reviewers. A present list that is not plain
/// logins — an autogits marker (`+`, `-`, `*`, `~`), a
/// non-string entry, a non-object document — is an error: the
/// gate fails closed, never "no reviewers".
pub(crate) fn parse_workflow_reviewers(body: &str) -> Result<Vec<String>, GeectlError> {
    let stripped = strip_json_comments_and_commas(body);
    let value: serde_json::Value = serde_json::from_str(&stripped).map_err(|e| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("workflow.config did not parse: {e}"),
        )
    })?;
    let Some(object) = value.as_object() else {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "workflow.config did not parse: not an object",
        ));
    };
    let Some(reviewers) = object.get("Reviewers") else {
        return Ok(Vec::new());
    };
    let mut names: Vec<String> = Vec::new();
    match reviewers {
        serde_json::Value::Array(items) => {
            for item in items {
                let Some(name) = item.as_str() else {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "workflow.config did not parse: Reviewers is not plain names",
                    ));
                };
                names.push(plain_login(name)?);
            }
        }
        serde_json::Value::Object(map) => {
            for name in map.keys() {
                names.push(plain_login(name)?);
            }
        }
        _ => {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "workflow.config did not parse: Reviewers is not a list or a dict",
            ));
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// A plain login: no autogits marker, no empty name, only login
/// characters. Anything else is a parse failure, never a name.
pub(crate) fn plain_login(name: &str) -> Result<String, GeectlError> {
    let invalid = name.is_empty()
        || name.starts_with(['+', '-', '*', '~'])
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if invalid {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("workflow.config did not parse: {name:?} is not a plain login"),
        ));
    }
    Ok(name.to_string())
}

/// Strip `//` and `/* */` comments and trailing commas from a
/// JSON-with-comments body, tracking strings so a `//` inside a
/// value survives. A trailing comma is a comma followed only by
/// whitespace and then `}` or `]`.
pub(crate) fn strip_json_comments_and_commas(body: &str) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
                i += 1;
            }
            '/' if i + 1 < chars.len() && chars[i + 1] == '/' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if i + 1 < chars.len() && chars[i + 1] == '*' => {
                i += 2;
                while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                    i += 1;
                }
                i = (i + 2).min(chars.len());
            }
            ',' => {
                let mut j = i + 1;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                    i += 1;
                } else {
                    out.push(c);
                    i += 1;
                }
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out.into_iter().collect()
}
