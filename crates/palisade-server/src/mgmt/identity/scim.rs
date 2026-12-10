//! SCIM 2.0 (RFC 7643/7644) protocol pieces (#204): filter parsing
//! (`eq`, `co`, `sw`, joined with `and`/`or`), PATCH operations, resource
//! rendering, and the discovery documents.

use serde_json::{Value, json};

/// SCIM core user schema.
pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// SCIM core group schema.
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
/// List response schema.
pub const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// Error schema.
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
/// PATCH schema.
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// Most results per page.
pub const MAX_PAGE: usize = 200;
const MAX_FILTER_LEN: usize = 1024;
const MAX_OPS: usize = 100;

/// A SCIM error (`scimType` per RFC 7644 §3.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimError {
    /// HTTP status.
    pub status: u16,
    /// `scimType`.
    pub scim_type: Option<&'static str>,
    /// Detail.
    pub detail: String,
}

impl ScimError {
    /// A 400 with `scimType`.
    #[must_use]
    pub fn bad(scim_type: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: 400,
            scim_type: Some(scim_type),
            detail: detail.into(),
        }
    }

    /// The error body.
    #[must_use]
    pub fn body(&self) -> Value {
        let mut v = json!({
            "schemas": [ERROR_SCHEMA],
            "status": self.status.to_string(),
            "detail": self.detail,
        });
        if let Some(t) = self.scim_type {
            v["scimType"] = json!(t);
        }
        v
    }
}

/// Comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOp {
    /// `eq`
    Eq,
    /// `co`
    Co,
    /// `sw`
    Sw,
}

/// A parsed filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    /// `attr op "value"`.
    Cmp {
        /// Attribute path (lowercased).
        attr: String,
        /// Operator.
        op: FilterOp,
        /// Value.
        value: String,
    },
    /// Conjunction.
    And(Box<Self>, Box<Self>),
    /// Disjunction.
    Or(Box<Self>, Box<Self>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    Str(String),
    LParen,
    RParen,
}

fn tokenize(s: &str) -> Result<Vec<Tok>, ScimError> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            ' ' | '\t' => {
                chars.next();
            }
            '(' => {
                chars.next();
                out.push(Tok::LParen);
            }
            ')' => {
                chars.next();
                out.push(Tok::RParen);
            }
            '"' => {
                chars.next();
                let mut v = String::new();
                loop {
                    match chars.next() {
                        Some('\\') => match chars.next() {
                            Some(e @ ('"' | '\\')) => v.push(e),
                            _ => {
                                return Err(ScimError::bad(
                                    "invalidFilter",
                                    "bad escape in filter string",
                                ));
                            }
                        },
                        Some('"') => break,
                        Some(ch) => v.push(ch),
                        None => return Err(ScimError::bad("invalidFilter", "unterminated string")),
                    }
                }
                out.push(Tok::Str(v));
            }
            _ => {
                let mut w = String::new();
                while let Some(&ch) = chars.peek() {
                    if ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '_' | '-' | '$') {
                        w.push(ch);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if w.is_empty() {
                    return Err(ScimError::bad(
                        "invalidFilter",
                        format!("unexpected '{c}' in filter"),
                    ));
                }
                out.push(Tok::Word(w));
            }
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek_word(&self, w: &str) -> bool {
        matches!(self.toks.get(self.pos), Some(Tok::Word(x)) if x.eq_ignore_ascii_case(w))
    }

    fn or(&mut self) -> Result<Filter, ScimError> {
        let mut left = self.and()?;
        while self.peek_word("or") {
            self.pos += 1;
            let right = self.and()?;
            left = Filter::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Filter, ScimError> {
        let mut left = self.atom()?;
        while self.peek_word("and") {
            self.pos += 1;
            let right = self.atom()?;
            left = Filter::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn atom(&mut self) -> Result<Filter, ScimError> {
        match self.toks.get(self.pos).cloned() {
            Some(Tok::LParen) => {
                self.depth += 1;
                if self.depth > 8 {
                    return Err(ScimError::bad("invalidFilter", "filter nests too deeply"));
                }
                self.pos += 1;
                let f = self.or()?;
                if self.toks.get(self.pos) != Some(&Tok::RParen) {
                    return Err(ScimError::bad("invalidFilter", "missing ')'"));
                }
                self.pos += 1;
                self.depth -= 1;
                Ok(f)
            }
            Some(Tok::Word(attr)) => {
                let op = match self.toks.get(self.pos + 1) {
                    Some(Tok::Word(o)) if o.eq_ignore_ascii_case("eq") => FilterOp::Eq,
                    Some(Tok::Word(o)) if o.eq_ignore_ascii_case("co") => FilterOp::Co,
                    Some(Tok::Word(o)) if o.eq_ignore_ascii_case("sw") => FilterOp::Sw,
                    _ => {
                        return Err(ScimError::bad(
                            "invalidFilter",
                            "only the eq, co and sw operators are supported",
                        ));
                    }
                };
                let value = match self.toks.get(self.pos + 2) {
                    Some(Tok::Str(v)) => v.clone(),
                    Some(Tok::Word(v)) if matches!(v.as_str(), "true" | "false") => v.clone(),
                    _ => return Err(ScimError::bad("invalidFilter", "expected a quoted value")),
                };
                self.pos += 3;
                Ok(Filter::Cmp {
                    attr: attr.to_ascii_lowercase(),
                    op,
                    value,
                })
            }
            _ => Err(ScimError::bad("invalidFilter", "malformed filter")),
        }
    }
}

/// Parses a SCIM filter.
///
/// # Errors
///
/// [`ScimError`] with `scimType` `invalidFilter`.
pub fn parse_filter(s: &str) -> Result<Filter, ScimError> {
    if s.len() > MAX_FILTER_LEN {
        return Err(ScimError::bad("invalidFilter", "filter is too long"));
    }
    let mut p = Parser {
        toks: tokenize(s)?,
        pos: 0,
        depth: 0,
    };
    let f = p.or()?;
    if p.pos != p.toks.len() {
        return Err(ScimError::bad("invalidFilter", "trailing tokens in filter"));
    }
    Ok(f)
}

/// Evaluates `f` against a resource, using `lookup(attr)` to fetch the
/// attribute's values. Attribute names and string comparisons are
/// case-insensitive (`caseExact=false` for the attributes supported),
/// except `id` and `externalId`, which compare exactly.
pub fn eval_filter(f: &Filter, lookup: &dyn Fn(&str) -> Vec<String>) -> bool {
    match f {
        Filter::And(a, b) => eval_filter(a, lookup) && eval_filter(b, lookup),
        Filter::Or(a, b) => eval_filter(a, lookup) || eval_filter(b, lookup),
        Filter::Cmp { attr, op, value } => {
            let exact = matches!(attr.as_str(), "id" | "externalid");
            lookup(attr).iter().any(|have| {
                let (h, w) = if exact {
                    (have.clone(), value.clone())
                } else {
                    (have.to_lowercase(), value.to_lowercase())
                };
                match op {
                    FilterOp::Eq => h == w,
                    FilterOp::Co => h.contains(&w),
                    FilterOp::Sw => h.starts_with(&w),
                }
            })
        }
    }
}

/// A user's SCIM-visible fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserFields {
    /// `userName`.
    pub user_name: String,
    /// `externalId`.
    pub external_id: Option<String>,
    /// `displayName`.
    pub display_name: String,
    /// `name.givenName`.
    pub given_name: Option<String>,
    /// `name.familyName`.
    pub family_name: Option<String>,
    /// Primary email.
    pub email: String,
    /// `active`.
    pub active: bool,
}

fn str_field(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_owned)
}

fn check_len(name: &str, v: &str, max: usize) -> Result<(), ScimError> {
    if v.len() > max || v.chars().any(char::is_control) {
        return Err(ScimError::bad(
            "invalidValue",
            format!("{name} is too long or has control characters"),
        ));
    }
    Ok(())
}

fn primary_email(v: &Value) -> Option<String> {
    let emails = v.get("emails")?.as_array()?;
    emails
        .iter()
        .find(|e| e.get("primary").and_then(Value::as_bool) == Some(true))
        .or_else(|| emails.first())
        .and_then(|e| str_field(e, "value"))
}

impl UserFields {
    /// Reads a full User resource (POST / PUT).
    ///
    /// # Errors
    ///
    /// [`ScimError`] for missing or invalid fields.
    pub fn from_resource(v: &Value) -> Result<Self, ScimError> {
        let user_name = str_field(v, "userName")
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ScimError::bad("invalidValue", "userName is required"))?;
        let name = v.get("name");
        let given = name.and_then(|n| str_field(n, "givenName"));
        let family = name.and_then(|n| str_field(n, "familyName"));
        let display = str_field(v, "displayName")
            .or_else(|| name.and_then(|n| str_field(n, "formatted")))
            .or_else(|| match (&given, &family) {
                (Some(g), Some(f)) => Some(format!("{g} {f}")),
                (Some(g), None) => Some(g.clone()),
                (None, Some(f)) => Some(f.clone()),
                (None, None) => None,
            })
            .unwrap_or_else(|| user_name.clone());
        let active = match v.get("active") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => true,
            Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => false,
            Some(_) => return Err(ScimError::bad("invalidValue", "active must be a boolean")),
        };
        let f = Self {
            email: primary_email(v).unwrap_or_else(|| {
                if user_name.contains('@') {
                    user_name.clone()
                } else {
                    String::new()
                }
            }),
            user_name,
            external_id: str_field(v, "externalId"),
            display_name: display,
            given_name: given,
            family_name: family,
            active,
        };
        f.validate()?;
        Ok(f)
    }

    fn validate(&self) -> Result<(), ScimError> {
        check_len("userName", &self.user_name, 256)?;
        check_len("displayName", &self.display_name, 256)?;
        check_len("email", &self.email, 320)?;
        for v in [&self.external_id, &self.given_name, &self.family_name]
            .into_iter()
            .flatten()
        {
            check_len("attribute", v, 256)?;
        }
        Ok(())
    }

    /// Applies PATCH operations (RFC 7644 §3.5.2).
    ///
    /// # Errors
    ///
    /// [`ScimError`] for unsupported paths or values.
    pub fn apply_patch(&mut self, body: &Value) -> Result<(), ScimError> {
        for (op, path, value) in patch_ops(body)? {
            match (op.as_str(), path.as_deref()) {
                ("add" | "replace", None) => {
                    let obj = value.as_object().ok_or_else(|| {
                        ScimError::bad(
                            "invalidValue",
                            "a PATCH without a path needs an object value",
                        )
                    })?;
                    for (k, v) in obj {
                        self.set_path(&k.to_ascii_lowercase(), v)?;
                    }
                }
                ("add" | "replace", Some(p)) => self.set_path(&p.to_ascii_lowercase(), &value)?,
                ("remove", Some(p)) => match p.to_ascii_lowercase().as_str() {
                    "externalid" => self.external_id = None,
                    "name.givenname" => self.given_name = None,
                    "name.familyname" => self.family_name = None,
                    "displayname" => self.display_name.clone_from(&self.user_name),
                    other => {
                        return Err(ScimError::bad(
                            "noTarget",
                            format!("cannot remove '{other}'"),
                        ));
                    }
                },
                ("remove", None) => return Err(ScimError::bad("noTarget", "remove needs a path")),
                (other, _) => {
                    return Err(ScimError::bad(
                        "invalidSyntax",
                        format!("unknown PATCH op '{other}'"),
                    ));
                }
            }
        }
        self.validate()
    }

    fn set_path(&mut self, path: &str, v: &Value) -> Result<(), ScimError> {
        let s = || {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| ScimError::bad("invalidValue", format!("'{path}' needs a string")))
        };
        match path {
            "active" => {
                self.active = match v {
                    Value::Bool(b) => *b,
                    Value::String(x) if x.eq_ignore_ascii_case("true") => true,
                    Value::String(x) if x.eq_ignore_ascii_case("false") => false,
                    _ => return Err(ScimError::bad("invalidValue", "active must be a boolean")),
                };
            }
            "username" => {
                let u = s()?;
                if u.trim().is_empty() {
                    return Err(ScimError::bad("invalidValue", "userName cannot be empty"));
                }
                self.user_name = u;
            }
            "displayname" => self.display_name = s()?,
            "externalid" => self.external_id = Some(s()?),
            "name.givenname" => self.given_name = Some(s()?),
            "name.familyname" => self.family_name = Some(s()?),
            "name" => {
                if let Some(g) = str_field(v, "givenName") {
                    self.given_name = Some(g);
                }
                if let Some(f) = str_field(v, "familyName") {
                    self.family_name = Some(f);
                }
            }
            "emails" => {
                if let Some(e) = primary_email(&json!({ "emails": v })) {
                    self.email = e;
                }
            }
            p if p.starts_with("emails[") && p.ends_with("].value") => self.email = s()?,
            other => {
                return Err(ScimError::bad(
                    "invalidPath",
                    format!("unsupported attribute '{other}'"),
                ));
            }
        }
        Ok(())
    }
}

/// Splits a PatchOp body into `(op, path, value)` triples.
///
/// # Errors
///
/// [`ScimError`] for a malformed body.
pub fn patch_ops(body: &Value) -> Result<Vec<(String, Option<String>, Value)>, ScimError> {
    let schemas_ok = body
        .get("schemas")
        .and_then(Value::as_array)
        .is_some_and(|s| s.iter().any(|x| x.as_str() == Some(PATCH_SCHEMA)));
    if !schemas_ok {
        return Err(ScimError::bad(
            "invalidSyntax",
            "PATCH body must use the PatchOp schema",
        ));
    }
    let ops = body
        .get("Operations")
        .and_then(Value::as_array)
        .ok_or_else(|| ScimError::bad("invalidSyntax", "Operations is required"))?;
    if ops.is_empty() || ops.len() > MAX_OPS {
        return Err(ScimError::bad(
            "invalidSyntax",
            "1..=100 operations are allowed",
        ));
    }
    ops.iter()
        .map(|o| {
            let op = str_field(o, "op")
                .ok_or_else(|| ScimError::bad("invalidSyntax", "op is required"))?
                .to_ascii_lowercase();
            Ok((
                op,
                str_field(o, "path"),
                o.get("value").cloned().unwrap_or(Value::Null),
            ))
        })
        .collect()
}

/// Member IDs in a `members` value (array of `{ "value": id }`).
#[must_use]
pub fn member_ids(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|m| str_field(m, "value")).collect(),
        Value::Object(_) => str_field(v, "value").into_iter().collect(),
        _ => Vec::new(),
    }
}

/// Parses a `members[value eq "id"]` path, returning the ID.
#[must_use]
pub fn member_path_id(path: &str) -> Option<String> {
    let inner = path
        .strip_prefix("members[")
        .or_else(|| path.strip_prefix("Members["))?
        .strip_suffix(']')?;
    match parse_filter(inner).ok()? {
        Filter::Cmp {
            attr,
            op: FilterOp::Eq,
            value,
        } if attr == "value" => Some(value),
        _ => None,
    }
}

/// Renders a User resource.
#[must_use]
pub fn user_resource(
    id: &str,
    f: &UserFields,
    created: i64,
    modified: i64,
    version: i64,
    base: &str,
) -> Value {
    let mut v = json!({
        "schemas": [USER_SCHEMA],
        "id": id,
        "userName": f.user_name,
        "displayName": f.display_name,
        "active": f.active,
        "name": {},
        "emails": if f.email.is_empty() { json!([]) } else { json!([{ "value": f.email, "primary": true, "type": "work" }]) },
        "meta": meta("User", id, created, modified, version, base, "Users"),
    });
    if let Some(e) = &f.external_id {
        v["externalId"] = json!(e);
    }
    if let Some(g) = &f.given_name {
        v["name"]["givenName"] = json!(g);
    }
    if let Some(fam) = &f.family_name {
        v["name"]["familyName"] = json!(fam);
    }
    v
}

/// Renders a Group resource.
#[must_use]
pub fn group_resource(
    g: &super::ScimGroup,
    member_names: &dyn Fn(&str) -> Option<String>,
    base: &str,
) -> Value {
    let members: Vec<Value> = g
        .members
        .iter()
        .map(|m| {
            let mut e = json!({ "value": m, "$ref": format!("{base}/Users/{m}") });
            if let Some(n) = member_names(m) {
                e["display"] = json!(n);
            }
            e
        })
        .collect();
    let mut v = json!({
        "schemas": [GROUP_SCHEMA],
        "id": g.id,
        "displayName": g.display_name,
        "members": members,
        "meta": meta("Group", &g.id, 0, 0, g.version, base, "Groups"),
    });
    if let Some(e) = &g.external_id {
        v["externalId"] = json!(e);
    }
    v
}

fn ts(secs: i64) -> String {
    jiff::Timestamp::from_second(secs)
        .map_or_else(|_| "1970-01-01T00:00:00Z".to_owned(), |t| t.to_string())
}

fn meta(
    kind: &str,
    id: &str,
    created: i64,
    modified: i64,
    version: i64,
    base: &str,
    coll: &str,
) -> Value {
    let mut m = json!({
        "resourceType": kind,
        "location": format!("{base}/{coll}/{id}"),
        "version": format!("W/\"{version}\""),
    });
    if created > 0 {
        m["created"] = json!(ts(created));
        m["lastModified"] = json!(ts(modified));
    }
    m
}

/// A ListResponse.
#[must_use]
pub fn list_response(total: usize, start_index: usize, items: Vec<Value>) -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": items.len(),
        "Resources": items,
    })
}

/// `/ServiceProviderConfig`.
#[must_use]
pub fn service_provider_config(base: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "https://github.com/jusso-dev/palisade",
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": MAX_PAGE },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": "Per-connection bearer token issued by the Palisade console",
            "primary": true
        }],
        "meta": { "resourceType": "ServiceProviderConfig", "location": format!("{base}/ServiceProviderConfig") }
    })
}

/// `/ResourceTypes`.
#[must_use]
pub fn resource_types(base: &str) -> Value {
    let rt = |name: &str, ep: &str, schema: &str| {
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": name, "name": name, "endpoint": ep, "schema": schema,
            "meta": { "resourceType": "ResourceType", "location": format!("{base}/ResourceTypes/{name}") }
        })
    };
    list_response(
        2,
        1,
        vec![
            rt("User", "/Users", USER_SCHEMA),
            rt("Group", "/Groups", GROUP_SCHEMA),
        ],
    )
}

/// `/Schemas`.
#[must_use]
pub fn schemas(base: &str) -> Value {
    let attr = |name: &str, ty: &str, multi: bool, req: bool, uniq: &str| {
        json!({ "name": name, "type": ty, "multiValued": multi, "required": req,
                "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": uniq })
    };
    let user = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": USER_SCHEMA, "name": "User", "description": "Console user",
        "attributes": [
            attr("userName", "string", false, true, "server"),
            attr("displayName", "string", false, false, "none"),
            attr("active", "boolean", false, false, "none"),
            attr("externalId", "string", false, false, "none"),
            {
                "name": "name", "type": "complex", "multiValued": false, "required": false,
                "subAttributes": [attr("givenName", "string", false, false, "none"), attr("familyName", "string", false, false, "none")]
            },
            {
                "name": "emails", "type": "complex", "multiValued": true, "required": false,
                "subAttributes": [attr("value", "string", false, false, "none"), attr("primary", "boolean", false, false, "none")]
            }
        ],
        "meta": { "resourceType": "Schema", "location": format!("{base}/Schemas/{USER_SCHEMA}") }
    });
    let group = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": GROUP_SCHEMA, "name": "Group", "description": "Console group (usable in role mapping and approver routing)",
        "attributes": [
            attr("displayName", "string", false, true, "server"),
            attr("externalId", "string", false, false, "none"),
            {
                "name": "members", "type": "complex", "multiValued": true, "required": false,
                "subAttributes": [attr("value", "string", false, false, "none")]
            }
        ],
        "meta": { "resourceType": "Schema", "location": format!("{base}/Schemas/{GROUP_SCHEMA}") }
    });
    list_response(2, 1, vec![user, group])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(f: &str, attrs: &[(&str, &str)]) -> bool {
        let f = parse_filter(f).unwrap();
        eval_filter(&f, &|a: &str| {
            attrs
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(a))
                .map(|(_, v)| (*v).to_owned())
                .collect()
        })
    }

    #[test]
    fn filters_eq_co_sw_and_boolean_logic() {
        let a = [
            ("userName", "Ada@Example.test"),
            ("externalId", "X1"),
            ("emails.value", "ada@example.test"),
        ];
        assert!(eval("userName eq \"ada@example.test\"", &a));
        assert!(eval("username co \"example\"", &a));
        assert!(eval("userName sw \"ADA\"", &a));
        assert!(!eval("externalId eq \"x1\"", &a));
        assert!(eval("externalId eq \"X1\"", &a));
        assert!(eval("userName eq \"nope\" or externalId eq \"X1\"", &a));
        assert!(!eval("userName eq \"nope\" and externalId eq \"X1\"", &a));
        assert!(eval(
            "(userName eq \"nope\" or emails.value co \"ada\") and externalId eq \"X1\"",
            &a
        ));
        assert!(eval("userName eq \"a\\\"b\"", &[("userName", "a\"b")]));
    }

    #[test]
    fn filters_reject_unsupported_and_malformed() {
        for bad in [
            "userName gt \"a\"",
            "userName pr",
            "userName eq",
            "userName eq \"a",
            "(userName eq \"a\"",
            "userName eq \"a\" xyz",
            "userName eq \"a\" and",
            "!userName",
            &"(".repeat(20),
        ] {
            let e = parse_filter(bad).unwrap_err();
            assert_eq!(e.scim_type, Some("invalidFilter"), "{bad}");
        }
        assert!(parse_filter(&"a".repeat(2000)).is_err());
    }

    #[test]
    fn user_from_resource_and_patch_deactivate() {
        let v = json!({
            "schemas": [USER_SCHEMA], "userName": "ada@example.test", "externalId": "e1",
            "name": { "givenName": "Ada", "familyName": "L" },
            "emails": [{ "value": "a2@example.test" }, { "value": "ada@example.test", "primary": true }]
        });
        let mut f = UserFields::from_resource(&v).unwrap();
        assert_eq!(f.display_name, "Ada L");
        assert_eq!(f.email, "ada@example.test");
        assert!(f.active);

        // Common IdP shapes for deactivation.
        f.apply_patch(&json!({"schemas":[PATCH_SCHEMA],"Operations":[{"op":"replace","path":"active","value":false}]})).unwrap();
        assert!(!f.active);
        f.apply_patch(&json!({"schemas":[PATCH_SCHEMA],"Operations":[{"op":"Replace","value":{"active":"True"}}]})).unwrap();
        assert!(f.active);
        f.apply_patch(&json!({"schemas":[PATCH_SCHEMA],"Operations":[
            {"op":"replace","path":"name.givenName","value":"Augusta"},
            {"op":"replace","path":"emails[type eq \"work\"].value","value":"aug@example.test"},
            {"op":"remove","path":"externalId"}
        ]}))
        .unwrap();
        assert_eq!(f.given_name.as_deref(), Some("Augusta"));
        assert_eq!(f.email, "aug@example.test");
        assert_eq!(f.external_id, None);

        assert!(
            f.apply_patch(&json!({"Operations":[{"op":"replace","path":"active","value":false}]}))
                .is_err()
        );
        assert!(f.apply_patch(&json!({"schemas":[PATCH_SCHEMA],"Operations":[{"op":"replace","path":"password","value":"x"}]})).is_err());
        assert!(
            f.apply_patch(
                &json!({"schemas":[PATCH_SCHEMA],"Operations":[{"op":"move","path":"active"}]})
            )
            .is_err()
        );
        assert!(UserFields::from_resource(&json!({"userName": ""})).is_err());
        assert!(UserFields::from_resource(&json!({"userName": "a", "active": 3})).is_err());
    }

    #[test]
    fn member_paths_and_values() {
        assert_eq!(
            member_path_id("members[value eq \"u1\"]").as_deref(),
            Some("u1")
        );
        assert_eq!(member_path_id("members[display eq \"u1\"]"), None);
        assert_eq!(
            member_ids(&json!([{"value":"a"},{"value":"b"}])),
            vec!["a", "b"]
        );
    }

    #[test]
    fn discovery_documents_are_well_formed() {
        let b = "https://p.test/scim/v2";
        assert_eq!(service_provider_config(b)["patch"]["supported"], true);
        assert_eq!(resource_types(b)["totalResults"], 2);
        assert_eq!(schemas(b)["Resources"][0]["id"], USER_SCHEMA);
        let e = ScimError::bad("invalidFilter", "x").body();
        assert_eq!(e["status"], "400");
        assert_eq!(e["scimType"], "invalidFilter");
    }
}
