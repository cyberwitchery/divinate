//! a pack as a source of evidence.
//!
//! a source pack reads its system itself and hands back what it was sent,
//! request by request. those responses are sealed as transcripts and kept
//! like those of any other source. what they mean is asked of the pack in a
//! second request that is given the transcripts and nothing else, so it can
//! be asked again, offline, by whoever verifies the record.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{describe, Packs, PROTOCOL};
use crate::error::{Error, Result};
use crate::hex_digest;
use crate::model::{Derived, Entity, Population, Reading, Relation, Statement};
use crate::source::Period;
use crate::transcript::{
    seal, HttpExchange, HttpRequest, HttpResponse, Termination, Transcript, TranscriptContents,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
/// the pack that read and derived a collection.
pub struct Stamp {
    pub name: String,
    pub version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// one reading, as a pack hands it back.
struct Read {
    resource: String,
    subject: String,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
    captured_at: String,
    exchanges: Vec<Exchanged>,
    termination: Termination,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchanged {
    request: HttpRequest,
    response: Answered,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answered {
    status: u16,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// what a pack says its transcripts mean.
struct Told {
    entities: Vec<Entity>,
    statements: Vec<Stated>,
    #[serde(default)]
    relations: Vec<Relation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// one statement, as a pack writes it: a value or a gap.
struct Stated {
    about: String,
    aspect: String,
    #[serde(default)]
    population: Option<Population>,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    gap: Option<String>,
    #[serde(default)]
    note: Option<String>,
    transcripts: Vec<String>,
}

/// let a pack read a scope, and keep what it read.
///
/// # Errors
///
/// returns an error when the pack is no source, cannot be run, hands back
/// something that is not a reading, or a reading holds a secret the pack was
/// given.
pub fn collect(
    packs: &dyn Packs,
    pack: &str,
    path: &str,
    period: &Period,
) -> Result<(Vec<Transcript>, Stamp)> {
    let described = describe(packs, pack)?;
    if described.collects.is_none() {
        return Err(Error::Pack(format!(
            "the pack {pack:?} is no source: it has checks and process definitions only"
        )));
    }
    let answer = packs.call(
        pack,
        &json!({
            "protocol": PROTOCOL,
            "request": "collect",
            "path": path,
            "period": { "from": period.from, "until": period.until },
        }),
    )?;
    let bad = |what: String| Error::Pack(format!("the pack {pack:?} {what}"));
    let readings: Vec<Read> = serde_json::from_value(answer["readings"].clone())
        .map_err(|error| bad(format!("handed back readings that cannot be kept: {error}")))?;
    let secrets = secrets(packs, pack);
    let prefix = format!("{pack}/");
    let mut transcripts = Vec::new();
    for reading in readings {
        if !reading.resource.starts_with(&prefix) {
            return Err(bad(format!(
                "names a resource {:?} that does not start with {prefix:?}",
                reading.resource
            )));
        }
        crate::parse_time(&reading.captured_at)?;
        let exchanges = reading
            .exchanges
            .into_iter()
            .map(|exchange| HttpExchange {
                request: exchange.request,
                response: HttpResponse {
                    status: exchange.response.status,
                    headers: exchange.response.headers,
                    body_sha256: hex_digest(exchange.response.body.as_bytes()),
                    body: exchange.response.body,
                },
            })
            .collect::<Vec<_>>();
        let contents = TranscriptContents {
            resource: reading.resource,
            subject: reading.subject,
            parameters: reading.parameters,
            captured_at: reading.captured_at,
            exchanges,
            termination: reading.termination,
        };
        // a credential the pack was given must not be kept, wherever the
        // pack put it.
        let text = serde_json::to_string(&contents).map_err(Error::Serialize)?;
        if repeats(&text, &secrets) {
            return Err(bad(format!(
                "handed back a reading of {} that repeats a credential it was given; nothing was kept",
                contents.resource
            )));
        }
        transcripts.push(seal(contents)?);
    }
    Ok((
        transcripts,
        Stamp {
            name: described.name,
            version: described.version,
        },
    ))
}

/// the credentials a pack was given, each as it is and as a json text
/// writes it.
fn secrets(packs: &dyn Packs, pack: &str) -> Vec<String> {
    let mut secrets = packs.secrets(pack);
    let written = secrets
        .iter()
        .map(|secret| Value::from(secret.as_str()).to_string())
        .map(|quoted| quoted[1..quoted.len() - 1].to_owned())
        .collect::<Vec<_>>();
    secrets.extend(written);
    secrets
}

/// whether a text holds one of `secrets`. json has more than one way to write
/// a character, so a text that is a json document is also read as one, and so
/// is each text within it.
fn repeats(text: &str, secrets: &[String]) -> bool {
    secrets.iter().any(|secret| text.contains(secret.as_str()))
        || !secrets.is_empty()
            && serde_json::from_str(text).is_ok_and(|value| holds(&value, secrets))
}

fn holds(value: &Value, secrets: &[String]) -> bool {
    match value {
        Value::String(text) => repeats(text, secrets),
        Value::Array(values) => values.iter().any(|value| holds(value, secrets)),
        Value::Object(fields) => fields
            .iter()
            .any(|(name, value)| repeats(name, secrets) || holds(value, secrets)),
        _ => false,
    }
}

/// ask a pack what its transcripts mean.
///
/// every entity must carry an id in the pack's own namespace, and every
/// statement must be about one of them and cite transcripts it was given.
///
/// # Errors
///
/// returns an error when the pack cannot be run, says something that cannot
/// be part of a record, or repeats a secret it was given.
pub fn derive(packs: &dyn Packs, pack: &str, transcripts: &[Transcript]) -> Result<Derived> {
    let answer = packs.call(
        pack,
        &json!({
            "protocol": PROTOCOL,
            "request": "derive",
            "transcripts": transcripts,
        }),
    )?;
    let bad = |what: String| Error::Pack(format!("the pack {pack:?} {what}"));
    // what a pack derives is kept as well.
    if repeats(&answer.to_string(), &secrets(packs, pack)) {
        return Err(bad(
            "derived something that repeats a credential it was given".into(),
        ));
    }
    let told: Told = serde_json::from_value(answer)
        .map_err(|error| bad(format!("derived something that is not a record: {error}")))?;
    let prefix = format!("{pack}/");
    if let Some(entity) = told
        .entities
        .iter()
        .find(|entity| !entity.uid.starts_with(&prefix))
    {
        return Err(bad(format!(
            "names an entity {:?} outside its own ids, which start with {prefix:?}",
            entity.uid
        )));
    }
    let known = told
        .entities
        .iter()
        .map(|entity| entity.uid.as_str())
        .collect::<BTreeSet<_>>();
    let read = transcripts
        .iter()
        .map(|transcript| transcript.id.as_str())
        .collect::<BTreeSet<_>>();
    let cited = |transcripts: &[String]| transcripts.iter().all(|id| read.contains(id.as_str()));
    let mut statements = Vec::new();
    for stated in told.statements {
        if !known.contains(stated.about.as_str()) {
            return Err(bad(format!(
                "makes a statement about {:?}, which it does not name as an entity",
                stated.about
            )));
        }
        if !cited(&stated.transcripts) {
            return Err(bad(format!(
                "cites a transcript for {:?} of {:?} that it was not given",
                stated.aspect, stated.about
            )));
        }
        let reading = match (stated.value, stated.gap) {
            (Some(value), None) => Reading::recorded(value)?,
            (None, Some(reason)) => Reading::gap(reason),
            _ => {
                return Err(bad(format!(
                    "gives {:?} of {:?} neither or both of a value and a gap",
                    stated.aspect, stated.about
                )))
            }
        };
        statements.push(Statement {
            about: stated.about,
            aspect: stated.aspect,
            population: stated.population,
            reading,
            note: stated.note,
            transcripts: stated.transcripts,
        });
    }
    if let Some(relation) = told
        .relations
        .iter()
        .find(|relation| !cited(&relation.transcripts))
    {
        return Err(bad(format!(
            "cites a transcript for a link from {:?} that it was not given",
            relation.from
        )));
    }
    Ok(Derived {
        entities: told.entities,
        statements,
        relations: told.relations,
    }
    .sorted())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a pack that hands back one reading and derives one thing from it.
    struct Leaky {
        secret: &'static str,
        reading: Value,
        derived: Value,
    }

    impl Packs for Leaky {
        fn call(&self, pack: &str, request: &Value) -> Result<Value> {
            Ok(match request["request"].as_str().unwrap() {
                "describe" => json!({
                    "protocol": PROTOCOL,
                    "name": pack,
                    "version": "0.1.0",
                    "collects": { "scopes": "leaky:<thing>" },
                }),
                "collect" => json!({ "readings": [self.reading] }),
                _ => self.derived.clone(),
            })
        }

        fn secrets(&self, _: &str) -> Vec<String> {
            vec![self.secret.to_owned()]
        }
    }

    fn reading(body: &str) -> Value {
        json!({
            "resource": "leaky/thing/v1",
            "subject": "leaky:thing",
            "captured_at": "2026-03-27T00:00:00Z",
            "exchanges": [{
                "request": { "method": "GET", "url": "https://example.test/thing" },
                "response": { "status": 200, "headers": {}, "body": body },
            }],
            "termination": { "kind": "exhausted" },
        })
    }

    fn derived(name: &str, statement: &Value) -> Value {
        let mut stated =
            json!({ "about": "leaky/thing/1", "aspect": "repository", "transcripts": [] });
        for (key, value) in statement.as_object().unwrap() {
            stated[key] = value.clone();
        }
        json!({
            "entities": [{
                "uid": "leaky/thing/1",
                "class": "scope",
                "kind": "repository",
                "native_kind": "thing",
                "name": name,
            }],
            "statements": [stated],
        })
    }

    /// what divinate says to a pack given `secret`: to its reading, and to
    /// what it derives.
    fn asked(secret: &'static str, reading: Value, derived: Value) -> [Result<()>; 2] {
        let pack = Leaky {
            secret,
            reading,
            derived,
        };
        let period = Period {
            from: "2026-01-01T00:00:00Z".into(),
            until: "2026-03-27T00:00:00Z".into(),
            files: true,
        };
        [
            collect(&pack, "leaky", "thing", &period).map(|_| ()),
            derive(&pack, "leaky", &[]).map(|_| ()),
        ]
    }

    fn refused(result: &Result<()>) -> bool {
        result.as_ref().is_err_and(|error| {
            error
                .to_string()
                .contains("repeats a credential it was given")
        })
    }

    const NOTHING: &str = "nothing to see";

    #[test]
    fn a_credential_is_found_in_a_reading_however_json_writes_it() {
        for secret in [
            "a-secret-value",
            "with\"quote",
            "with\\backslash",
            "-----BEGIN KEY-----\nabc/def+ghi\n-----END KEY-----",
            "schlüssel",
        ] {
            let quoted = json!({ "seen": [{ "token": secret }] }).to_string();
            let escaped = secret
                .chars()
                .map(|letter| format!("\\u{:04x}", u32::from(letter)))
                .collect::<Vec<_>>()
                .concat();
            let bodies = [
                format!("the token is {secret}."),
                quoted.clone(),
                // some write every slash or letter that is not ascii escaped.
                format!(r#"{{"token":"{escaped}"}}"#),
                // one document per line, and a document inside another.
                format!("{quoted}\n{quoted}\n"),
                json!({ "log": quoted }).to_string(),
                json!({ secret: true }).to_string(),
            ];
            let mut readings = bodies.map(|body| reading(&body)).to_vec();
            for (place, value) in [
                ("/exchanges/0/request/url", json!(secret)),
                ("/exchanges/0/response/headers", json!({ "x-seen": secret })),
                (
                    "/termination",
                    json!({ "kind": "failed", "diagnostic": format!("no: {secret}") }),
                ),
            ] {
                let mut elsewhere = reading(NOTHING);
                *elsewhere.pointer_mut(place).unwrap() = value;
                readings.push(elsewhere);
            }
            for handed in readings {
                let [read, _] = asked(secret, handed.clone(), Value::Null);
                assert!(refused(&read), "{secret:?} in {handed}: {read:?}");
            }
            let [read, _] = asked(secret, reading(NOTHING), Value::Null);
            assert!(read.is_ok(), "{read:?}");
        }
    }

    #[test]
    fn a_credential_is_found_in_what_a_pack_derives() {
        let secret = "with\"quote";
        for told in [
            derived(secret, &json!({ "value": {} })),
            derived("thing", &json!({ "value": { "seen": [secret] } })),
            derived("thing", &json!({ "value": { secret: 1 } })),
            derived("thing", &json!({ "gap": format!("no: {secret}") })),
            derived("thing", &json!({ "value": {}, "note": secret })),
        ] {
            let [_, said] = asked(secret, reading(NOTHING), told.clone());
            assert!(refused(&said), "{told}: {said:?}");
        }
        let harmless = derived("thing", &json!({ "value": { "seen": NOTHING } }));
        let [_, said] = asked(secret, reading(NOTHING), harmless);
        assert!(said.is_ok(), "{said:?}");
    }
}
