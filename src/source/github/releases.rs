//! releases: what a repository gave out, what was attached to it, and what
//! the attestations of each attached file say.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::capture::{ATTESTATIONS, RELEASES};
use super::work::actor;
use crate::error::Result;
use crate::model::{aspect, kind, Entity};
use crate::source::build::{all, find, items, Span};
use crate::source::work::{Release, Work};
use crate::transcript::{Termination, Transcript};

const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";

/// the releases of a listing published in its period. a draft is not
/// published, and is left out.
fn published(listing: &Transcript) -> Vec<Value> {
    let period = Span::of(listing);
    items(listing)
        .into_iter()
        .filter(|release| {
            release["id"].is_u64()
                && release["tag_name"].is_string()
                && release["draft"] != Value::Bool(true)
                && period.holds(&release["published_at"])
        })
        .collect()
}

/// the checksum of an attached file, when it is the sha-256 checksum github
/// looks attestations up by.
fn checksum(asset: &Value) -> Option<&str> {
    let digest = asset["digest"].as_str()?;
    let hex = digest.strip_prefix("sha256:")?;
    (hex.len() == 64
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(digest)
}

/// the checksums of the files attached to the releases of the period, each once.
pub(super) fn digests(listing: &Transcript) -> BTreeSet<String> {
    published(listing)
        .iter()
        .flat_map(|release| release["assets"].as_array().into_iter().flatten())
        .filter_map(checksum)
        .map(str::to_owned)
        .collect()
}

/// derive the releases of one repository published in the period, and what
/// the attestations of their attached files say.
pub(super) fn derive(
    repository: &Entity,
    transcripts: &[Transcript],
    work: &mut Work,
) -> Result<()> {
    let Some(listing) = find(transcripts, RELEASES) else {
        return Ok(());
    };
    for release in published(listing) {
        let (Some(id), Some(tag), Some(published_at)) = (
            release["id"].as_u64(),
            release["tag_name"].as_str(),
            release["published_at"].as_str(),
        ) else {
            continue;
        };
        let attached = release["assets"].as_array().map_or(&[][..], Vec::as_slice);
        let assets = attached
            .iter()
            .map(|asset| {
                json!({
                    "name": asset["name"],
                    "size": asset["size"],
                    "digest": asset["digest"],
                })
            })
            .collect();
        let id = id.to_string();
        work.release(
            Release {
                id: id.clone(),
                name: format!("{} release {tag}", repository.name),
                tag: release["tag_name"].clone(),
                title: release["name"].clone(),
                prerelease: release["prerelease"].clone(),
                published_at: published_at.to_owned(),
                author: actor(&release["author"]),
                assets,
            },
            aspect::RELEASES,
            listing,
        )?;
        let (files, mut from) = attested(attached, transcripts);
        let unread = files
            .iter()
            .filter(|file| file["gap"].is_string())
            .filter_map(|file| file["name"].as_str())
            .collect::<Vec<_>>();
        let note = (!unread.is_empty()).then(|| {
            format!(
                "the attestations of {} could not be read",
                unread.join(", ")
            )
        });
        from.insert(0, listing);
        work.attestations(&id, &files, note, &from)?;
    }
    work.population(kind::RELEASE, aspect::RELEASES, &[listing])
}

/// per attached file, what its attestations say or why they could not be
/// read, with the readings that said so.
fn attested<'a>(
    assets: &[Value],
    transcripts: &'a [Transcript],
) -> (Vec<Value>, Vec<&'a Transcript>) {
    let mut files = Vec::new();
    let mut read: Vec<&Transcript> = Vec::new();
    for asset in assets {
        let reading = checksum(asset).map(|digest| {
            all(transcripts, ATTESTATIONS)
                .find(|reading| reading.parameter("digest") == Some(digest))
        });
        let found = match reading {
            None => Err("github gave no sha-256 checksum to look its attestations up by".into()),
            Some(None) => Err("its attestations were not read".into()),
            Some(Some(reading)) => {
                if !read.iter().any(|known| known.id == reading.id) {
                    read.push(reading);
                }
                attestations(reading)
            }
        };
        let mut file = json!({ "name": asset["name"], "digest": asset["digest"] });
        match found {
            Ok(found) => file["attestations"] = Value::Array(found),
            Err(reason) => file["gap"] = Value::String(reason),
        }
        files.push(file);
    }
    (files, read)
}

/// what the attestations of one reading say. github answers 404 when it keeps
/// none for the file. a 404 after a page was read is a gap.
fn attestations(reading: &Transcript) -> std::result::Result<Vec<Value>, String> {
    match &reading.contents.termination {
        Termination::Exhausted => {}
        Termination::NotFound { .. } if reading.bodies().next().is_none() => return Ok(Vec::new()),
        other => return Err(other.gap().unwrap_or_default()),
    }
    let mut found = Vec::new();
    for body in reading.bodies() {
        let page = serde_json::from_str::<Value>(body).unwrap_or_default();
        let listed = page["attestations"]
            .as_array()
            .ok_or("github's answer holds no list of attestations")?;
        for attestation in listed {
            found.push(
                statement(&attestation["bundle"])
                    .ok_or("an attestation holds no in-toto statement divinate can read")?,
            );
        }
    }
    Ok(found)
}

/// what the in-toto statement of a sigstore bundle says. its signature is
/// not checked.
fn statement(bundle: &Value) -> Option<Value> {
    let envelope = &bundle["dsseEnvelope"];
    if envelope["payloadType"] != "application/vnd.in-toto+json" {
        return None;
    }
    let payload = base64(envelope["payload"].as_str()?)?;
    let statement = serde_json::from_slice::<Value>(&payload).ok()?;
    let predicate_type = statement["predicateType"].as_str()?;
    let subjects = statement["subject"]
        .as_array()?
        .iter()
        .map(|subject| subject["name"].clone())
        .collect::<Vec<_>>();
    let mut said = json!({ "predicate_type": predicate_type, "subjects": subjects });
    if predicate_type == SLSA_PROVENANCE_V1 {
        let definition = &statement["predicate"]["buildDefinition"];
        let workflow = &definition["externalParameters"]["workflow"];
        let source = definition["resolvedDependencies"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|dependency| dependency["digest"]["gitCommit"].is_string());
        said["builder"] = statement["predicate"]["runDetails"]["builder"]["id"].clone();
        said["workflow"] = if workflow.is_object() {
            json!({
                "repository": workflow["repository"],
                "ref": workflow["ref"],
                "path": workflow["path"],
            })
        } else {
            Value::Null
        };
        said["source"] = source.map_or(Value::Null, |dependency| {
            json!({ "uri": dependency["uri"], "commit": dependency["digest"]["gitCommit"] })
        });
    }
    Some(said)
}

/// standard base64, as a dsse envelope carries its payload.
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in text.trim_end_matches('=').bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from(buffer >> bits).ok()?);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_sha256_checksum_is_looked_up() {
        let hex = "ffaa8ec6abb740226f0c6cb714bb2773ec66fcc32b4278318bbf7ebc7ae29903";
        let asset = |digest: Value| json!({ "name": "a", "digest": digest });
        assert_eq!(
            checksum(&asset(json!(format!("sha256:{hex}")))),
            Some(format!("sha256:{hex}").as_str())
        );
        for refused in [
            json!(null),
            json!("sha256:aa"),
            json!(format!("sha512:{hex}")),
            json!(format!("sha256:{}", hex.to_uppercase())),
            json!(format!("sha256:{hex}/../x")),
        ] {
            assert_eq!(checksum(&asset(refused.clone())), None, "{refused}");
        }
    }

    #[test]
    fn base64_decodes_with_and_without_padding() {
        assert_eq!(base64("OnBhdA==").as_deref(), Some(&b":pat"[..]));
        assert_eq!(base64("YWI").as_deref(), Some(&b"ab"[..]));
        assert_eq!(base64("").as_deref(), Some(&b""[..]));
        assert_eq!(base64("a-b_"), None);
    }

    #[test]
    fn an_attestation_that_is_not_provenance_is_recorded_by_its_type_and_subjects() {
        let payload = "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW1lIjoiYSJ9XSwicHJlZGljYXRlVHlwZSI6Imh0dHBzOi8vc3BkeC5kZXYvRG9jdW1lbnQvdjIuMyJ9";
        let bundle = |payload_type: &str| json!({ "dsseEnvelope": { "payloadType": payload_type, "payload": payload } });
        assert_eq!(
            statement(&bundle("application/vnd.in-toto+json")),
            Some(json!({ "predicate_type": "https://spdx.dev/Document/v2.3", "subjects": ["a"] }))
        );
        assert_eq!(statement(&bundle("text/plain")), None);
    }
}
