//! releases: what a repository gave out, what was attached to it, what the
//! attestations of each attached file say, the run that built each file, and
//! the commit it was made from.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::capture::{
    ANNOTATED_TAG, ATTESTATIONS, COMPARISON, PROTECTED_BRANCHES, RELEASES, TAG, WORKFLOW_RUN,
};
use super::facts;
use super::work::{actor, unread_targets};
use crate::error::Result;
use crate::model::{aspect, kind, Entity};
use crate::source::build::{all, cite, find, items, list, object_id, Span};
use crate::source::work::{self, Commit, Contains, Release, Work};
use crate::transcript::{Termination, Transcript};

const SLSA_PROVENANCE: &str = "https://slsa.dev/provenance/";
const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
/// how many annotated tags are followed from a release's tag to its commit.
pub(super) const DEREFERENCES: usize = 4;

/// what a tag, or an annotated tag, points to.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Target {
    Commit(String),
    Tag(String),
    Other(String),
}

/// a workflow run on github, or one attempt of it, as a provenance names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Run {
    /// `{owner}/{repository}`.
    repository: String,
    id: u64,
    attempt: Option<u64>,
}

impl Run {
    /// the run an invocation id names, when it is
    /// `https://github.com/{owner}/{repository}/actions/runs/{id}`, with or
    /// without `/attempts/{attempt}`.
    pub(super) fn parse(invocation: &str) -> Option<Self> {
        let path = invocation.strip_prefix("https://github.com/")?;
        let (owner, repository, id, attempt) = match path.split('/').collect::<Vec<_>>().as_slice()
        {
            [owner, repository, "actions", "runs", id] => (*owner, *repository, *id, None),
            [owner, repository, "actions", "runs", id, "attempts", attempt] => {
                (*owner, *repository, *id, Some(*attempt))
            }
            _ => return None,
        };
        if !login(owner) || !repository_name(repository) {
            return None;
        }
        Some(Self {
            repository: format!("{owner}/{repository}"),
            id: number(id)?,
            attempt: match attempt {
                Some(attempt) => Some(number(attempt)?),
                None => None,
            },
        })
    }

    /// the path of its reading under the api's origin.
    pub(super) fn path(&self) -> String {
        let run = format!("/repos/{}/actions/runs/{}", self.repository, self.id);
        match self.attempt {
            Some(attempt) => format!("{run}/attempts/{attempt}"),
            None => run,
        }
    }

    /// the parameters its reading is kept under.
    pub(super) fn parameters(&self) -> Vec<(&'static str, String)> {
        let mut parameters = vec![
            ("repository", self.repository.clone()),
            ("run", self.id.to_string()),
        ];
        parameters.extend(self.attempt.map(|attempt| ("attempt", attempt.to_string())));
        parameters
    }

    fn read_by(&self, reading: &Transcript) -> bool {
        let parameters = self.parameters();
        reading.contents.parameters.len() == parameters.len()
            && parameters
                .iter()
                .all(|(name, value)| reading.parameter(name) == Some(value))
    }
}

/// whether a name is a github account's: letters, digits, and hyphens, not
/// starting with a hyphen.
pub(super) fn login(name: &str) -> bool {
    (1..=39).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// whether a name is a github repository's: letters, digits, `.`, `-`, and
/// `_`, other than `.` and `..`.
pub(super) fn repository_name(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// a positive decimal number without leading zeros.
pub(super) fn number(text: &str) -> Option<u64> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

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

/// the runs the provenance attestations of one reading name, each once.
pub(super) fn runs(reading: &Transcript) -> BTreeSet<Run> {
    provenances(reading)
        .unwrap_or_default()
        .iter()
        .flatten()
        .filter_map(|invocation| Run::parse(invocation))
        .collect()
}

/// the tags of the releases of the period, each once.
pub(super) fn tags(listing: &Transcript) -> BTreeSet<String> {
    published(listing)
        .iter()
        .filter_map(|release| release["tag_name"].as_str())
        .map(str::to_owned)
        .collect()
}

/// what a reading of a tag or an annotated tag says it points to. a sha that
/// is not a git object id is not followed.
pub(super) fn target(reading: &Transcript) -> Option<Target> {
    if !matches!(reading.contents.termination, Termination::Exhausted) {
        return None;
    }
    let body = serde_json::from_str::<Value>(reading.bodies().next()?).ok()?;
    let sha = body["object"]["sha"]
        .as_str()
        .filter(|sha| object_id(sha))?;
    Some(match body["object"]["type"].as_str()? {
        "commit" => Target::Commit(sha.to_owned()),
        "tag" => Target::Tag(sha.to_owned()),
        other => Target::Other(other.to_owned()),
    })
}

/// derive the releases of one repository published in the period, what the
/// attestations of their attached files say, the run that built each file,
/// and the commit each was made from with whether each branch read holds it.
pub(super) fn derive(
    repository: &Entity,
    branches: &[Entity],
    transcripts: &[Transcript],
    work: &mut Work,
) -> Result<()> {
    let Some(listing) = find(transcripts, RELEASES) else {
        return Ok(());
    };
    let missing = unread_targets(transcripts);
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
        let (files, mut from) = built(attached, transcripts);
        from.insert(0, listing);
        // the signatures of the attestations are not checked.
        let built = json!({ "signatures_checked": false, "files": files });
        work.build(&id, built, &from)?;
        let mut commit = made_from(tag, repository, branches, missing.as_ref(), transcripts);
        commit.from.insert(0, listing);
        work.commit(kind::RELEASE, &id, commit)?;
    }
    work.population(kind::RELEASE, aspect::RELEASES, &[listing])
}

/// the commit a release's tag points to and, for each branch read, whether
/// its history holds that commit, with the readings that said so.
fn made_from<'a>(
    tag: &str,
    repository: &Entity,
    branches: &[Entity],
    unread: Option<&(String, &'a Transcript)>,
    transcripts: &'a [Transcript],
) -> Commit<'a> {
    let mut from = Vec::new();
    let commit = resolved(tag, transcripts, &mut from).map(|commit| {
        let mut made = holding(
            &commit,
            repository,
            branches,
            unread,
            transcripts,
            &mut from,
        );
        made["tag"] = tag.into();
        made
    });
    Commit { commit, from }
}

/// a commit with, for each branch read, whether its history holds it, and what
/// is known of the other protected branches where none of those read is known to
/// be protected and hold it, adding the readings that said so to `from`.
/// `unread` is why a branch may be missing from those read, with the reading.
pub(super) fn holding<'a>(
    commit: &str,
    repository: &Entity,
    branches: &[Entity],
    unread: Option<&(String, &'a Transcript)>,
    transcripts: &'a [Transcript],
    from: &mut Vec<&'a Transcript>,
) -> Value {
    let compared = (COMPARISON, contains as Contains);
    let held = work::holding(commit, repository, branches, compared, transcripts, from);
    let mut made = json!({ "commit": commit, "branches": held });
    let mut gaps = Vec::new();
    if let Some((reason, reading)) = unread {
        cite(from, reading);
        gaps.push(reason.clone());
    }
    if undecided(commit, transcripts) {
        match protecting(commit, &branches_named(&made), transcripts, from) {
            Ok(names) => made["protected_branches"] = json!(names),
            Err(reason) => gaps.push(reason),
        }
    }
    if !gaps.is_empty() {
        made["gap"] = gaps.join("; ").into();
    }
    made
}

/// the names of the branches whose settings were read, of what is known of a commit.
fn branches_named(made: &Value) -> BTreeSet<&str> {
    let branches = made["branches"].as_array().into_iter().flatten();
    branches
        .filter_map(|branch| branch["name"].as_str())
        .collect()
}

/// each branch compared with a commit, with the comparison.
fn compared<'a, 'c>(
    commit: &'c str,
    transcripts: &'a [Transcript],
) -> impl Iterator<Item = (&'a str, &'a Transcript)> + use<'a, 'c> {
    all(transcripts, COMPARISON)
        .filter(move |reading| reading.parameter("commit") == Some(commit))
        .filter_map(|reading| Some((reading.parameter("branch")?, reading)))
}

/// whether no branch whose settings were read is known to be protected and to
/// hold a commit.
pub(super) fn undecided(commit: &str, transcripts: &[Transcript]) -> bool {
    !compared(commit, transcripts).any(|(branch, reading)| {
        facts::protected(branch, transcripts) && contains(reading) == Ok(true)
    })
}

/// the branches github lists as protected, or why they are not known.
fn protected(transcripts: &[Transcript]) -> std::result::Result<BTreeSet<String>, String> {
    let listing = find(transcripts, PROTECTED_BRANCHES).ok_or("it was not read")?;
    if let Some(reason) = listing.contents.termination.gap() {
        return Err(reason);
    }
    let named = |branch: &Value| {
        let name = branch["name"].as_str()?.to_owned();
        Some((name, branch["protected"].as_bool()?))
    };
    let branches = list(listing)
        .ok()
        .and_then(|branches| branches.iter().map(named).collect::<Option<Vec<_>>>())
        .ok_or("github's answer is no list of branches")?;
    let protected = branches.into_iter().filter(|(_, protected)| *protected);
    Ok(protected.map(|(name, _)| name).collect())
}

/// the listed protected branches a commit is still to be compared with: none
/// when one of them is known to hold it.
pub(super) fn uncompared(commit: &str, transcripts: &[Transcript]) -> BTreeSet<String> {
    let mut names = protected(transcripts).unwrap_or_default();
    for (branch, reading) in compared(commit, transcripts) {
        if names.remove(branch) && contains(reading) == Ok(true) {
            return BTreeSet::new();
        }
    }
    names
}

/// the listed protected branches known to hold a commit, or why one may be
/// missing, adding the readings that said so to `from`. `read` names the
/// branches whose comparison is told elsewhere.
fn protecting<'a>(
    commit: &str,
    read: &BTreeSet<&str>,
    transcripts: &'a [Transcript],
    from: &mut Vec<&'a Transcript>,
) -> std::result::Result<Vec<String>, String> {
    for listing in all(transcripts, PROTECTED_BRANCHES) {
        cite(from, listing);
    }
    let names = protected(transcripts)
        .map_err(|reason| format!("the list of protected branches is not known: {reason}"))?;
    let (mut holding, mut unknown) = (Vec::new(), Vec::new());
    for name in names {
        let comparison = compared(commit, transcripts).find(|(branch, _)| *branch == name);
        let holds = comparison.map_or_else(
            || Err("it was not compared".to_owned()),
            |(_, reading)| {
                cite(from, reading);
                contains(reading)
            },
        );
        match holds {
            Ok(true) => holding.push(name),
            Err(reason) if !read.contains(name.as_str()) => unknown.push((name, reason)),
            _ => {}
        }
    }
    match unknown.first() {
        Some((_, reason)) if holding.is_empty() => {
            let names = unknown.iter().map(|(name, _)| name.as_str());
            let names = names.collect::<Vec<_>>().join(", ");
            Err(format!(
                "whether the protected {names} holds the commit is not known: {reason}"
            ))
        }
        _ => Ok(holding),
    }
}

/// the commit a tag points to, through its annotated tags, or why it is not known.
fn resolved<'a>(
    tag: &str,
    transcripts: &'a [Transcript],
    from: &mut Vec<&'a Transcript>,
) -> std::result::Result<String, String> {
    let mut reading = all(transcripts, TAG)
        .find(|reading| reading.parameter("tag") == Some(tag))
        .ok_or("its tag was not read")?;
    for followed in 0..=DEREFERENCES {
        from.push(reading);
        if let Some(reason) = reading.contents.termination.gap() {
            return Err(reason);
        }
        match target(reading).ok_or("github's answer names no object the tag points to")? {
            Target::Commit(commit) => return Ok(commit),
            Target::Other(kind) => return Err(format!("the tag points to a {kind}, not a commit")),
            Target::Tag(object) if followed < DEREFERENCES => {
                reading = all(transcripts, ANNOTATED_TAG)
                    .find(|reading| {
                        reading.parameter("tag") == Some(tag)
                            && reading.parameter("object") == Some(object.as_str())
                    })
                    .ok_or_else(|| format!("the annotated tag {object} was not read"))?;
            }
            Target::Tag(_) => {}
        }
    }
    Err(format!(
        "the tag points through more than {DEREFERENCES} annotated tags"
    ))
}

/// whether a comparison of a branch with a commit says the branch's history
/// holds the commit, or why that is not known. github compares no histories
/// that have nothing in common, and says so.
pub(super) fn contains(comparison: &Transcript) -> std::result::Result<bool, String> {
    if let Termination::NotFound { diagnostic } = &comparison.contents.termination {
        if diagnostic.contains("No common ancestor between") {
            return Ok(false);
        }
    }
    if let Some(reason) = comparison.contents.termination.gap() {
        return Err(reason);
    }
    let body = comparison
        .bodies()
        .next()
        .and_then(|body| serde_json::from_str::<Value>(body).ok())
        .unwrap_or_default();
    match body["status"].as_str() {
        Some("behind" | "identical") => Ok(true),
        Some("ahead" | "diverged") => Ok(false),
        _ => Err("github's comparison has no status divinate knows".into()),
    }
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

/// per attached file, the runs its provenance attestations name and how each
/// ended, or why that is not known, with the readings that said so.
fn built<'a>(assets: &[Value], transcripts: &'a [Transcript]) -> (Vec<Value>, Vec<&'a Transcript>) {
    let mut files = Vec::new();
    let mut read = Vec::new();
    for asset in assets {
        let mut file = json!({ "name": asset["name"], "digest": asset["digest"] });
        match runs_of(asset, transcripts, &mut read) {
            Ok(runs) => file["runs"] = Value::Array(runs),
            Err(reason) => file["gap"] = Value::String(reason),
        }
        files.push(file);
    }
    (files, read)
}

/// the runs the provenance attestations of one attached file name, each once.
fn runs_of<'a>(
    asset: &Value,
    transcripts: &'a [Transcript],
    read: &mut Vec<&'a Transcript>,
) -> std::result::Result<Vec<Value>, String> {
    let digest = checksum(asset).ok_or(
        "its attestations could not be read: github gave no sha-256 checksum to look them up by",
    )?;
    let reading = all(transcripts, ATTESTATIONS)
        .find(|reading| reading.parameter("digest") == Some(digest))
        .ok_or("its attestations were not read")?;
    cite(read, reading);
    let invocations = provenances(reading)
        .map_err(|reason| format!("its attestations could not be read: {reason}"))?;
    if invocations.is_empty() {
        return Err("it has no provenance attestation".into());
    }
    let mut runs = Vec::new();
    for invocation in invocations {
        let run = match invocation.as_deref().map(|text| (text, Run::parse(text))) {
            None => json!({ "gap": "its provenance names no run" }),
            Some((text, None)) => json!({
                "invocation": text,
                "gap": "its provenance names a run that is not a github actions run divinate reads",
            }),
            Some((_, Some(run))) => ran(&run, transcripts, read),
        };
        if !runs.contains(&run) {
            runs.push(run);
        }
    }
    Ok(runs)
}

/// how one run ended, as its reading says, or why that is not known.
fn ran<'a>(run: &Run, transcripts: &'a [Transcript], read: &mut Vec<&'a Transcript>) -> Value {
    let mut entry = json!({ "repository": run.repository, "id": run.id, "attempt": run.attempt });
    let Some(reading) = all(transcripts, WORKFLOW_RUN).find(|reading| run.read_by(reading)) else {
        entry["gap"] = "the run was not read".into();
        return entry;
    };
    cite(read, reading);
    if let Some(reason) = reading.contents.termination.gap() {
        entry["gap"] = reason.into();
        return entry;
    }
    let body = reading
        .bodies()
        .next()
        .and_then(|body| serde_json::from_str::<Value>(body).ok())
        .unwrap_or_default();
    if !body["status"].is_string() {
        entry["gap"] = "github's answer is not a workflow run divinate can read".into();
        return entry;
    }
    for (field, from) in [
        ("workflow", "path"),
        ("event", "event"),
        ("head_sha", "head_sha"),
        ("status", "status"),
        ("conclusion", "conclusion"),
    ] {
        entry[field] = body[from].clone();
    }
    entry
}

/// what the attestations of one reading say.
fn attestations(reading: &Transcript) -> std::result::Result<Vec<Value>, String> {
    in_toto(reading)?
        .iter()
        .map(|found| {
            summary(found).ok_or_else(|| {
                "an attestation holds no in-toto statement divinate can read".to_owned()
            })
        })
        .collect()
}

/// the in-toto statements of one reading's attestations. github answers 404
/// when it keeps none for the file. a 404 after a page was read is a gap.
fn in_toto(reading: &Transcript) -> std::result::Result<Vec<Value>, String> {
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
                carried(&attestation["bundle"])
                    .ok_or("an attestation holds no in-toto statement divinate can read")?,
            );
        }
    }
    Ok(found)
}

/// for each slsa provenance attestation of one reading, the invocation id it
/// names its run by, if any.
fn provenances(reading: &Transcript) -> std::result::Result<Vec<Option<String>>, String> {
    let found = in_toto(reading)?;
    if found.iter().any(|statement| summary(statement).is_none()) {
        return Err("an attestation holds no in-toto statement divinate can read".into());
    }
    Ok(found
        .iter()
        .filter(|statement| {
            statement["predicateType"]
                .as_str()
                .is_some_and(|kind| kind.starts_with(SLSA_PROVENANCE))
        })
        .map(|statement| {
            statement["predicate"]["runDetails"]["metadata"]["invocationId"]
                .as_str()
                .map(str::to_owned)
        })
        .collect())
}

/// the in-toto statement a sigstore bundle carries. its signature is not checked.
fn carried(bundle: &Value) -> Option<Value> {
    let envelope = &bundle["dsseEnvelope"];
    if envelope["payloadType"] != "application/vnd.in-toto+json" {
        return None;
    }
    serde_json::from_slice::<Value>(&base64(envelope["payload"].as_str()?)?).ok()
}

/// what an in-toto statement says.
fn summary(statement: &Value) -> Option<Value> {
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
    fn only_a_github_actions_run_is_parsed_from_an_invocation_id() {
        let run = |repository: &str, id: u64, attempt: Option<u64>| Run {
            repository: repository.into(),
            id,
            attempt,
        };
        let parsed = Run::parse(
            "https://github.com/cyberwitchery/unsafe-budget/actions/runs/47525035223/attempts/1",
        );
        assert_eq!(
            parsed,
            Some(run("cyberwitchery/unsafe-budget", 47_525_035_223, Some(1)))
        );
        assert_eq!(
            parsed.unwrap().path(),
            "/repos/cyberwitchery/unsafe-budget/actions/runs/47525035223/attempts/1"
        );
        let unattempted = Run::parse("https://github.com/o-1/a.b_c/actions/runs/7").unwrap();
        assert_eq!(unattempted, run("o-1/a.b_c", 7, None));
        assert_eq!(unattempted.path(), "/repos/o-1/a.b_c/actions/runs/7");
        for refused in [
            "https://ghe.example.com/o/r/actions/runs/1",
            "http://github.com/o/r/actions/runs/1",
            "https://github.com.example.com/o/r/actions/runs/1",
            "https://github.com@example.com/o/r/actions/runs/1",
            "https://github.com/o/r/actions/runs/1x",
            "https://github.com/o/r/actions/runs/+1",
            "https://github.com/o/r/actions/runs/-1",
            "https://github.com/o/r/actions/runs/01",
            "https://github.com/o/r/actions/runs/",
            "https://github.com/o/r/actions/runs/99999999999999999999",
            "https://github.com/o/r/actions/runs/1/attempts/a",
            "https://github.com/o/r/actions/runs/1/attempts/0",
            "https://github.com/o/r/actions/runs/1/attempts/",
            "https://github.com/o/r/actions/runs/1/jobs/2",
            "https://github.com/o/r/actions/runs/1/",
            "https://github.com/o/r/actions/runs/1?x=1",
            "https://github.com/o/r/actions/runs/1#x",
            "https://github.com/o/../actions/runs/1",
            "https://github.com/o/./actions/runs/1",
            "https://github.com/o/r%2Fx/actions/runs/1",
            "https://github.com/-o/r/actions/runs/1",
            "https://github.com//r/actions/runs/1",
            "https://github.com/o/r/actions/runs/1/attempts/1/x",
        ] {
            assert_eq!(Run::parse(refused), None, "{refused}");
        }
        let long = format!("https://github.com/{}/r/actions/runs/1", "o".repeat(40));
        assert_eq!(Run::parse(&long), None);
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
        let statement = |payload_type| carried(&bundle(payload_type)).as_ref().and_then(summary);
        assert_eq!(
            statement("application/vnd.in-toto+json"),
            Some(json!({ "predicate_type": "https://spdx.dev/Document/v2.3", "subjects": ["a"] }))
        );
        assert_eq!(statement("text/plain"), None);
    }
}
