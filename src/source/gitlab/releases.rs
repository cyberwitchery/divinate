//! releases: what a project gave out, what was attached to it, the pipeline
//! that built each file, and the commit it was made from.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::capture::{
    HOLDERS, MERGED, MERGE_BASE, ORIGIN, PACKAGES, PACKAGE_FILES, PROTECTED_BRANCHES, RELEASES,
};
use super::facts::wildcard_matches;
use super::work::actor;
use crate::error::Result;
use crate::model::{aspect, kind, Entity};
use crate::source::build::{all, cite, find, items, list, object_id, peek, Span};
use crate::source::reading::percent_decode;
use crate::source::work::{self, Commit, Contains, Release, Work};
use crate::transcript::{Termination, Transcript};

/// how a reading of a merge base ends when the two histories share no commit.
const NO_MERGE_BASE: &str = "HTTP 404: 404 Merge Base Not Found";

/// the releases of a listing released in its period. one dated in the future
/// is left out.
fn released(listing: &Transcript) -> Vec<Value> {
    let period = Span::of(listing);
    items(listing)
        .into_iter()
        .filter(|release| {
            release["tag_name"].is_string()
                && release["upcoming_release"] != Value::Bool(true)
                && period.holds(&release["released_at"])
        })
        .collect()
}

/// the commit gitlab lists for a release. it is left out for a credential that
/// may not read the code.
fn listed_commit(release: &Value) -> Option<&str> {
    let commit = release["commit"]["id"].as_str();
    commit.filter(|sha| object_id(sha))
}

/// the commits the releases of the period were made from, each once.
pub(super) fn commits(listing: &Transcript) -> BTreeSet<String> {
    released(listing)
        .iter()
        .filter_map(listed_commit)
        .map(str::to_owned)
        .collect()
}

/// the package, the version, and the file a link names, when it is to a
/// generic package of the project. a file can be in a directory of it.
fn packaged(link: &Value, releases: &Transcript, project_id: u64) -> Option<[String; 3]> {
    let path = link["url"].as_str()?.strip_prefix(ORIGIN)?;
    let segments = path.split('/').collect::<Vec<_>>();
    let ["", "api", "v4", "projects", project, "packages", "generic", package, version, file @ ..] =
        &segments[..]
    else {
        return None;
    };
    let (project, id) = (percent_decode(project)?, project_id.to_string());
    let path = releases.contents.subject.strip_prefix("gitlab:")?;
    if project != id && !project.eq_ignore_ascii_case(path) {
        return None;
    }
    let file = file.iter().map(|part| plain(part));
    let file = file.collect::<Option<Vec<_>>>()?.join("/");
    (!file.is_empty()).then_some([plain(package)?, plain(version)?, file])
}

/// the name one segment of a link's path stands for, when it is a plain one.
fn plain(segment: &str) -> Option<String> {
    let name = percent_decode(segment).filter(|_| !segment.contains(['?', '#']))?;
    let refused = |character: char| character == '/' || character.is_control();
    (!matches!(name.as_str(), "" | "." | "..") && !name.contains(refused)).then_some(name)
}

fn links(release: &Value) -> &[Value] {
    let links = release["assets"]["links"].as_array();
    links.map_or(&[], Vec::as_slice)
}

/// the names and versions of the packages the releases of the period link to,
/// each once.
pub(super) fn packages(listing: &Transcript, project_id: u64) -> BTreeSet<[String; 2]> {
    released(listing)
        .iter()
        .flat_map(links)
        .filter_map(|link| packaged(link, listing, project_id))
        .map(|[package, version, _]| [package, version])
        .collect()
}

/// the id of the package a listing was asked for, or why it is not known.
/// gitlab also lists packages whose names only contain the one asked for.
pub(super) fn package(listing: &Transcript) -> std::result::Result<String, String> {
    if let Some(reason) = listing.contents.termination.gap() {
        return Err(format!("its package could not be read: {reason}"));
    }
    let ids = items(listing)
        .iter()
        .filter(|package| package["name"].as_str() == listing.parameter("package"))
        .filter(|package| package["version"].as_str() == listing.parameter("version"))
        .filter_map(|package| package["id"].as_u64())
        .collect::<Vec<_>>();
    match ids[..] {
        [id] => Ok(id.to_string()),
        [] => Err("gitlab lists no such package".into()),
        _ => Err("gitlab lists several such packages".into()),
    }
}

/// the file a link is to, as gitlab lists it in its package, or why it is not
/// known, adding the readings that said so to `from`.
fn linked<'a>(
    [package_name, version, name]: &[String; 3],
    transcripts: &'a [Transcript],
    from: &mut Vec<&'a Transcript>,
) -> std::result::Result<Value, String> {
    let listing = all(transcripts, PACKAGES)
        .filter(|listing| listing.parameter("package") == Some(package_name))
        .find(|listing| listing.parameter("version") == Some(version))
        .ok_or("its package was not read")?;
    cite(from, listing);
    let id = package(listing)?;
    let files = all(transcripts, PACKAGE_FILES)
        .find(|files| files.parameter("package") == Some(&id))
        .ok_or("the files of its package were not read")?;
    cite(from, files);
    if let Some(reason) = files.contents.termination.gap() {
        return Err(format!(
            "the files of its package could not be read: {reason}"
        ));
    }
    // a name with a directory is listed encoded. of several files with one
    // name, the link serves the newest.
    let listed = |file: &Value| percent_decode(file["file_name"].as_str()?);
    items(files)
        .into_iter()
        .filter(|file| listed(file).as_ref() == Some(name))
        .max_by_key(|file| file["id"].as_u64())
        .ok_or_else(|| "gitlab lists no such file in its package".into())
}

/// one attached file, with its checksum and the pipelines that uploaded it, or
/// why they are not known.
fn built(link: &Value, file: std::result::Result<Value, String>) -> Value {
    let mut entry = json!({ "name": link["name"], "digest": null });
    let runs = file.and_then(|file| {
        if let Some(checksum) = file["file_sha256"].as_str() {
            entry["digest"] = format!("sha256:{checksum}").into();
        }
        let pipelines = file["pipelines"]
            .as_array()
            .filter(|found| !found.is_empty());
        let pipelines = pipelines.ok_or("gitlab lists no pipeline for it")?;
        Ok(pipelines.iter().map(run).collect::<Vec<_>>())
    });
    match runs {
        Ok(runs) => entry["runs"] = runs.into(),
        Err(reason) => entry["gap"] = reason.into(),
    }
    entry
}

/// a pipeline as a run. gitlab's own word for how it ended is the conclusion,
/// and for where it stands the status.
fn run(pipeline: &Value) -> Value {
    let url = pipeline["web_url"].as_str();
    let path = url.and_then(|url| url.strip_prefix(ORIGIN)?.strip_prefix('/'));
    let project = path.and_then(|path| path.split_once("/-/"));
    let status = pipeline["status"].as_str();
    let ended = status.filter(|word| ["success", "failed", "canceled", "skipped"].contains(word));
    let mut run = json!({
        "repository": project.map(|(path, _)| path),
        "id": pipeline["id"],
        "event": pipeline["source"],
        "head_sha": pipeline["sha"],
        "status": ended.map_or(status, |_| Some("completed")),
        "conclusion": ended,
    });
    if status.is_none() {
        run["gap"] = "gitlab does not say how the pipeline ended".into();
    }
    run
}

/// derive the releases of one project released in the period, what built their
/// files, and the commit each was made from. gitlab names a release by its tag,
/// and lists the links attached to it.
pub(super) fn derive(
    project: &Entity,
    project_id: u64,
    branches: &[Entity],
    transcripts: &[Transcript],
    work: &mut Work,
) -> Result<()> {
    let Some(listing) = find(transcripts, RELEASES) else {
        return Ok(());
    };
    for release in released(listing) {
        let (Some(tag), Some(released_at)) = (
            release["tag_name"].as_str(),
            release["released_at"].as_str(),
        ) else {
            continue;
        };
        let assets = links(&release)
            .iter()
            .map(|link| json!({ "name": link["name"], "kind": link["link_type"] }))
            .collect();
        let id = format!("{project_id}/{tag}");
        work.release(
            Release {
                id: id.clone(),
                name: format!("{} release {tag}", project.name),
                tag: release["tag_name"].clone(),
                title: release["name"].clone(),
                prerelease: Value::Null,
                published_at: released_at.to_owned(),
                author: actor(&release["author"]),
                assets,
            },
            aspect::RELEASES,
            listing,
        )?;
        let mut from = vec![listing];
        let files = links(&release).iter().map(|link| {
            let file = packaged(link, listing, project_id)
                .ok_or_else(|| {
                    "its link is not one divinate can follow to a generic package of the project"
                        .to_owned()
                })
                .and_then(|named| linked(&named, transcripts, &mut from));
            built(link, file)
        });
        let files = files.collect::<Vec<_>>();
        work.build(&id, json!({ "files": files }), &from)?;
        let mut from = vec![listing];
        let commit = listed_commit(&release)
            .ok_or_else(|| "gitlab does not say which commit it was made from".to_owned())
            .map(|commit| {
                let asked = (MERGE_BASE, contains as Contains);
                let held = work::holding(commit, project, branches, asked, transcripts, &mut from);
                let mut made = json!({ "tag": tag, "commit": commit, "branches": held });
                complete(&mut made, commit, transcripts, &mut from);
                made
            });
        work.commit(kind::RELEASE, &id, Commit { commit, from })?;
    }
    work.population(kind::RELEASE, aspect::RELEASES, &[listing])
}

/// the names and wildcards of the project's protected branches, when the whole
/// list of them was read.
fn protected(transcripts: &[Transcript]) -> Vec<String> {
    find(transcripts, PROTECTED_BRANCHES)
        .filter(|rules| rules.contents.termination.gap().is_none())
        .map(items)
        .unwrap_or_default()
        .iter()
        .filter_map(|rule| rule["name"].as_str().map(str::to_owned))
        .collect()
}

/// whether a protected branch may hold a commit although none of those compared
/// with it is known to: a wildcard can match others, and a name may not have
/// been compared.
pub(super) fn undecided(commit: &str, transcripts: &[Transcript]) -> bool {
    let rules = protected(transcripts);
    let compared = all(transcripts, MERGE_BASE)
        .filter(|reading| reading.parameter("commit") == Some(commit))
        .filter_map(|reading| Some((reading.parameter("branch")?, contains(reading).ok()?)))
        .collect::<Vec<_>>();
    let kept = compared
        .iter()
        .any(|(branch, holds)| *holds && rules.iter().any(|rule| wildcard_matches(rule, branch)));
    let settled = |rule: &String| compared.iter().any(|(branch, _)| branch == rule);
    !kept && rules.iter().any(|rule| !settled(rule))
}

/// the branches gitlab lists as holding a commit, or why they are not known.
fn holders(listing: &Transcript) -> std::result::Result<BTreeSet<String>, String> {
    if let Some(reason) = listing.contents.termination.gap() {
        return Err(reason);
    }
    let name = |branch: &Value| branch["name"].as_str().map(str::to_owned);
    list(listing)
        .ok()
        .and_then(|branches| branches.iter().map(name).collect())
        .ok_or_else(|| "gitlab's answer is no list of branches".into())
}

/// add to what is known of a release's commit the protected branches among all
/// those that hold it, where they were asked for, and why a branch may be
/// missing, adding the readings that said so to `from`.
fn complete<'a>(
    made: &mut Value,
    commit: &str,
    transcripts: &'a [Transcript],
    from: &mut Vec<&'a Transcript>,
) {
    let mut gaps = Vec::new();
    if let Some(merged) = find(transcripts, MERGED) {
        if let Some(reason) = merged.contents.termination.gap() {
            cite(from, merged);
            gaps.push(format!(
                "the branches something was merged into could not be read: {reason}"
            ));
        }
    }
    if undecided(commit, transcripts) {
        let rules = protected(transcripts);
        for reading in all(transcripts, PROTECTED_BRANCHES) {
            cite(from, reading);
        }
        let names = all(transcripts, HOLDERS)
            .find(|reading| reading.parameter("commit") == Some(commit))
            .ok_or_else(|| "it was not read".to_owned())
            .and_then(|reading| {
                cite(from, reading);
                holders(reading)
            });
        match names {
            Ok(mut names) => {
                names.retain(|name| rules.iter().any(|rule| wildcard_matches(rule, name)));
                made["protected_branches"] = json!(names);
            }
            Err(reason) => gaps.push(format!(
                "the list of the branches that hold it is not known: {reason}"
            )),
        }
    }
    if !gaps.is_empty() {
        made["gap"] = gaps.join("; ").into();
    }
}

/// whether the newest commit a branch and a commit have in common is that
/// commit, so that the branch's history holds it, or why that is not known.
fn contains(common: &Transcript) -> std::result::Result<bool, String> {
    match &common.contents.termination {
        Termination::Exhausted => {}
        Termination::NotFound { diagnostic } if diagnostic == NO_MERGE_BASE => return Ok(false),
        other => return Err(other.gap().unwrap_or_default()),
    }
    let answer = peek(common).unwrap_or_default();
    let found = answer["id"]
        .as_str()
        .ok_or("gitlab's answer is no commit")?;
    Ok(common.parameter("commit") == Some(found))
}
