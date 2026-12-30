//! tickets and changes: gitlab's issues and merge requests, and what happened
//! to them.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::capture::{
    APPROVALS, CLOSED_BY, COMMIT, DIFFS, ISSUES, JOBS, MERGED, MERGE_REQUESTS, NOTES, PIPELINES,
    PROTECTED_BRANCHES, STATE_EVENTS,
};
use crate::error::Result;
use crate::model::{account, aspect, event, kind, relation, Entity};
use crate::parse_time;
use crate::source::build::{find, items, list, object_id, single, Span};
use crate::source::work::{Actor, Details, Happened, Item, Reference, Target, Work};
use crate::transcript::Transcript;

/// the account gitlab.com hands what a deleted one wrote. it is called `ghost1`
/// there, and `ghost` is someone's own.
const GHOST: u64 = 1_243_277;

/// the issues or merge requests a listing names, by their project-level
/// number.
pub(super) fn numbered(listing: &Transcript) -> BTreeMap<u64, Value> {
    by_number(items(listing))
}

fn by_number(items: Vec<Value>) -> BTreeMap<u64, Value> {
    items
        .into_iter()
        .filter_map(|item| Some((item["iid"].as_u64()?, item)))
        .collect()
}

/// the pipelines a merge request's listing holds that ran for it. gitlab
/// lists every pipeline on the commits of the source branch, and one that a
/// schedule started says nothing of the merge request.
fn own_pipelines(listing: &Transcript) -> Vec<Value> {
    items(listing)
        .into_iter()
        .filter(|pipeline| pipeline["source"] != "schedule")
        .collect()
}

/// what a pipeline ran on when that was no commit of the merge request:
/// `merge` for the merge request merged into its target, and `train` for the
/// same behind the others of a merge train.
fn merge_result(pipeline: &Value) -> Option<&str> {
    let (_, what) = pipeline["ref"]
        .as_str()?
        .strip_prefix("refs/merge-requests/")?
        .split_once('/')?;
    matches!(what, "merge" | "train").then_some(what)
}

/// the commits gitlab made to run a merge request's pipelines on. their
/// parents say which commit of the merge request each was made from.
pub(super) fn made(listing: &Transcript) -> BTreeSet<String> {
    own_pipelines(listing)
        .iter()
        .filter(|pipeline| merge_result(pipeline).is_some())
        .filter_map(|pipeline| pipeline["sha"].as_str())
        .filter(|sha| object_id(sha))
        .map(str::to_owned)
        .collect()
}

/// the pipelines that ran on the newest commit of a merge request, or on a
/// merge gitlab made from it, or why that cannot be told. one on an earlier
/// commit says nothing of what was merged.
///
/// a merge train that squashes runs on a commit made from a squashed one,
/// which gitlab does not tie to the merge request. a train takes the newest
/// commit, and pipeline ids grow, so its pipeline counts when an earlier one
/// ran on the newest commit already.
pub(super) fn head_pipelines(
    change: &Value,
    listing: &Transcript,
    commits: &[&Transcript],
) -> std::result::Result<Vec<Value>, String> {
    let pipelines = own_pipelines(listing);
    if pipelines.is_empty() {
        return Ok(pipelines);
    }
    let newest = change["sha"]
        .as_str()
        .ok_or("gitlab did not say which commit is its newest")?;
    let (mut head, mut trains) = (Vec::new(), Vec::new());
    for pipeline in pipelines {
        if pipeline["sha"] == newest {
            head.push(pipeline);
            continue;
        }
        let Some(what) = merge_result(&pipeline) else {
            continue;
        };
        let commit = commits
            .iter()
            .find(|commit| commit.parameter("sha") == pipeline["sha"].as_str())
            .ok_or("a commit its pipelines ran on was not read")?;
        if let Some(reason) = commit.contents.termination.gap() {
            return Err(format!(
                "a commit its pipelines ran on could not be read ({reason})"
            ));
        }
        let made = single(commit).unwrap_or_default();
        let parents = made["parent_ids"]
            .as_array()
            .ok_or("gitlab did not say what a commit its pipelines ran on was made from")?;
        if parents.iter().any(|parent| parent == newest) {
            head.push(pipeline);
        } else if what == "train" {
            trains.push(pipeline);
        }
    }
    let first = head
        .iter()
        .filter_map(|pipeline| pipeline["id"].as_u64())
        .min();
    if first.is_none() && !trains.is_empty() {
        return Err(
            "gitlab does not say which commit a pipeline of its merge train was for".into(),
        );
    }
    trains.retain(|train| train["id"].as_u64() > first);
    head.extend(trains);
    Ok(head)
}

/// the newest of a merge request's pipelines, and the others on the same
/// commit. their jobs are read one by one.
pub(super) fn newest(pipelines: &[Value]) -> Vec<u64> {
    let newest = pipelines
        .iter()
        .max_by_key(|pipeline| pipeline["id"].as_u64());
    pipelines
        .iter()
        .filter(|pipeline| newest.is_some_and(|newest| pipeline["sha"] == newest["sha"]))
        .filter_map(|pipeline| pipeline["id"].as_u64())
        .collect()
}

/// the branches the merge requests merged in the period went into.
pub(super) fn targets(transcripts: &[Transcript]) -> BTreeSet<String> {
    find(transcripts, MERGED)
        .map(merged)
        .unwrap_or_default()
        .iter()
        .filter_map(|change| change["target_branch"].as_str().map(str::to_owned))
        .collect()
}

/// the branches the record of a project has: its default branch, and those the
/// merge requests merged in the period went into.
pub(super) fn branches(transcripts: &[Transcript]) -> BTreeSet<String> {
    let settings = find(transcripts, PROTECTED_BRANCHES);
    let Some(default) = settings.and_then(|read| read.parameter("branch")) else {
        return BTreeSet::new();
    };
    let mut names = targets(transcripts);
    names.insert(default.to_owned());
    names
}

/// the merge requests a listing says were merged in its period.
pub(super) fn merged_in_period(listing: &Transcript) -> BTreeMap<u64, Value> {
    by_number(merged(listing))
}

fn merged(listing: &Transcript) -> Vec<Value> {
    let period = Span::of(listing);
    items(listing)
        .into_iter()
        .filter(|item| period.holds(&item["merged_at"]))
        .collect()
}

/// the readings of one resource, by the name of the item they are about.
pub(super) fn by_item<'a>(
    transcripts: &'a [Transcript],
    resource: &str,
) -> BTreeMap<&'a str, Vec<&'a Transcript>> {
    let mut found = BTreeMap::<&str, Vec<&Transcript>>::new();
    for transcript in transcripts {
        if transcript.contents.resource == resource {
            found
                .entry(&transcript.contents.subject)
                .or_default()
                .push(transcript);
        }
    }
    found
}

/// derive the tickets and changes of one project, their events, the actors
/// behind them, and the links between them.
pub(super) fn derive(
    project: &Entity,
    project_id: u64,
    default_branch: Option<&str>,
    transcripts: &[Transcript],
    work: &mut Work,
) -> Result<()> {
    // what was read about each item, by the item's name and then by resource.
    let mut read = BTreeMap::<&str, BTreeMap<&str, &Transcript>>::new();
    let jobs = by_item(transcripts, JOBS);
    let commits = by_item(transcripts, COMMIT);
    for transcript in transcripts {
        let resource = transcript.contents.resource.as_str();
        if [NOTES, STATE_EVENTS, CLOSED_BY, APPROVALS, PIPELINES, DIFFS].contains(&resource) {
            read.entry(&transcript.contents.subject)
                .or_default()
                .insert(resource, transcript);
        }
    }
    // each item once, with the populations it belongs to and the listing that names it.
    let mut listed = Vec::<(Value, &'static str, Vec<&'static str>, &Transcript)>::new();
    if let Some(listing) = find(transcripts, ISSUES) {
        for issue in items(listing) {
            listed.push((issue, kind::TICKET, vec![aspect::TICKETS], listing));
        }
    }
    let opened = find(transcripts, MERGE_REQUESTS);
    if let Some(listing) = opened {
        for change in items(listing) {
            listed.push((change, kind::CHANGE, vec![aspect::CHANGES], listing));
        }
    }
    let merged_listing = find(transcripts, MERGED);
    if let Some(listing) = merged_listing {
        for change in merged(listing) {
            let known = listed
                .iter_mut()
                .find(|(known, of, ..)| *of == kind::CHANGE && known["id"] == change["id"]);
            match known {
                Some((_, _, populations, _)) => populations.push(aspect::MERGED_CHANGES),
                None => listed.push((change, kind::CHANGE, vec![aspect::MERGED_CHANGES], listing)),
            }
        }
    }
    for (item, of, populations, listing) in listed {
        let (Some(id), Some(number)) = (item["id"].as_u64(), item["iid"].as_u64()) else {
            continue;
        };
        let change = of == kind::CHANGE;
        let marker = if change { '!' } else { '#' };
        let name = format!("{}{marker}{number}", project.name);
        let details = details(
            of,
            &item,
            project_id,
            read.get(name.as_str()),
            commits.get(name.as_str()).map_or(&[][..], Vec::as_slice),
            jobs.get(name.as_str()).map_or(&[][..], Vec::as_slice),
        )?;
        let diffs = read
            .get(name.as_str())
            .and_then(|read| read.get(DIFFS).copied());
        let item = Item {
            description: item["description"].clone(),
            files: change.then(|| paths(diffs)),
            files_from: diffs.iter().map(|diffs| diffs.id.clone()).collect(),
            kind: of,
            native_kind: if change { "merge request" } else { "issue" }.into(),
            id: id.to_string(),
            name,
            number,
            title: item["title"].clone(),
            state: match item["state"].as_str() {
                Some("merged") => "merged",
                Some("closed") => "closed",
                _ => "open",
            },
            labels: item["labels"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|label| label.as_str().map(str::to_owned))
                .collect(),
            opened_at: item["created_at"].clone(),
            closed_at: item["closed_at"].clone(),
            merged_at: item["merged_at"].clone(),
            author: actor(&item["author"]),
            target: change.then(|| {
                let target = item["target_branch"].as_str();
                let read = target.and_then(|name| work.named(&format!("{}@{name}", project.name)));
                Target::new(target, default_branch, read.as_deref())
            }),
        };
        work.item(item, &populations, listing, details)?;
    }
    if let Some(listing) = find(transcripts, ISSUES) {
        work.population(kind::TICKET, aspect::TICKETS, &[listing])?;
    }
    if let Some(listing) = opened {
        work.population(kind::CHANGE, aspect::CHANGES, &[listing])?;
    }
    if let Some(listing) = merged_listing {
        work.population(kind::CHANGE, aspect::MERGED_CHANGES, &[listing])?;
    }
    Ok(())
}

/// the paths of the files a merge request touches, or why they could not be
/// read. a renamed file counts under both of its names.
fn paths(diffs: Option<&Transcript>) -> std::result::Result<Vec<String>, String> {
    let diffs = diffs.ok_or("its files were not read")?;
    if let Some(reason) = diffs.contents.termination.gap() {
        return Err(reason);
    }
    let mut paths = items(diffs)
        .iter()
        .flat_map(|file| [&file["new_path"], &file["old_path"]])
        .filter_map(|path| path.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    Ok(paths)
}

pub(super) fn actor(user: &Value) -> Option<Actor> {
    let id = user["id"].as_u64()?;
    Some(Actor {
        id: id.to_string(),
        login: user["username"].as_str()?.to_owned(),
        // gitlab leaves `bot` out of some responses, such as the approvals.
        native_kind: match user["bot"].as_bool() {
            _ if id == GHOST => account::GHOST,
            Some(true) => account::BOT,
            Some(false) => account::USER,
            None => account::UNSAID,
        }
        .into(),
    })
}

/// what happened to one item, from the readings made about it. every reading
/// its kind needs must have completed, or the events are a gap.
fn details<'a>(
    of: &str,
    item: &Value,
    project_id: u64,
    read: Option<&BTreeMap<&str, &'a Transcript>>,
    commits: &[&'a Transcript],
    jobs: &[&'a Transcript],
) -> Result<Details<'a>> {
    let needed = if of == kind::CHANGE {
        [NOTES, STATE_EVENTS, APPROVALS]
    } else {
        [NOTES, STATE_EVENTS, CLOSED_BY]
    };
    let found = needed
        .iter()
        .filter_map(|resource| read?.get(resource).copied())
        .collect::<Vec<_>>();
    let mut details = Details::unread();
    details.transcripts.clone_from(&found);
    if found.len() < needed.len() {
        return Ok(details);
    }
    if let Some(reason) = found
        .iter()
        .find_map(|transcript| transcript.contents.termination.gap())
    {
        details.events = Err(reason);
        return Ok(details);
    }
    let mut events = Vec::new();
    if of == kind::CHANGE {
        // the checks can be unread while the rest of what happened stands.
        let pipelines = read.and_then(|read| read.get(PIPELINES).copied());
        details.transcripts.extend(pipelines);
        details.transcripts.extend(commits);
        details.transcripts.extend(jobs);
        match checks(item, pipelines, commits, jobs) {
            Ok(checks) => events.extend(checks),
            Err(reason) => details.without_checks(&reason),
        }
    }
    for transcript in &found {
        let resource = transcript.contents.resource.as_str();
        for entry in entries(transcript)? {
            match resource {
                NOTES => {
                    if let Some(kind) = noted(&entry) {
                        events.extend(happened(kind, "note", &entry, "author", "created_at"));
                    }
                }
                STATE_EVENTS => {
                    let kind = match entry["state"].as_str() {
                        Some("closed") => event::CLOSED,
                        Some("reopened") => event::REOPENED,
                        Some("merged") => event::MERGE,
                        _ => continue,
                    };
                    events.extend(happened(kind, "state", &entry, "user", "created_at"));
                }
                CLOSED_BY => details.references.extend(closing(&entry, project_id)),
                _ => {}
            }
        }
    }
    if let (kind::CHANGE, [notes, _, list]) = (of, &found[..]) {
        approvals(item, &entries(notes)?, &entries(list)?, &mut events);
    }
    details.events = Ok(events);
    Ok(details)
}

/// add what gitlab's list of approvals says to what the notes told. on a merged
/// merge request it has the ones that stood at the merge.
fn approvals(change: &Value, notes: &[Value], list: &[Value], events: &mut Vec<Happened>) {
    let moment = |at: Option<&str>| at.and_then(|at| parse_time(at).ok());
    let listed = list
        .iter()
        .flat_map(|entry| entry["approved_by"].as_array().into_iter().flatten())
        .collect::<Vec<_>>();
    let approvers = notes
        .iter()
        .filter(|note| noted(note) == Some(event::APPROVAL))
        .map(|note| &note["author"])
        .chain(listed.iter().map(|approval| &approval["user"]))
        .filter_map(|user| Some((user["username"].as_str()?, user)))
        .collect::<BTreeMap<_, _>>();
    for note in notes {
        let named = taken_from(note).into_iter();
        for by in named.filter_map(|name| actor(approvers.get(name)?)) {
            if let Some(taken) = happened(
                event::APPROVAL_WITHDRAWN,
                "note",
                note,
                "author",
                "created_at",
            ) {
                events.push(Happened {
                    id: format!("{}/{}", taken.id, by.id),
                    actor: Some(by),
                    ..taken
                });
            }
        }
    }
    let merged = events
        .iter()
        .find(|event| event.kind == event::MERGE)
        .and_then(|merge| moment(merge.at.as_deref()));
    // until december 2023, approvals could be given and taken back after the merge.
    let before_merge = |at: &_| merged.is_none_or(|merged| *at < merged);
    let mut standing = BTreeSet::new();
    for approval in listed {
        let Some(by) = actor(&approval["user"]) else {
            continue;
        };
        let given = approval["approved_at"].as_str();
        if moment(given).as_ref().is_none_or(before_merge) {
            standing.insert(by.id.clone());
        }
        if let Some(given) = given {
            // gitlab writes the note of an approval later than it was given.
            events.retain(|event| {
                event.kind != event::APPROVAL
                    || event.actor.as_ref().is_none_or(|who| who.id != by.id)
                    || moment(event.at.as_deref()) < moment(Some(given))
            });
            let id = format!("approval/{}/{}", change["id"], by.id);
            events.push(Happened::new(event::APPROVAL, id, given).by(Some(by)));
        }
    }
    for by in approvers.into_values().filter_map(actor) {
        if by.native_kind == account::GHOST || standing.contains(&by.id) {
            continue;
        }
        let times = |kinds: &[&str]| {
            events
                .iter()
                .filter(|event| kinds.contains(&event.kind))
                .filter(|event| event.actor.as_ref().is_some_and(|who| who.id == by.id))
                .filter_map(|event| moment(event.at.as_deref()))
                .collect::<Vec<_>>()
        };
        let given = times(&[event::APPROVAL]);
        let Some(newest) = given.iter().copied().filter(before_merge).max() else {
            continue;
        };
        let again = given.into_iter().filter(|at| *at > newest).min();
        let asked = times(&[event::CHANGES_REQUESTED]);
        let told = times(&[event::APPROVAL_WITHDRAWN])
            .into_iter()
            .chain(asked.into_iter().filter(before_merge))
            .any(|taken| taken > newest && again.is_none_or(|again| taken < again));
        if !told {
            let id = format!("withdrawn/{}/{}", change["id"], by.id);
            events.push(Happened::untimed(event::APPROVAL_WITHDRAWN, id).by(Some(by)));
        }
    }
}

/// how the checks on a merge request ended: each pipeline on its newest commit
/// as a whole, and each job of the newest of them. or why that could not be
/// read.
fn checks(
    change: &Value,
    pipelines: Option<&Transcript>,
    commits: &[&Transcript],
    jobs: &[&Transcript],
) -> std::result::Result<Vec<Happened>, String> {
    let listing = pipelines.ok_or("its pipelines were not read")?;
    if let Some(reason) = listing.contents.termination.gap() {
        return Err(reason);
    }
    let head = head_pipelines(change, listing, commits)?;
    let mut checks = head
        .iter()
        .filter_map(|pipeline| check(pipeline, "pipeline", "updated_at", Some("pipeline")))
        .collect::<Vec<_>>();
    for pipeline in newest(&head) {
        let pipeline = pipeline.to_string();
        let read = jobs
            .iter()
            .find(|jobs| jobs.parameter("pipeline") == Some(&pipeline))
            .ok_or("the jobs of its pipelines were not read")?;
        if let Some(reason) = read.contents.termination.gap() {
            return Err(reason);
        }
        checks.extend(
            items(read)
                .iter()
                .filter_map(|job| check(job, "job", "finished_at", None)),
        );
    }
    Ok(checks)
}

/// a pipeline or a job that finished, under `name` or its own.
fn check(entry: &Value, prefix: &str, at: &str, name: Option<&str>) -> Option<Happened> {
    let kind = match entry["status"].as_str()? {
        "success" => event::CHECK_PASSED,
        "failed" | "canceled" => event::CHECK_FAILED,
        _ => return None,
    };
    let id = format!("{prefix}/{}", entry["id"].as_u64()?);
    let name = name.or_else(|| entry["name"].as_str())?;
    Some(Happened::new(kind, id, entry[at].as_str()?).named(name))
}

/// what a note records: a comment, or for a system note, which gitlab.com writes
/// in english, what gitlab keeps nowhere else. closing and merging are read from
/// the state events instead.
fn noted(note: &Value) -> Option<&'static str> {
    if note["system"] == Value::Bool(false) {
        return Some(event::COMMENT);
    }
    let line = first_line(note);
    if line == "approved this merge request" {
        Some(event::APPROVAL)
    } else if line == "unapproved this merge request" {
        Some(event::APPROVAL_WITHDRAWN)
    } else if line == "requested changes" {
        Some(event::CHANGES_REQUESTED)
    } else if line.starts_with("added ") && line.contains(" commit") {
        Some(event::COMMIT)
    } else {
        None
    }
}

/// the names of the accounts whose approval a system note says is gone because
/// of what someone else did: a push, or asking them for another review.
fn taken_from(note: &Value) -> Vec<&str> {
    let between = |start: &str, end: &str| first_line(note).strip_prefix(start)?.strip_suffix(end);
    between("reset approvals from ", " by pushing to the branch")
        .or_else(|| between("requested review from ", " and removed approval"))
        .filter(|_| note["system"] == Value::Bool(true))
        .into_iter()
        .flat_map(|names| names.split([',', ' ']))
        .filter_map(|name| name.strip_prefix('@'))
        .collect()
}

fn first_line(note: &Value) -> &str {
    let body = note["body"].as_str().unwrap_or_default();
    body.lines().next().unwrap_or_default()
}

/// the entries of a reading: the items of its lists, or its one object.
fn entries(transcript: &Transcript) -> Result<Vec<Value>> {
    Ok(match single(transcript)? {
        Value::Array(_) => list(transcript)?,
        object => vec![object],
    })
}

fn happened(
    kind: &'static str,
    prefix: &str,
    entry: &Value,
    by: &str,
    at: &str,
) -> Option<Happened> {
    Some(Happened {
        kind,
        id: format!("{prefix}/{}", entry["id"].as_u64()?),
        at: Some(entry[at].as_str()?.to_owned()),
        actor: actor(&entry[by]),
        name: None,
    })
}

/// a merge request gitlab lists as closing the issue.
fn closing(merge_request: &Value, project_id: u64) -> Option<Reference> {
    Some(Reference {
        kind: kind::CHANGE,
        native_kind: "merge request",
        id: merge_request["id"].as_u64()?.to_string(),
        name: format!("gitlab:{}", merge_request["references"]["full"].as_str()?),
        same_scope: merge_request["project_id"].as_u64() == Some(project_id),
        basis: relation::CLOSING_REFERENCE,
    })
}
