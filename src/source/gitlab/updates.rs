//! what happened to a branch: what gitlab merged into it, and what was pushed.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use time::{Duration, OffsetDateTime};

use super::capture::{COMMIT_MERGE_REQUESTS, MERGED, PUSHES, STATE_EVENTS};
use super::work::{actor, by_item, targets};
use crate::error::Result;
use crate::model::{event, Entity};
use crate::parse_time;
use crate::source::build::{all, find, items, object_id, Span};
use crate::source::work::{Happened, Work};
use crate::transcript::Transcript;

/// how far apart gitlab may date a push and the merge that made it.
const APART: Duration = Duration::HOUR;

/// one push to a branch.
struct Push {
    id: u64,
    at: OffsetDateTime,
    /// the commit it ended on.
    commit: String,
    listed: Value,
    /// the merge requests into the branch whose merge leaves that commit.
    merges: Vec<Value>,
}

/// the pushes to one branch, held against what was merged into it.
struct Updates {
    /// oldest first.
    pushes: Vec<Push>,
    /// the merge requests gitlab rebased and merged by a fast-forward, and when.
    /// their listing does not name the commit that leaves.
    rebased: Vec<(OffsetDateTime, Value)>,
}

impl Updates {
    fn of(branch: &str, pushes: &Transcript, merged: &Transcript) -> Self {
        let time = |at: &Value| parse_time(at.as_str()?).ok();
        let mut changes = items(merged)
            .into_iter()
            .filter(|change| change["target_branch"] == branch)
            .filter_map(|change| Some((time(&change["merged_at"])?, change)))
            .collect::<Vec<_>>();
        let pushes = items(pushes)
            .into_iter()
            .filter_map(|listed| {
                let data = &listed["push_data"];
                let on_branch = data["ref_type"] == "branch"
                    && data["ref"] == branch
                    && data["action"] == "pushed";
                let commit = data["commit_to"].as_str().filter(|_| on_branch)?.to_owned();
                let (id, at) = (listed["id"].as_u64()?, time(&listed["created_at"])?);
                let left_it = |(merged, change): &mut (_, Value)| {
                    leaves(change) == Some(&commit) && apart(at, *merged).is_some()
                };
                let found = changes.extract_if(.., left_it);
                Some(Push {
                    merges: found.map(|(_, change)| change).collect(),
                    id,
                    at,
                    commit,
                    listed,
                })
            })
            .collect();
        changes.retain(|(_, change)| {
            change["merge_commit_sha"].is_null() && change["squash_commit_sha"].is_null()
        });
        Self {
            pushes,
            rebased: changes,
        }
    }

    /// the pushes that ended on no commit the listing names, around the time
    /// gitlab merged one of the rebased.
    fn untied(&self) -> impl Iterator<Item = &Push> {
        let near = |push: &Push| {
            let mut rebased = self.rebased.iter();
            rebased.any(|(merged, _)| apart(push.at, *merged).is_some())
        };
        self.pushes
            .iter()
            .filter(move |push| push.merges.is_empty() && near(push))
    }
}

/// the commit a branch ends on when gitlab merges a merge request into it
/// without rebasing it first.
fn leaves(change: &Value) -> Option<&str> {
    ["merge_commit_sha", "squash_commit_sha", "sha"]
        .iter()
        .find_map(|field| change[*field].as_str())
}

/// the time between a push and a merge, if one can have made the other.
fn apart(push: OffsetDateTime, merged: OffsetDateTime) -> Option<Duration> {
    let apart = (merged - push).abs();
    (apart <= APART).then_some(apart)
}

/// the commits pushes left on the branches of a reading, where only gitlab can
/// say which merge request they belong to.
pub(super) fn untied(transcripts: &[Transcript]) -> BTreeSet<String> {
    let read = |resource| {
        find(transcripts, resource).filter(|read| read.contents.termination.gap().is_none())
    };
    let (Some(pushes), Some(merged)) = (read(PUSHES), read(MERGED)) else {
        return BTreeSet::new();
    };
    let mut commits = BTreeSet::new();
    let default = pushes.parameter("branch").map(str::to_owned);
    for branch in targets(transcripts).into_iter().chain(default) {
        let updates = Updates::of(&branch, pushes, merged);
        let ends = updates.untied().map(|push| push.commit.clone());
        commits.extend(ends.filter(|sha| object_id(sha)));
    }
    commits
}

/// whether gitlab merged a merge request itself, when its commits tell. it
/// marks one as merged too when somebody pushes its commits to the branch.
fn by_commits(change: &Value) -> Option<bool> {
    let [newest, merge, squash] =
        ["sha", "merge_commit_sha", "squash_commit_sha"].map(|field| change[field].as_str());
    // only a merge by gitlab has a squashed commit, or no merge commit.
    if squash.is_some() || merge.is_none() {
        return Some(true);
    }
    (merge == newest).then_some(false)
}

/// whether gitlab merged a merge request itself, by its state events, or why
/// they do not tell.
fn by_events(events: Option<&Transcript>) -> std::result::Result<bool, String> {
    let events = events.ok_or("the state events of its merge request were not read")?;
    if let Some(reason) = events.contents.termination.gap() {
        return Err(reason);
    }
    let events = items(events);
    let merged = events.iter().find(|event| event["state"] == "merged");
    let by_gitlab = merged.and_then(|event| {
        let commit = event.get("source_commit")?;
        let change = event.get("source_merge_request_id")?;
        // gitlab names what merged a merge request since version 16.11.
        (event["created_at"].as_str()? >= "2024-04-18")
            .then_some(commit.is_null() && change.is_null())
    });
    by_gitlab.ok_or_else(|| "gitlab does not say what merged its merge request".to_owned())
}

/// the ids of the merge requests a commit belongs to, or why that is not known.
fn belongs_to(answer: Option<&Transcript>) -> std::result::Result<BTreeSet<u64>, String> {
    let answer = answer.ok_or("gitlab was not asked which merge request it belongs to")?;
    match answer.contents.termination.gap() {
        Some(reason) => Err(reason),
        None => Ok(items(answer)
            .iter()
            .filter_map(|change| change["id"].as_u64())
            .collect()),
    }
}

/// derive every update of one branch during the period. a push is a merge when
/// gitlab itself merged a merge request into the branch with it.
pub(super) fn derive(branch: &Entity, transcripts: &[Transcript], work: &mut Work) -> Result<()> {
    let Some(pushes) = find(transcripts, PUSHES) else {
        return Ok(());
    };
    let Some(merged) = find(transcripts, MERGED) else {
        let unread = "the merged merge requests were not read".to_owned();
        return work.updates(branch, Err(unread), None, &[pushes]);
    };
    let mut from = vec![pushes, merged];
    if let Some(reason) = from.iter().find_map(|read| read.contents.termination.gap()) {
        return work.updates(branch, Err(reason), None, &from);
    }
    let (project, name) = branch.name.split_once('@').unwrap_or_default();
    let updates = Updates::of(name, pushes, merged);
    let answers = all(transcripts, COMMIT_MERGE_REQUESTS)
        .filter_map(|answer| Some((answer.parameter("sha")?, answer)))
        .collect::<BTreeMap<_, _>>();
    let mut untied = BTreeMap::new();
    for push in updates.untied() {
        let answer = answers.get(push.commit.as_str()).copied();
        from.extend(answer);
        untied.insert(push.id, (push.at, belongs_to(answer)));
    }
    // of the pushes that ended on a commit of one merge request, gitlab made
    // the nearest to its merge. a nearer one without an answer may be that push.
    let mut made = BTreeMap::<_, Vec<_>>::new();
    for (merged, change) in &updates.rebased {
        let of_it = |ids: &BTreeSet<_>| change["id"].as_u64().is_some_and(|id| ids.contains(&id));
        let mut near = untied
            .iter()
            .filter_map(|(push, (at, ids))| Some((apart(*at, *merged)?, *push, ids)))
            .collect::<Vec<_>>();
        near.sort();
        if let Some(nearest) = near
            .iter()
            .position(|(_, _, ids)| ids.as_ref().is_ok_and(of_it))
        {
            let unanswered = near[..nearest]
                .iter()
                .find_map(|(_, _, ids)| ids.as_ref().err());
            let told = unanswered.map_or(Ok(true), |reason| Err(reason.clone()));
            made.entry(near[nearest].1).or_default().push(told);
        }
    }
    let events = by_item(transcripts, STATE_EVENTS);
    let period = Span::of(pushes);
    let (mut happened, mut unknown) = (Vec::new(), Vec::new());
    for push in &updates.pushes {
        if !period.holds(&push.listed["created_at"]) {
            continue;
        }
        let mut told = Vec::new();
        if let Some((_, ids)) = untied.get(&push.id) {
            told.push(ids.clone().map(|_| false));
            told.extend(made.remove(&push.id).unwrap_or_default());
        }
        for change in &push.merges {
            told.push(if let Some(known) = by_commits(change) {
                Ok(known)
            } else {
                let item = format!("{project}!{}", change["iid"]);
                let events = events.get(item.as_str()).and_then(|read| read.first());
                from.extend(events);
                by_events(events.copied())
            });
        }
        let mut kind = event::PUSH;
        if told.contains(&Ok(true)) {
            kind = event::MERGE;
        } else if let Some(reason) = told.into_iter().find_map(std::result::Result::err) {
            unknown.push(reason);
            kind = event::MERGE;
        }
        let at = push.listed["created_at"].as_str().unwrap_or_default();
        let update = Happened::new(kind, format!("push/{}", push.id), at);
        happened.push(update.by(actor(&push.listed["author"])));
    }
    let note = unknown.first().map(|reason| {
        format!(
            "it is not known whether gitlab or a push by hand made {} of its merges ({reason})",
            unknown.len()
        )
    });
    work.updates(branch, Ok(happened), note, &from)
}
