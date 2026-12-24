//! what happened to a branch: merges, pushes, and updates around its rules.

use std::collections::BTreeSet;

use super::capture::{ACTIVITY, BYPASSES};
use super::work::actor;
use serde_json::json;

use crate::error::Result;
use crate::model::{event, Entity};
use crate::source::build::{self, all, Span};
use crate::source::work::{Happened, Work};
use crate::transcript::Transcript;
use crate::{format_time, parse_time};

/// the listing of one kind that was read for a branch.
fn about<'a>(
    branch: &Entity,
    resource: &'a str,
    transcripts: &'a [Transcript],
) -> Option<&'a Transcript> {
    all(transcripts, resource).find(|listing| {
        listing
            .parameter("branch")
            .is_some_and(|name| branch.name.ends_with(&format!("@{name}")))
    })
}

/// derive every update of one branch during the period.
pub(super) fn derive(branch: &Entity, transcripts: &[Transcript], work: &mut Work) -> Result<()> {
    let Some(listing) = about(branch, ACTIVITY, transcripts) else {
        return Ok(());
    };
    let period = Span::of(listing);
    let happened = match listing.contents.termination.gap() {
        Some(reason) => Err(reason),
        None => Ok(build::items(listing)
            .iter()
            .filter_map(|update| {
                let at = update["timestamp"]
                    .as_str()
                    .filter(|_| period.holds(&update["timestamp"]))?;
                let kind = match update["activity_type"].as_str()? {
                    "pr_merge" | "merge_queue_merge" => event::MERGE,
                    "push" => event::PUSH,
                    "force_push" => event::FORCE_PUSH,
                    _ => return None,
                };
                let id = format!("activity/{}", update["id"].as_u64()?);
                Some(Happened::new(kind, id, at).by(actor(&update["actor"])))
            })
            .collect()),
    };
    let note = (reached(listing) > Some(time::Duration::days(365))).then(|| {
        "github reports one year of branch activity, so earlier updates are missing".into()
    });
    work.updates(branch, happened, note, &[listing])
}

/// derive every time someone went around the rules of one branch during the
/// period.
pub(super) fn bypasses(branch: &Entity, transcripts: &[Transcript], work: &mut Work) -> Result<()> {
    let Some(listing) = about(branch, BYPASSES, transcripts) else {
        return Ok(());
    };
    let happened = match listing.contents.termination.gap() {
        Some(reason) => Err(reason),
        None => bypassed(listing),
    };
    // the shortest month has 28 days.
    let note = (reached(listing) > Some(time::Duration::days(28)))
        .then(|| "github reports one month of bypasses, so earlier ones are missing".into());
    work.bypasses(branch, happened, note, &[listing])
}

/// the bypasses of a listing in its period. github's second page repeats the
/// first, so each one counts once.
fn bypassed(listing: &Transcript) -> std::result::Result<Vec<(Happened, &Transcript)>, String> {
    let period = Span::of(listing);
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for suite in build::items(listing) {
        let (Some(id), Some("bypass"), Some(at)) = (
            suite["id"].as_u64(),
            suite["result"].as_str(),
            suite["pushed_at"]
                .as_str()
                .and_then(|at| format_time(parse_time(at).ok()?).ok()),
        ) else {
            return Err("github's answer holds a bypass divinate cannot read".into());
        };
        if !period.holds(&suite["pushed_at"]) || !seen.insert(id) {
            continue;
        }
        let who = json!({ "id": suite["actor_id"], "login": suite["actor_name"] });
        let bypass = Happened::new(event::BYPASS, format!("rule-suite/{id}"), at).by(actor(&who));
        found.push((bypass, listing));
    }
    Ok(found)
}

/// how long before the reading its period starts.
fn reached(listing: &Transcript) -> Option<time::Duration> {
    let read = parse_time(&listing.contents.captured_at).ok()?;
    let from = parse_time(listing.parameter("from")?).ok()?;
    Some(read - from)
}
