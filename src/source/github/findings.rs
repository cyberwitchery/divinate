//! findings: what github's code, dependency, and secret scanning reported.

use serde_json::Value;

use super::capture::{CODE_SCANNING, DEPENDABOT, SECRET_SCANNING};
use super::work::actor;
use crate::error::Result;
use crate::model::{event, kind, Entity};
use crate::source::build::{self, find, Span};
use crate::source::work::{Details, Happened, Item, Work};
use crate::transcript::{Termination, Transcript};

/// one of github's scanners: where its alerts are read from, what the record
/// calls its findings, and where an alert keeps what it is about.
struct Scanner {
    resource: &'static str,
    /// the aspect of the population, such as `code scanning findings`.
    aspect: &'static str,
    /// the aspect of those that were open at some time in the period.
    backlog: &'static str,
    native_kind: &'static str,
    /// the word for it in an item's name and id.
    slug: &'static str,
    title: fn(&Value) -> Value,
    severity: fn(&Value) -> Value,
}

const SCANNERS: [Scanner; 3] = [
    Scanner {
        resource: CODE_SCANNING,
        aspect: "code scanning findings",
        backlog: "code scanning backlog",
        native_kind: "code scanning alert",
        slug: "code-scanning",
        title: |alert| alert["rule"]["description"].clone(),
        severity: |alert| {
            let rule = &alert["rule"];
            if rule["security_severity_level"].is_string() {
                rule["security_severity_level"].clone()
            } else {
                rule["severity"].clone()
            }
        },
    },
    Scanner {
        resource: DEPENDABOT,
        aspect: "dependency findings",
        backlog: "dependency backlog",
        native_kind: "dependabot alert",
        slug: "dependabot",
        title: |alert| alert["security_advisory"]["summary"].clone(),
        severity: |alert| alert["security_advisory"]["severity"].clone(),
    },
    Scanner {
        resource: SECRET_SCANNING,
        aspect: "secret findings",
        backlog: "secret backlog",
        native_kind: "secret scanning alert",
        slug: "secret-scanning",
        title: |alert| alert["secret_type_display_name"].clone(),
        severity: |_| Value::Null,
    },
];

/// derive the findings of one repository that were opened in the period or
/// open at some time in it, with a population of each per scanner. github
/// keeps every alert, so what happened to each is in the alert itself.
pub(super) fn derive(
    repository: &Entity,
    repository_id: u64,
    transcripts: &[Transcript],
    work: &mut Work,
) -> Result<()> {
    for scanner in &SCANNERS {
        let Some(listing) = find(transcripts, scanner.resource) else {
            continue;
        };
        let period = Span::of(listing);
        for alert in build::items(listing) {
            let Some(number) = alert["number"].as_u64() else {
                continue;
            };
            let open = alert["state"].as_str() == Some("open");
            let ends = if open { Vec::new() } else { ends(&alert) };
            let ended = ends.first().map_or(&Value::Null, |end| end.at);
            let opened_in_period = period.holds(&alert["created_at"]);
            // one that ended at a time github does not give may have been
            // open in the period.
            let open_in_period = period.overlaps(&alert["created_at"], ended);
            if !opened_in_period && !open_in_period {
                continue;
            }
            let id = format!("{repository_id}/{}/{number}", scanner.slug);
            let events = ends
                .iter()
                .filter_map(|end| {
                    let id = format!("{}/{id}", end.slug);
                    Some(Happened::new(end.event, id, end.at.as_str()?).by(actor(end.by)))
                })
                .collect::<Vec<_>>();
            let item = Item {
                kind: kind::FINDING,
                native_kind: scanner.native_kind.into(),
                id,
                name: format!("{} {}#{number}", repository.name, scanner.slug),
                number,
                title: (scanner.title)(&alert),
                state: if open { "open" } else { "closed" },
                labels: (scanner.severity)(&alert)
                    .as_str()
                    .map(str::to_owned)
                    .into_iter()
                    .collect(),
                opened_at: alert["created_at"].clone(),
                closed_at: ended.clone(),
                merged_at: Value::Null,
                author: None,
                target: None,
                description: Value::Null,
                files: None,
                files_from: Vec::new(),
            };
            let mut details = Details::unread();
            details.events = if open || !events.is_empty() {
                Ok(events)
            } else {
                Err("github does not say when it was closed".into())
            };
            details.transcripts.push(listing);
            let populations = [
                (opened_in_period, scanner.aspect),
                (open_in_period, scanner.backlog),
            ]
            .into_iter()
            .filter_map(|(holds, aspect)| holds.then_some(aspect))
            .collect::<Vec<_>>();
            work.item(item, &populations, listing, details)?;
        }
        for aspect in [scanner.aspect, scanner.backlog] {
            match not_set_up(listing) {
                Some(why) => work.nothing(kind::FINDING, aspect, listing, why)?,
                None => work.population(kind::FINDING, aspect, &[listing])?,
            }
        }
    }
    Ok(())
}

/// one way an alert stopped being open.
struct End<'a> {
    event: &'static str,
    /// the word for it in the id of its event.
    slug: &'static str,
    at: &'a Value,
    by: &'a Value,
}

/// how an alert stopped being open, oldest first. an alert someone set aside
/// can be fixed later, and both count. a secret is closed when it was revoked,
/// and set aside when it was resolved for any other reason github has.
/// dependabot can set an alert aside by a rule, which is nobody's act.
fn ends(alert: &Value) -> Vec<End<'_>> {
    let resolved = match alert["resolution"].as_str() {
        Some("false_positive" | "wont_fix" | "used_in_tests") => event::DISMISSED,
        _ => event::CLOSED,
    };
    let mut ends = [
        (
            event::DISMISSED,
            "dismissed",
            "dismissed_at",
            "dismissed_by",
        ),
        (event::DISMISSED, "auto-dismissed", "auto_dismissed_at", ""),
        (resolved, resolved, "resolved_at", "resolved_by"),
        (event::CLOSED, "closed", "fixed_at", ""),
    ]
    .into_iter()
    .map(|(event, slug, at, by)| End {
        event,
        slug,
        at: &alert[at],
        by: &alert[by],
    })
    .filter(|end| end.at.is_string())
    .collect::<Vec<_>>();
    ends.sort_by_key(|end| end.at.as_str());
    ends
}

/// github answers with an error when a scanner is not set up. that is an
/// answer about the repository, not a failed reading.
fn not_set_up(listing: &Transcript) -> Option<String> {
    let (Termination::PermissionDenied { diagnostic } | Termination::NotFound { diagnostic }) =
        &listing.contents.termination
    else {
        return None;
    };
    let said = diagnostic.to_ascii_lowercase();
    [
        "disabled",
        "not enabled",
        "no analysis found",
        "must be enabled",
    ]
    .iter()
    .any(|phrase| said.contains(phrase))
    .then(|| format!("the scanner is not set up ({diagnostic})"))
}
