//! deployments: which commit went to which environment, when, how each
//! deployment's statuses went, the run that made it, and that run's reviews
//! for its environment.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::capture::{DEPLOYMENTS, DEPLOYMENT_STATUSES, RUN_APPROVALS};
use super::releases::{holding, login, number, repository_name};
use super::work::{actor, unread_targets};
use crate::error::Result;
use crate::model::{aspect, event, kind, Entity};
use crate::source::build::{all, find, items, object_id, Span};
use crate::source::work::{Commit, Deployment, Happened, Held, Work};
use crate::transcript::Transcript;

/// the deployments of a listing created in its period, oldest first.
fn in_period(listing: &Transcript) -> Vec<Value> {
    let period = Span::of(listing);
    let mut found = items(listing)
        .into_iter()
        .filter(|deployment| deployment["id"].is_u64() && period.holds(&deployment["created_at"]))
        .collect::<Vec<_>>();
    found.sort_by_key(|deployment| {
        (
            deployment["created_at"].as_str().map(str::to_owned),
            deployment["id"].as_u64(),
        )
    });
    found
}

/// the ids of the deployments of a listing created in its period.
pub(super) fn created(listing: &Transcript) -> Vec<u64> {
    in_period(listing)
        .iter()
        .filter_map(|deployment| deployment["id"].as_u64())
        .collect()
}

/// the commits deployed in the period, each once.
pub(super) fn commits(transcripts: &[Transcript]) -> BTreeSet<String> {
    find(transcripts, DEPLOYMENTS)
        .map(in_period)
        .unwrap_or_default()
        .iter()
        .filter_map(|deployment| deployment["sha"].as_str())
        .filter(|sha| object_id(sha))
        .map(str::to_owned)
        .collect()
}

/// the runs of `repository` that the statuses of one reading name, each once.
pub(super) fn runs(reading: &Transcript, repository: &str) -> BTreeSet<u64> {
    items(reading)
        .iter()
        .filter_map(link)
        .filter_map(|link| run(link, repository))
        .collect()
}

/// the link a status gives to what made it: its log, or else its target.
fn link(status: &Value) -> Option<&str> {
    [&status["log_url"], &status["target_url"]]
        .into_iter()
        .filter_map(Value::as_str)
        .find(|link| !link.is_empty())
}

/// the run a link names, when it is
/// `https://github.com/{owner}/{repository}/actions/runs/{id}` of
/// `repository`, with or without `/job/{job}` or `/attempts/{attempt}`.
pub(super) fn run(link: &str, repository: &str) -> Option<u64> {
    let path = link.strip_prefix("https://github.com/")?;
    let (owner, name, id) = match path.split('/').collect::<Vec<_>>().as_slice() {
        [owner, name, "actions", "runs", id] => (*owner, *name, *id),
        [owner, name, "actions", "runs", id, "job" | "attempts", more] => {
            number(more)?;
            (*owner, *name, *id)
        }
        _ => return None,
    };
    if !login(owner)
        || !repository_name(name)
        || !format!("{owner}/{name}").eq_ignore_ascii_case(repository)
    {
        return None;
    }
    number(id)
}

/// the statuses of one deployment, oldest first, or why they are not known.
fn statuses<'a>(
    id: &str,
    transcripts: &'a [Transcript],
    read: &mut Vec<&'a Transcript>,
) -> std::result::Result<Vec<Value>, String> {
    let reading = all(transcripts, DEPLOYMENT_STATUSES)
        .find(|reading| reading.parameter("deployment") == Some(id))
        .ok_or("its statuses were not read")?;
    read.push(reading);
    if let Some(reason) = reading.contents.termination.gap() {
        return Err(format!("its statuses could not be read: {reason}"));
    }
    let mut statuses = items(reading);
    if statuses.iter().any(|status| !status["state"].is_string()) {
        return Err("github's answer holds a status divinate cannot read".into());
    }
    statuses.sort_by_key(|status| {
        (
            status["created_at"].as_str().map(str::to_owned),
            status["id"].as_u64(),
        )
    });
    Ok(statuses)
}

/// what held a deployment back, by the `state` of its statuses, oldest first.
/// `None` for one that ran or never waited.
pub(crate) fn held_back(statuses: &[Value]) -> Option<Held> {
    let states = statuses
        .iter()
        .filter_map(|status| status["state"].as_str())
        .collect::<Vec<_>>();
    let waited = states.iter().rposition(|state| *state == "waiting")?;
    let since = &states[waited + 1..];
    // github sets only a deployment that succeeded to `inactive`.
    let ran = ["queued", "in_progress", "success", "inactive"];
    if since.iter().any(|state| ran.contains(state)) {
        return None;
    }
    Some(match since.last() {
        None | Some(&"pending") => Held::Waiting,
        Some(state) => Held::Ended(format!("its status went from waiting to {state}")),
    })
}

/// the run the statuses of one deployment name, or why it is not known.
fn named_run(statuses: &[Value], repository: &str) -> std::result::Result<u64, Value> {
    let links = statuses.iter().filter_map(link).collect::<Vec<_>>();
    let runs = links
        .iter()
        .filter_map(|link| run(link, repository))
        .collect::<BTreeSet<_>>();
    match (runs.len(), links.first()) {
        (1, _) => Ok(runs.into_iter().next().unwrap_or_default()),
        (0, None) => Err(json!({ "gap": "no status names a run" })),
        (0, Some(link)) => Err(json!({
            "link": link,
            "gap": format!("its statuses name a link that is not a github actions run of {repository} divinate reads"),
        })),
        _ => Err(json!({
            "runs": runs,
            "gap": "its statuses name more than one run",
        })),
    }
}

/// the reviews of one run for an environment, or why they are not known.
fn reviews<'a>(
    run: u64,
    environment: &str,
    transcripts: &'a [Transcript],
    read: &mut Vec<&'a Transcript>,
) -> std::result::Result<Vec<Value>, String> {
    let run = run.to_string();
    let reading = all(transcripts, RUN_APPROVALS)
        .find(|reading| reading.parameter("run") == Some(run.as_str()))
        .ok_or("the run's reviews were not read")?;
    read.push(reading);
    if let Some(reason) = reading.contents.termination.gap() {
        return Err(format!("the run's reviews could not be read: {reason}"));
    }
    let mut found = Vec::new();
    for body in reading.bodies() {
        let page = serde_json::from_str::<Value>(body).unwrap_or_default();
        let listed = page
            .as_array()
            .ok_or("github's answer is not a list of reviews divinate can read")?;
        for review in listed {
            let environments = review["environments"]
                .as_array()
                .ok_or("a review names no environments divinate can read")?;
            if environments
                .iter()
                .any(|named| named["name"].as_str() == Some(environment))
            {
                found.push(review.clone());
            }
        }
    }
    Ok(found)
}

/// the commit a deployment names and, for each branch read, whether its history
/// holds that commit, with the readings that said so.
fn commit<'a>(
    sha: Option<&str>,
    repository: &Entity,
    branches: &[Entity],
    unread: Option<&(String, &'a Transcript)>,
    transcripts: &'a [Transcript],
) -> Commit<'a> {
    let mut from = Vec::new();
    let commit = match sha {
        Some(sha) if object_id(sha) => Ok(holding(
            sha,
            repository,
            branches,
            unread,
            transcripts,
            &mut from,
        )),
        _ => Err("github's answer names no commit it deployed".into()),
    };
    Commit { commit, from }
}

/// derive the deployments of one repository created in the period: what
/// each one is, its statuses, the run that made it, that run's reviews for its
/// environment, and whether each branch read holds the commit it deployed.
pub(super) fn derive(
    repository: &Entity,
    branches: &[Entity],
    transcripts: &[Transcript],
    work: &mut Work,
) -> Result<()> {
    let Some(listing) = find(transcripts, DEPLOYMENTS) else {
        return Ok(());
    };
    let name = repository.name.trim_start_matches("github:");
    let unread = unread_targets(transcripts);
    for deployment in in_period(listing) {
        let (Some(id), Some(environment), Some(created_at)) = (
            deployment["id"].as_u64(),
            deployment["environment"].as_str(),
            deployment["created_at"].as_str(),
        ) else {
            continue;
        };
        let id = id.to_string();
        let mut read = vec![listing];
        let statuses = statuses(&id, transcripts, &mut read);
        let run = match &statuses {
            Ok(statuses) => named_run(statuses, name),
            Err(_) => Err(json!({ "gap": "no run is known: its statuses could not be read" })),
        };
        let reviews = match &run {
            Ok(run) => reviews(*run, environment, transcripts, &mut read),
            Err(_) => Err("no run is known".to_owned()),
        };
        let mut value = json!({
            "id": deployment["id"],
            "environment": environment,
            "labels": [environment],
            "sha": deployment["sha"],
            "ref": deployment["ref"],
            "task": deployment["task"],
            "created_at": created_at,
            "creator": deployment["creator"]["login"],
        });
        value["statuses"] = match &statuses {
            Ok(statuses) => statuses
                .iter()
                .map(|status| {
                    json!({
                        "state": status["state"],
                        "created_at": status["created_at"],
                        "creator": status["creator"]["login"],
                    })
                })
                .collect(),
            Err(reason) => json!({ "gap": reason }),
        };
        value["run"] = match &run {
            Ok(run) => json!({ "repository": name, "id": run }),
            Err(gap) => gap.clone(),
        };
        value["reviews"] = match &reviews {
            Ok(reviews) => reviews
                .iter()
                .map(|review| {
                    json!({
                        "state": review["state"],
                        "user": review["user"]["login"],
                        "comment": review["comment"],
                    })
                })
                .collect(),
            Err(reason) => json!({ "gap": reason }),
        };
        let deployed = Happened::new(event::DEPLOYED, format!("deployed/{id}"), created_at)
            .by(actor(&deployment["creator"]));
        let approvals = match &reviews {
            Ok(reviews) => Ok(reviews
                .iter()
                .filter(|review| review["state"].as_str() == Some("approved"))
                .enumerate()
                .map(|(index, review)| {
                    Happened::untimed(event::APPROVAL, format!("approval/deployment/{id}/{index}"))
                        .by(actor(&review["user"]))
                })
                .collect()),
            Err(reason) => Err(reason.clone()),
        };
        let sha = deployment["sha"].as_str();
        let mut commit = commit(sha, repository, branches, unread.as_ref(), transcripts);
        commit.from.insert(0, listing);
        work.commit(kind::DEPLOYMENT, &id, commit)?;
        work.deployment(Deployment {
            name: format!("{} deployment {id} to {environment}", repository.name),
            id,
            value,
            creator: actor(&deployment["creator"]),
            held: statuses.as_deref().ok().and_then(held_back),
            deployed,
            approvals,
            listing,
            from: read,
        })?;
    }
    work.population(kind::DEPLOYMENT, aspect::DEPLOYMENTS, &[listing])
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_github_actions_run_of_the_repository_is_parsed_from_a_status_link() {
        let base = "https://github.com/o/r/actions/runs/101";
        for (link, run) in [
            (base.to_owned(), 101),
            (format!("{base}/job/7"), 101),
            (format!("{base}/attempts/2"), 101),
            ("https://github.com/O/R/actions/runs/5".to_owned(), 5),
        ] {
            assert_eq!(super::run(&link, "o/r"), Some(run), "{link}");
        }
        for link in [
            "https://github.com/o/other/actions/runs/101".to_owned(),
            "https://github.com/x/r/actions/runs/101".to_owned(),
            "http://github.com/o/r/actions/runs/101".to_owned(),
            "https://example.com/o/r/actions/runs/101".to_owned(),
            "https://github.com/o/r/actions/runs/0101".to_owned(),
            "https://github.com/o/r/actions/runs/+101".to_owned(),
            "https://github.com/o/r/actions/runs/".to_owned(),
            "https://github.com/o/r/actions/runs/101/".to_owned(),
            format!("{base}/jobs/7"),
            format!("{base}/job/"),
            format!("{base}/job/x"),
            format!("{base}/attempts/0"),
            format!("{base}/job/7/extra"),
            format!("{base}?check_suite_focus=true"),
            format!("{base}#step:3"),
            "https://github.com/o/r/actions/runs/18446744073709551616".to_owned(),
            "https://github.com/-o/r/actions/runs/101".to_owned(),
            "https://github.com/o/r/pull/101".to_owned(),
            "https://github.com/o%2Fr/actions/runs/101".to_owned(),
            String::new(),
        ] {
            assert_eq!(super::run(&link, "o/r"), None, "{link}");
        }
    }
}
