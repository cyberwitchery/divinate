//! deployments of classic releases: which release went to which environment,
//! when, for whom, who approved it, and which commit it was made from.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::capture::RELEASE_DEPLOYMENTS;
use super::work::{actor, moment, moment_value};
use crate::error::Result;
use crate::model::{aspect, event, kind, Entity};
use crate::source::build::{find, object_id, Span};
use crate::source::work::{Actor, Commit, Deployment, Happened, Held, Work};
use crate::transcript::Transcript;

/// what a list of deployments leaves out, and why an empty one says nothing.
const LEFT_OUT: &str = "only the deployments of classic releases are read, not those of yaml \
                        pipelines, and azure devops lists none of a release it has deleted";
const NONE: &str = "azure devops lists no deployment of a classic release in the period, and \
                    those of yaml pipelines are not read";

/// the deployments of a listing queued in its period, oldest first.
fn in_period(listing: &Transcript) -> Vec<Value> {
    let period = Span::of(listing);
    let mut found = super::facts::values(listing)
        .into_iter()
        .filter(|deployment| period.holds(&deployment["queuedOn"]))
        .collect::<Vec<_>>();
    found.sort_by_key(|deployment| (moment(&deployment["queuedOn"]), deployment["id"].as_u64()));
    found
}

/// a time azure devops gives, or null for the year 1 it writes for none.
fn time(value: &Value) -> Value {
    match moment(value) {
        Some(at) if !at.starts_with("0001-") => at.into(),
        _ => Value::Null,
    }
}

fn name(identity: &Value) -> Value {
    actor(identity).map_or(Value::Null, |who| who.login.into())
}

/// the account an identity names, if it's a user's and not a service or a group.
fn person(identity: &Value) -> Option<Actor> {
    let (kind, _) = identity["descriptor"].as_str()?.split_once('.')?;
    // an entra account, a microsoft account, and one bound to neither.
    let user = ["aad", "msa", "bnd"].contains(&kind);
    actor(identity).filter(|_| user)
}

/// whether azure devops wrote one of these words. it isn't consistent about
/// the case of the first letter.
fn says(value: &Value, words: &[&str]) -> bool {
    let said = value.as_str().unwrap_or_default();
    words.iter().any(|word| word.eq_ignore_ascii_case(said))
}

/// what held a deployment back, or `None` for one that started.
fn held(deployment: &Value) -> Option<Held> {
    let (status, operation) = (
        &deployment["deploymentStatus"],
        &deployment["operationStatus"],
    );
    if !time(&deployment["startedOn"]).is_null() && !says(status, &["notDeployed"]) {
        return None;
    }
    let waiting = [
        "queued",
        "scheduled",
        "pending",
        "deferred",
        "queuedForAgent",
        "queuedForPipeline",
        "evaluatingGates",
        "manualInterventionPending",
    ];
    let ended = [
        "rejected",
        "canceled",
        "gateFailed",
        "phaseFailed",
        "phaseCanceled",
    ];
    let word = |status: &Value| status.as_str().unwrap_or("unknown").to_owned();
    Some(if says(operation, &waiting) {
        Held::Waiting
    } else if says(operation, &ended) {
        Held::Ended(format!("its status is {}", word(operation)))
    } else {
        Held::Unknown(format!(
            "its status is {} and {}",
            word(status),
            word(operation)
        ))
    })
}

/// the approvals people were asked for before a deployment could start, or why
/// they are not known. azure devops writes an automated one where nobody was.
fn approvals(deployment: &Value) -> std::result::Result<Vec<&Value>, String> {
    let listed = deployment["preDeployApprovals"]
        .as_array()
        .ok_or("azure devops' answer lists no approvals")?;
    let readable = |approval: &Value| {
        approval["id"].is_u64()
            && approval["status"].is_string()
            && approval["isAutomated"].is_boolean()
    };
    if !listed.iter().all(readable) {
        return Err("azure devops' answer holds an approval divinate cannot read".into());
    }
    let asked = listed.iter();
    Ok(asked
        .filter(|approval| approval["isAutomated"] == Value::Bool(false))
        .collect())
}

/// how the record holds the approvals people were asked for.
fn reviews(approvals: &std::result::Result<Vec<&Value>, String>) -> Value {
    let approvals = match approvals {
        Ok(approvals) => approvals.iter(),
        Err(reason) => return json!({ "gap": reason }),
    };
    let described = approvals.map(|approval| {
        json!({
            "state": approval["status"],
            "user": name(&approval["approvedBy"]),
            "comment": approval["comments"],
            "asked": name(&approval["approver"]),
            "asked_at": moment_value(&approval["createdOn"]),
            "changed_at": moment_value(&approval["modifiedOn"]),
        })
    });
    described.collect()
}

/// what a release deploys: per artifact its repository, branch, commit, and
/// build, as far as azure devops says.
fn artifacts(deployment: &Value) -> Vec<Value> {
    let artifacts = deployment["release"]["artifacts"].as_array();
    let described = artifacts.into_iter().flatten().map(|artifact| {
        let of = |part: &str| artifact["definitionReference"][part].clone();
        let build = says(&artifact["type"], &["build"]);
        let (repository, commit) = if build {
            (of("repository"), of("sourceVersion"))
        } else {
            (of("definition"), of("version"))
        };
        let mut described = json!({
            "type": artifact["type"],
            "alias": artifact["alias"],
            "repository": repository["name"],
            "ref": of("branch")["id"],
            "sha": commit["id"].as_str().filter(|sha| object_id(sha)),
        });
        if build {
            described["build"] = of("version")["id"].clone();
        }
        described
    });
    described.collect()
}

/// the one commit the artifacts of a release name, or why it is not known.
fn commit(artifacts: &[Value]) -> std::result::Result<&str, &'static str> {
    if artifacts.is_empty() {
        return Err("its release has no artifact");
    }
    let named = artifacts.iter().map(|artifact| artifact["sha"].as_str());
    let commits = named
        .collect::<Option<BTreeSet<_>>>()
        .ok_or("an artifact of its release names no commit")?;
    match commits.first() {
        Some(commit) if commits.len() == 1 => Ok(commit),
        _ => Err("the artifacts of its release name more than one commit"),
    }
}

/// derive the deployments of the classic releases of one project queued in the
/// period: what each one is, whether it ran, who approved it, and its commit.
pub(super) fn derive(
    project: &Entity,
    project_id: &str,
    transcripts: &[Transcript],
    work: &mut Work,
) -> Result<()> {
    let Some(listing) = find(transcripts, RELEASE_DEPLOYMENTS) else {
        return Ok(());
    };
    for deployment in in_period(listing) {
        let (Some(id), Some(environment), Some(created_at)) = (
            deployment["id"].as_u64(),
            deployment["releaseEnvironment"]["name"].as_str(),
            moment(&deployment["queuedOn"]),
        ) else {
            continue;
        };
        let release = &deployment["release"];
        let creator = person(&deployment["requestedFor"]);
        // another project can have a deployment with the same id.
        let key = format!("{project_id}/{id}");
        let artifacts = artifacts(&deployment);
        let approvals = approvals(&deployment);
        let mut value = json!({
            "id": id,
            "environment": environment,
            "labels": [environment],
            "release": {
                "id": release["id"],
                "name": release["name"],
                "definition": deployment["releaseDefinition"]["name"],
            },
            "attempt": deployment["attempt"],
            "artifacts": artifacts,
            "created_at": created_at,
            "creator": name(&deployment["requestedFor"]),
            "requested_by": name(&deployment["requestedBy"]),
            "reason": deployment["reason"],
            "started_at": time(&deployment["startedOn"]),
            "completed_at": time(&deployment["completedOn"]),
            "deployment_status": deployment["deploymentStatus"],
            "operation_status": deployment["operationStatus"],
        });
        value["reviews"] = reviews(&approvals);
        let approvals = approvals.map(|approvals| {
            let given = approvals.into_iter();
            given
                .filter(|approval| says(&approval["status"], &["approved"]))
                .map(|approval| Happened {
                    kind: event::APPROVAL,
                    id: format!("approval/deployment/{key}/{}", approval["id"]),
                    at: moment(&approval["modifiedOn"]),
                    actor: person(&approval["approvedBy"]),
                    name: None,
                })
                .collect()
        });
        let commit = match commit(&artifacts) {
            Ok(sha) => json!({
                "commit": sha,
                "branches": [],
                "gap": "it was not compared with any branch",
            }),
            Err(reason) => json!({ "commit": null, "branches": [], "unknown": reason }),
        };
        let commit = Commit {
            commit: Ok(commit),
            from: vec![listing],
        };
        work.commit(kind::DEPLOYMENT, &key, commit)?;
        work.deployment(Deployment {
            name: format!(
                "{} deployment {id} of {} to {environment}",
                project.name,
                release["name"].as_str().unwrap_or("a release"),
            ),
            deployed: Happened::new(event::DEPLOYED, format!("deployed/{key}"), created_at)
                .by(person(&deployment["requestedFor"])),
            id: key,
            creator,
            held: held(&deployment),
            value,
            approvals,
            listing,
            from: vec![listing],
        })?;
    }
    work.part_of_population(
        kind::DEPLOYMENT,
        aspect::DEPLOYMENTS,
        &[listing],
        LEFT_OUT,
        NONE,
    )
}
