//! reading a github organisation or repository.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::parse_time;
use crate::source::build::{all, find};
use crate::source::reading::{self, failure, linked_page, percent_encode, Api, Reader};
use crate::source::{Clock, Fetch, Period, Roots};
use crate::transcript::{Termination, Transcript};

use super::releases::Target;

const ORIGIN: &str = "https://api.github.com";
static API: Api = Api {
    origins: &[ORIGIN],
    classify,
    next: linked_page,
};

/// the organisation itself, including the repository counts it reports.
pub const ORGANISATION: &str = "github/organisation/v1";
/// every repository of the organisation that the credential can see.
pub const REPOSITORIES: &str = "github/organisation-repositories/v1";
/// classic branch protection for one branch.
pub const BRANCH_PROTECTION: &str = "github/branch-protection/v1";
/// the active rules that apply to one branch, from repository and organisation rulesets.
pub const BRANCH_RULES: &str = "github/branch-rules/v1";
/// one ruleset that applies to a repository, with who may bypass it.
pub const RULESET: &str = "github/ruleset/v1";
/// the versions of one ruleset: when each was made, and by whom.
pub const RULESET_HISTORY: &str = "github/ruleset-history/v1";
/// one version of one ruleset: the ruleset as it was then.
pub const RULESET_VERSION: &str = "github/ruleset-version/v1";
/// one repository.
pub const REPOSITORY: &str = "github/repository/v1";
/// the issues and pull requests of one repository updated since a time.
pub const WORK_ITEMS: &str = "github/work-items/v1";
/// everything that happened to one issue or pull request.
pub const TIMELINE: &str = "github/work-item-timeline/v1";
/// one pull request, which names the commit it proposes.
pub const PULL_REQUEST: &str = "github/pull-request/v1";
/// the files one pull request touches.
pub const FILES: &str = "github/pull-request-files/v1";
/// every release of one repository.
pub const RELEASES: &str = "github/releases/v1";
/// the attestations github keeps for one attached file, by its checksum.
pub const ATTESTATIONS: &str = "github/attestations/v1";
/// one workflow run, or one attempt of it, that a provenance attestation names.
pub const WORKFLOW_RUN: &str = "github/workflow-run/v1";
/// the git reference of the tag one release was made from.
pub const TAG: &str = "github/tag/v1";
/// the deployments of a repository, newest first.
pub const DEPLOYMENTS: &str = "github/deployments/v1";
/// the statuses of one deployment.
pub const DEPLOYMENT_STATUSES: &str = "github/deployment-statuses/v1";
/// the reviews of one workflow run's deployments, by environment.
pub const RUN_APPROVALS: &str = "github/run-approvals/v1";
/// one annotated tag, which names the object its tag points to.
pub const ANNOTATED_TAG: &str = "github/annotated-tag/v1";
/// how one commit stands to one branch: whether the branch's history holds it.
pub const COMPARISON: &str = "github/comparison/v1";
/// every branch of a repository that classic protection or a ruleset protects.
pub const PROTECTED_BRANCHES: &str = "github/protected-branches/v1";
/// the check runs on the commit a pull request proposes.
pub const CHECK_RUNS: &str = "github/check-runs/v1";
/// the commit statuses on the commit a pull request proposes.
pub const STATUSES: &str = "github/commit-statuses/v1";
/// every update of one branch during a span of time before the reading.
pub const ACTIVITY: &str = "github/branch-activity/v1";
/// every update of one branch that went around its rules, during a span of
/// time before the reading.
pub const BYPASSES: &str = "github/branch-bypasses/v1";
/// every code scanning alert of one repository.
pub const CODE_SCANNING: &str = "github/code-scanning-alerts/v1";
/// every dependabot alert of one repository.
pub const DEPENDABOT: &str = "github/dependabot-alerts/v1";
/// every secret scanning alert of one repository.
pub const SECRET_SCANNING: &str = "github/secret-scanning-alerts/v1";

/// read an organisation or a repository.
///
/// an organisation is read with its repositories and the default branch
/// settings of each. a repository is read with its default branch settings
/// and the tickets and changes of the period, with what happened to each.
///
/// a reading that fails is returned as a transcript that says how it ended,
/// not as an error. once the source rate limits a request, the remaining
/// readings are recorded as not attempted.
///
/// # Errors
///
/// returns an error when the path is not `<organisation>` or
/// `<organisation>/<repository>`, or a transcript cannot be sealed.
pub fn capture(
    path: &str,
    period: &Period,
    clock: &Clock,
    fetch: &mut Fetch,
) -> Result<Vec<Transcript>> {
    let allowed = |name: &str, extra: &[u8]| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
    };
    let (owner, repository) = match path.split_once('/') {
        Some((owner, repository)) => (owner, Some(repository)),
        None => (path, None),
    };
    if !allowed(owner, b"-") || repository.is_some_and(|name| !allowed(name, b"-_.")) {
        return Err(Error::Invalid(format!(
            "{path:?} is not a github organisation or organisation/repository"
        )));
    }
    let mut reader = Reader::new(&API, clock, fetch);
    let mut transcripts = Vec::new();
    match repository {
        Some(repository) => {
            one_repository(&mut reader, owner, repository, period, &mut transcripts)?;
        }
        None => organisation(&mut reader, owner, &mut transcripts)?,
    }
    Ok(transcripts)
}

fn organisation(
    reader: &mut Reader,
    organisation: &str,
    transcripts: &mut Vec<Transcript>,
) -> Result<()> {
    let subject = format!("github:{organisation}");
    transcripts.push(reader.read(
        ORGANISATION,
        &subject,
        &[],
        format!("{ORIGIN}/orgs/{organisation}"),
    )?);
    let listing = reader.read(
        REPOSITORIES,
        &subject,
        &[],
        format!("{ORIGIN}/orgs/{organisation}/repos?per_page=100&type=all"),
    )?;
    let repositories = super::facts::listed(&listing);
    transcripts.push(listing);
    for repository in repositories {
        branch_settings(
            reader,
            organisation,
            &repository.name,
            &repository.default_branch,
            transcripts,
        )?;
    }
    Ok(())
}

/// the readings behind a branch's protection, review policy, checks, and who
/// may bypass them. a ruleset already read for the repository is not read again.
fn branch_settings(
    reader: &mut Reader,
    owner: &str,
    repository: &str,
    branch: &str,
    transcripts: &mut Vec<Transcript>,
) -> Result<()> {
    let subject = format!("github:{owner}/{repository}");
    let base = format!("{ORIGIN}/repos/{owner}/{}", percent_encode(repository));
    let encoded = percent_encode(branch);
    let parameters = [("branch", branch)];
    transcripts.push(reader.read(
        BRANCH_PROTECTION,
        &subject,
        &parameters,
        format!("{base}/branches/{encoded}/protection"),
    )?);
    let rules = reader.read(
        BRANCH_RULES,
        &subject,
        &parameters,
        format!("{base}/rules/branches/{encoded}?per_page=100"),
    )?;
    let named = super::facts::rulesets(&rules);
    transcripts.push(rules);
    for id in named.iter().map(u64::to_string) {
        let read = transcripts.iter().any(|transcript| {
            transcript.contents.resource == RULESET
                && transcript.contents.subject == subject
                && transcript.parameter("ruleset") == Some(id.as_str())
        });
        if !read {
            transcripts.push(reader.read(
                RULESET,
                &subject,
                &[("ruleset", &id)],
                format!("{base}/rulesets/{id}"),
            )?);
        }
    }
    Ok(())
}

/// the versions that tell what each ruleset read for a repository was during
/// the period. a ruleset's history is read once per repository.
fn ruleset_histories(
    reader: &mut Reader,
    subject: &str,
    base: &str,
    period: &[(&str, &str); 2],
    transcripts: &mut Vec<Transcript>,
) -> Result<()> {
    let read = |transcripts: &[Transcript], id: &str| {
        transcripts.iter().any(|transcript| {
            transcript.contents.resource == RULESET_HISTORY
                && transcript.contents.subject == subject
                && transcript.parameter("ruleset") == Some(id)
        })
    };
    let unread = transcripts
        .iter()
        .filter(|transcript| {
            transcript.contents.resource == RULESET && transcript.contents.subject == subject
        })
        .filter_map(|ruleset| {
            let id = ruleset.parameter("ruleset")?;
            let (level, source) = super::facts::defined_by(ruleset)?;
            let url = match level.as_str() {
                "Repository" => format!("{base}/rulesets/{id}/history"),
                "Organization" => format!(
                    "{ORIGIN}/orgs/{}/rulesets/{id}/history",
                    percent_encode(&source)
                ),
                _ => return None,
            };
            Some((id.to_owned(), url))
        })
        .filter(|(id, _)| !read(transcripts, id))
        .collect::<Vec<_>>();
    for (id, url) in unread {
        let history = reader.read(
            RULESET_HISTORY,
            subject,
            &[("ruleset", &id), period[0], period[1]],
            format!("{url}?per_page=100"),
        )?;
        let needed = super::facts::needed_versions(&history).unwrap_or_default();
        transcripts.push(history);
        for version in needed
            .before
            .iter()
            .chain(&needed.changes)
            .map(u64::to_string)
        {
            transcripts.push(reader.read(
                RULESET_VERSION,
                subject,
                &[("ruleset", &id), ("version", &version)],
                format!("{url}/{version}"),
            )?);
        }
    }
    Ok(())
}

/// every update of one branch in the period, and those that went around its
/// rules.
fn branch_updates(
    reader: &mut Reader,
    subject: &str,
    base: &str,
    period: &[(&str, &str); 2],
    branch: &str,
    transcripts: &mut Vec<Transcript>,
) -> Result<()> {
    let span = span(&reader.now()?, period[0].1)?;
    transcripts.push(reader.read(
        ACTIVITY,
        subject,
        &[period[0], period[1], ("branch", branch)],
        format!(
            "{base}/activity?ref={}&time_period={span}&per_page=100",
            percent_encode(&format!("refs/heads/{branch}"))
        ),
    )?);
    // github keeps these for a month, whatever span is asked for.
    let span = match span {
        "quarter" | "year" => "month",
        shorter => shorter,
    };
    transcripts.push(reader.read(
        BYPASSES,
        subject,
        &[period[0], period[1], ("branch", branch)],
        format!(
            "{base}/rulesets/rule-suites?ref={}&time_period={span}&rule_suite_result=bypass&per_page=100",
            percent_encode(&format!("refs/heads/{branch}"))
        ),
    )?);
    Ok(())
}

fn one_repository(
    reader: &mut Reader,
    owner: &str,
    repository: &str,
    period: &Period,
    transcripts: &mut Vec<Transcript>,
) -> Result<()> {
    let subject = format!("github:{owner}/{repository}");
    let base = format!("{ORIGIN}/repos/{owner}/{repository}");
    let about = reader.read(REPOSITORY, &subject, &[], base.clone())?;
    let default_branch = super::facts::default_branch(&about);
    transcripts.push(about);
    let with_files = period.files;
    let period = [("from", period.from.as_str()), ("until", &period.until)];
    // the settings of a branch, and what happened to it in the period.
    let governed = |reader: &mut Reader, branch: &str, transcripts: &mut Vec<Transcript>| {
        branch_settings(reader, owner, repository, branch, transcripts)?;
        ruleset_histories(reader, &subject, &base, &period, transcripts)?;
        branch_updates(reader, &subject, &base, &period, branch, transcripts)?;
        Ok::<(), Error>(())
    };
    if let Some(branch) = &default_branch {
        governed(reader, branch, transcripts)?;
    }
    // github's `since` selects by last update. everything opened or merged in
    // the period was updated in it or later, so the listing holds the whole period.
    let listing = reader.read(
        WORK_ITEMS,
        &subject,
        &period,
        format!(
            "{base}/issues?state=all&sort=created&direction=asc&per_page=100&since={}",
            percent_encode(period[0].1)
        ),
    )?;
    let listed = super::work::in_period(&listing);
    transcripts.push(listing);
    // every other branch a change of the period goes into is read as well.
    let mut targets = std::collections::BTreeSet::new();
    for item in listed {
        let number = item.number.to_string();
        let about = format!("{subject}#{number}");
        let parameters = [("number", number.as_str())];
        transcripts.push(reader.read(
            TIMELINE,
            &about,
            &parameters,
            format!("{base}/issues/{number}/timeline?per_page=100"),
        )?);
        if !item.change {
            continue;
        }
        let pull = reader.read(
            PULL_REQUEST,
            &about,
            &parameters,
            format!("{base}/pulls/{number}"),
        )?;
        let head = super::work::head(&pull);
        targets.extend(super::work::base(&pull));
        transcripts.push(pull);
        if with_files {
            transcripts.push(reader.read(
                FILES,
                &about,
                &parameters,
                format!("{base}/pulls/{number}/files?per_page=100"),
            )?);
        }
        // without the commit there is nothing to read the checks of, and the
        // missing readings say so.
        let Some(head) = head else {
            continue;
        };
        for (resource, path) in [
            (CHECK_RUNS, "check-runs?filter=all&per_page=100"),
            (STATUSES, "status?per_page=100"),
        ] {
            transcripts.push(reader.read(
                resource,
                &about,
                &parameters,
                format!("{base}/commits/{head}/{path}"),
            )?);
        }
    }
    for target in targets {
        if Some(&target) != default_branch.as_ref() {
            governed(reader, &target, transcripts)?;
        }
    }
    let released = releases(reader, &subject, &base, &period, transcripts)?;
    deployments(reader, &subject, &base, &period, transcripts)?;
    for (resource, path) in [
        (CODE_SCANNING, "code-scanning/alerts?state=all&per_page=100"),
        (DEPENDABOT, "dependabot/alerts?per_page=100"),
        (SECRET_SCANNING, "secret-scanning/alerts?per_page=100"),
    ] {
        transcripts.push(reader.read(resource, &subject, &period, format!("{base}/{path}"))?);
    }
    // last, since a repository that deploys often has many of these.
    let deployed = super::deployments::commits(transcripts);
    comparisons(reader, &subject, &base, deployed.clone(), transcripts)?;
    for commit in released.iter().chain(&deployed) {
        protected_branches(reader, &subject, &base, commit, transcripts)?;
    }
    Ok(())
}

/// the releases of a repository, the attestations of each file attached to
/// one published in the period, the commit each one's tag points to with
/// whether each branch read holds it, and the runs that built the files. returns
/// those commits.
fn releases(
    reader: &mut Reader,
    subject: &str,
    base: &str,
    period: &[(&str, &str)],
    transcripts: &mut Vec<Transcript>,
) -> Result<BTreeSet<String>> {
    let listing = reader.read(
        RELEASES,
        subject,
        period,
        format!("{base}/releases?per_page=100"),
    )?;
    let digests = super::releases::digests(&listing);
    let tags = super::releases::tags(&listing);
    transcripts.push(listing);
    let mut runs = BTreeSet::new();
    for digest in digests {
        let reading = reader.read(
            ATTESTATIONS,
            subject,
            &[("digest", digest.as_str())],
            format!("{base}/attestations/{digest}?per_page=100"),
        )?;
        runs.extend(super::releases::runs(&reading));
        transcripts.push(reading);
    }
    let mut commits = BTreeSet::new();
    for tag in tags {
        let reading = reader.read(
            TAG,
            subject,
            &[("tag", &tag)],
            format!("{base}/git/ref/tags/{}", percent_encode(&tag)),
        )?;
        let mut target = super::releases::target(&reading);
        transcripts.push(reading);
        for _ in 0..super::releases::DEREFERENCES {
            let Some(Target::Tag(object)) = target else {
                break;
            };
            let reading = reader.read(
                ANNOTATED_TAG,
                subject,
                &[("tag", &tag), ("object", &object)],
                format!("{base}/git/tags/{object}"),
            )?;
            target = super::releases::target(&reading);
            transcripts.push(reading);
        }
        if let Some(Target::Commit(commit)) = target {
            commits.insert(commit);
        }
    }
    comparisons(reader, subject, base, commits.clone(), transcripts)?;
    for run in runs {
        let parameters = run.parameters();
        let parameters = parameters
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect::<Vec<_>>();
        transcripts.push(reader.read(
            WORKFLOW_RUN,
            subject,
            &parameters,
            format!("{ORIGIN}{}", run.path()),
        )?);
    }
    Ok(commits)
}

/// the deployments of a repository, the statuses of each one created in the
/// period, and the reviews of each run those statuses name.
fn deployments(
    reader: &mut Reader,
    subject: &str,
    base: &str,
    period: &[(&str, &str)],
    transcripts: &mut Vec<Transcript>,
) -> Result<()> {
    let listing = reader.read(
        DEPLOYMENTS,
        subject,
        period,
        format!("{base}/deployments?per_page=100"),
    )?;
    let created = super::deployments::created(&listing);
    transcripts.push(listing);
    let repository = subject.trim_start_matches("github:");
    let mut runs = BTreeSet::new();
    for id in created.iter().map(u64::to_string) {
        let reading = reader.read(
            DEPLOYMENT_STATUSES,
            subject,
            &[("deployment", &id)],
            format!("{base}/deployments/{id}/statuses?per_page=100"),
        )?;
        runs.extend(super::deployments::runs(&reading, repository));
        transcripts.push(reading);
    }
    for run in runs.iter().map(u64::to_string) {
        transcripts.push(reader.read(
            RUN_APPROVALS,
            subject,
            &[("run", &run)],
            format!("{base}/actions/runs/{run}/approvals"),
        )?);
    }
    Ok(())
}

/// each branch read against each of these commits, to know whether its history
/// holds the commit. a commit that was compared already isn't again.
fn comparisons(
    reader: &mut Reader,
    subject: &str,
    base: &str,
    mut commits: BTreeSet<String>,
    transcripts: &mut Vec<Transcript>,
) -> Result<()> {
    let branches = transcripts
        .iter()
        .filter(|transcript| {
            transcript.contents.resource == BRANCH_RULES && transcript.contents.subject == subject
        })
        .filter_map(|transcript| transcript.parameter("branch"))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    for compared in all(transcripts, COMPARISON) {
        commits.remove(compared.parameter("commit").unwrap_or_default());
    }
    for commit in &commits {
        for branch in &branches {
            transcripts.push(comparison(reader, subject, base, branch, commit)?);
        }
    }
    Ok(())
}

/// one branch against one commit.
fn comparison(
    reader: &mut Reader,
    subject: &str,
    base: &str,
    branch: &str,
    commit: &str,
) -> Result<Transcript> {
    reader.read(
        COMPARISON,
        subject,
        &[("branch", branch), ("commit", commit)],
        format!(
            "{base}/compare/{}...{commit}?per_page=100",
            percent_encode(branch)
        ),
    )
}

/// when no protected branch is known to hold a commit, the others the
/// repository has against it, until one does. they are listed once.
fn protected_branches(
    reader: &mut Reader,
    subject: &str,
    base: &str,
    commit: &str,
    transcripts: &mut Vec<Transcript>,
) -> Result<()> {
    if !super::releases::undecided(commit, transcripts) {
        return Ok(());
    }
    if find(transcripts, PROTECTED_BRANCHES).is_none() {
        transcripts.push(reader.read(
            PROTECTED_BRANCHES,
            subject,
            &[],
            format!("{base}/branches?protected=true&per_page=100"),
        )?);
    }
    for branch in super::releases::uncompared(commit, transcripts) {
        let compared = comparison(reader, subject, base, &branch, commit)?;
        let holds = super::releases::contains(&compared) == Ok(true);
        transcripts.push(compared);
        if holds {
            break;
        }
    }
    Ok(())
}

/// the shortest span of branch activity github offers that reaches back to
/// `from`, with a margin: its spans are counted in calendar units.
fn span(now: &str, from: &str) -> Result<&'static str> {
    let age = parse_time(now)? - parse_time(from)?;
    let spans = [
        (20, "day"),
        (144, "week"),
        (648, "month"),
        (2040, "quarter"),
    ];
    Ok(spans
        .iter()
        .find(|(hours, _)| age.whole_hours() <= *hours)
        .map_or("year", |(_, span)| span))
}

/// find the local github credential: `gh auth token`, then `GITHUB_TOKEN`.
///
/// # Errors
///
/// returns an error when neither yields a credential.
pub fn token() -> Result<String> {
    reading::credential(&["gh", "auth", "token"], "GITHUB_TOKEN", "gh auth login")
}

/// a fetch function that reads the github api with a credential.
pub fn client(token: &str, roots: &Roots) -> Box<Fetch<'static>> {
    reading::client(
        &[ORIGIN],
        Some(format!("Bearer {token}")),
        vec![token.to_owned()],
        &[
            ("accept", "application/vnd.github+json"),
            ("x-github-api-version", "2022-11-28"),
        ],
        &[
            "date",
            "etag",
            "link",
            "location",
            "retry-after",
            "x-accepted-oauth-scopes",
            "x-github-api-version-selected",
            "x-github-request-id",
            "x-oauth-scopes",
            "x-ratelimit-limit",
            "x-ratelimit-remaining",
            "x-ratelimit-reset",
            "x-ratelimit-resource",
            "x-ratelimit-used",
        ],
        roots,
    )
}

/// github answers 403 both when access is denied and when a rate limit is hit.
fn classify(status: u16, body: &str, headers: &BTreeMap<String, String>) -> Termination {
    let limited = headers.get("x-ratelimit-remaining").map(String::as_str) == Some("0")
        || headers.contains_key("retry-after")
        || body.to_ascii_lowercase().contains("rate limit");
    match failure(status, body, headers, "x-ratelimit-reset") {
        Termination::PermissionDenied { diagnostic } if limited => Termination::RateLimited {
            diagnostic,
            reset_at: headers.get("x-ratelimit-reset").cloned(),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forbidden_response_with_no_quota_left_is_a_rate_limit() {
        let headers = BTreeMap::from([("x-ratelimit-remaining".into(), "0".into())]);
        assert!(matches!(
            classify(403, "{\"message\":\"API rate limit exceeded\"}", &headers),
            Termination::RateLimited { .. }
        ));
        assert!(matches!(
            classify(
                403,
                "{\"message\":\"Resource not accessible\"}",
                &BTreeMap::new()
            ),
            Termination::PermissionDenied { .. }
        ));
    }
}
