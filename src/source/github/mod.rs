//! github as a source.
//!
//! [`capture`] reads an organisation or one repository and returns the
//! transcripts. a repository is read with its tickets and changes.
//! [`facts::derive`] turns transcripts into statements and makes no requests.

mod capture;
mod deployments;
pub mod facts;
mod findings;
mod releases;
mod updates;
mod work;

pub use capture::{
    capture, client, token, ACTIVITY, ANNOTATED_TAG, ATTESTATIONS, BRANCH_PROTECTION, BRANCH_RULES,
    CHECK_RUNS, CODE_SCANNING, COMPARISON, DEPENDABOT, DEPLOYMENTS, DEPLOYMENT_STATUSES, FILES,
    ORGANISATION, PROTECTED_BRANCHES, PULL_REQUEST, RELEASES, REPOSITORIES, REPOSITORY,
    RUN_APPROVALS, SECRET_SCANNING, STATUSES, TAG, TIMELINE, WORKFLOW_RUN, WORK_ITEMS,
};

pub(crate) use deployments::held_back;

use crate::source::build::Host;

pub(crate) static HOST: Host = Host {
    id: "github.com",
    name: "github",
};

crate::source::source!(
    /// github.com as a [`Source`](crate::source::Source).
    Github,
    "github:<organisation>, github:<organisation>/<repository>"
);
