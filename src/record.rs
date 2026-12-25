//! collections and where they are kept.
//!
//! a [`Collection`] is one reading of a scope: one column of the ledger. the
//! state directory holds `collections/<id>.json` and `transcripts/<id>.json`.
//! both are addressed by content and are never rewritten.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::facts;
use crate::model::{Derived, Reading, Statement};
use crate::pack::source::Stamp;
use crate::transcript::{self, Transcript};
use crate::{content_id, read_json, write_json};

/// the version of the rules that turn transcripts into statements.
pub const DERIVATION: &str = "23";

/// the first of these versions that calls an account a `user` only when its
/// source says so. the ones before it also did when the source said nothing.
const ACCOUNTS_AS_SAID: u32 = 18;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
/// one reading of a scope, addressed by the digest of its contents.
pub struct Collection {
    pub id: String,
    pub contents: CollectionContents,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
/// what was read, when, and what it said.
pub struct CollectionContents {
    /// the tool that made the reading, such as `divinate/0.0.1`.
    pub tool: String,
    pub derivation: String,
    /// what was read, such as `github:organisation`.
    pub scope: String,
    pub started_at: String,
    pub completed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// the pack that read and derived this, when a pack did.
    pub pack: Option<Stamp>,
    /// every transcript of the reading, in the order it was made.
    pub transcripts: Vec<String>,
    #[serde(flatten)]
    /// the entities the reading met and what it says about them.
    pub derived: Derived,
}

impl Collection {
    /// how many statements are gaps.
    #[must_use]
    pub fn gaps(&self) -> usize {
        self.contents
            .derived
            .statements
            .iter()
            .filter(|statement| matches!(statement.reading, Reading::Gap { .. }))
            .count()
    }

    /// whether an account recorded as a `user` is one its source, or the pack
    /// that read it, called that.
    #[must_use]
    pub fn accounts_as_said(&self) -> bool {
        self.contents.pack.is_some()
            || self
                .contents
                .derivation
                .parse()
                .is_ok_and(|version: u32| version >= ACCOUNTS_AS_SAID)
    }

    /// how many statements were recorded.
    #[must_use]
    pub fn recorded(&self) -> usize {
        self.contents.derived.statements.len() - self.gaps()
    }

    /// the statement about one aspect of the entity with a name, if there is one.
    #[must_use]
    pub fn statement_about(&self, name: &str, aspect: &str) -> Option<&Statement> {
        let entity = self.contents.derived.named(name)?;
        self.contents.derived.statement(&entity.uid, aspect)
    }
}

/// derive a collection from the transcripts of one reading.
///
/// # Errors
///
/// returns an error when the statements cannot be derived or the collection
/// cannot be serialized.
pub fn seal(
    scope: &str,
    started_at: String,
    completed_at: String,
    transcripts: &[Transcript],
) -> Result<Collection> {
    let derived = facts::derive(transcripts)?;
    seal_derived(scope, started_at, completed_at, transcripts, derived, None)
}

/// make a collection of transcripts and what was derived from them, by this
/// crate or by a pack.
///
/// # Errors
///
/// returns an error when the collection cannot be serialized.
pub fn seal_derived(
    scope: &str,
    started_at: String,
    completed_at: String,
    transcripts: &[Transcript],
    derived: Derived,
    pack: Option<Stamp>,
) -> Result<Collection> {
    let contents = CollectionContents {
        tool: concat!("divinate/", env!("CARGO_PKG_VERSION")).into(),
        derivation: DERIVATION.into(),
        scope: scope.into(),
        started_at,
        completed_at,
        pack,
        transcripts: transcripts
            .iter()
            .map(|transcript| transcript.id.clone())
            .collect(),
        derived,
    };
    Ok(Collection {
        id: content_id("col", &contents)?,
        contents,
    })
}

/// write a collection and its transcripts. the collection is written last, so
/// a collection that exists always has its transcripts.
///
/// # Errors
///
/// returns an error when the state directory cannot be written.
pub fn store(state: &Path, collection: &Collection, transcripts: &[Transcript]) -> Result<()> {
    for directory in ["transcripts", "collections"] {
        let path = state.join(directory);
        fs::create_dir_all(&path).map_err(|source| Error::Io { path, source })?;
    }
    for transcript in transcripts {
        write_json(transcript, &transcript_path(state, &transcript.id))?;
    }
    write_json(
        collection,
        &state
            .join("collections")
            .join(format!("{}.json", collection.id)),
    )
}

/// load every collection in a state directory, oldest first. each one must
/// match its id, so an edited collection is never read.
///
/// # Errors
///
/// returns an error when the directory or one of its files cannot be read, or
/// when a collection does not match its id.
pub fn load(state: &Path) -> Result<Vec<Collection>> {
    let directory = state.join("collections");
    let listing = fs::read_dir(&directory).map_err(|source| Error::Io {
        path: directory.clone(),
        source,
    })?;
    let mut collections = Vec::new();
    for file in listing {
        let path = file
            .map_err(|source| Error::Io {
                path: directory.clone(),
                source,
            })?
            .path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let collection = read_json::<Collection>(&path)?;
            let expected = content_id("col", &collection.contents)?;
            if expected != collection.id {
                return Err(Error::Verification(format!(
                    "collection {} does not match its contents ({expected})",
                    collection.id
                )));
            }
            collections.push(collection);
        }
    }
    collections.sort_by(|left, right| {
        (&left.contents.started_at, &left.id).cmp(&(&right.contents.started_at, &right.id))
    });
    Ok(collections)
}

/// load one transcript by id. it must match that id, and each body its digest.
///
/// # Errors
///
/// returns an error when the transcript is missing or unreadable, or when it
/// does not match.
pub fn load_transcript(state: &Path, id: &str) -> Result<Transcript> {
    let stored = read_json::<Transcript>(&transcript_path(state, id))?;
    if stored.id != id {
        return Err(Error::Verification(format!(
            "transcript file {id} holds transcript {}",
            stored.id
        )));
    }
    transcript::verify(&stored)?;
    Ok(stored)
}

fn transcript_path(state: &Path, id: &str) -> PathBuf {
    state.join("transcripts").join(format!("{id}.json"))
}
