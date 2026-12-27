//! the files a pull request changes, with the ones azure devops leaves out.
//!
//! a comparison of two commits doesn't list a file when only its mode changed.
//! it does list the folders above it, with git's id of each before and after.
//! git makes that id from the mode, the name, and the id of everything in the
//! folder, so what a folder holds can be checked against it, and two folders
//! that were checked show every difference between them.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::capture::FOLDER_MODES;
use super::facts::values;
use crate::source::build::object_id;
use crate::transcript::{Termination, Transcript};

const FOLDER: &str = "40000";
const PLAIN: &str = "100644";
const EXECUTABLE: &str = "100755";
/// how many bytes are hashed at most to find out which files of one folder are
/// executable.
const EFFORT: usize = 1 << 26;

/// something in a folder: its mode, and git's id of it.
#[derive(Clone, Debug, PartialEq)]
struct Entry {
    mode: String,
    id: String,
}

/// what a folder holds, by name.
type Entries = BTreeMap<String, Entry>;

/// something that was read, and the transcripts that say so.
type From<T> = (T, BTreeSet<String>);

/// a change to something in a folder. without `old` it is new, and without
/// `new` it is gone.
struct Change {
    name: String,
    old: Option<Entry>,
    new: Option<Entry>,
}

/// a folder that is there before and after, and git's ids of it.
struct Edited {
    path: String,
    old: String,
    new: String,
}

/// a comparison that was read to the end.
pub(super) struct Compared<'a> {
    transcript: &'a Transcript,
    /// the files it lists.
    paths: BTreeSet<String>,
    /// the commits it is between: where the two parted, and the newest one.
    commits: (String, String),
    folders: Vec<Edited>,
    /// what it lists, by the folder it is in.
    changes: BTreeMap<String, Vec<Change>>,
}

/// read a comparison, or say why it doesn't tell which files changed.
pub(super) fn compared(files: &Transcript) -> Result<Compared<'_>, String> {
    if let Some(reason) = files.contents.termination.gap() {
        return Err(reason);
    }
    let pages = files
        .bodies()
        .filter_map(|body| serde_json::from_str::<Value>(body).ok())
        .collect::<Vec<_>>();
    let last = pages.last().unwrap_or(&Value::Null);
    if last["allChangesIncluded"] != true {
        return Err("azure devops did not say that these are all of its files".into());
    }
    let commit = |name: &str| {
        let id = last[name].as_str().filter(|id| object_id(id))?;
        let same = pages.iter().all(|page| page[name] == id);
        same.then(|| id.to_owned())
    };
    let commits = commit("commonCommit").zip(commit("targetCommit"));
    let commits = commits.ok_or("azure devops did not say which commits it compared")?;
    let mut read = Compared {
        transcript: files,
        paths: BTreeSet::new(),
        commits,
        folders: Vec::new(),
        changes: BTreeMap::new(),
    };
    // the folders that are only there before or after.
    let mut moved = BTreeSet::new();
    for page in &pages {
        let changes = page["changes"].as_array();
        for change in changes.ok_or("azure devops did not list its files")? {
            let item = &change["item"];
            let path = item["path"].as_str();
            let path = path.ok_or("azure devops did not name one of its files")?;
            // the old id of something that was renamed is the one under its old name.
            let renamed = change["sourceServerItem"].is_string();
            let old = entry(item, "originalObjectId").filter(|_| !renamed);
            let new = entry(item, "objectId");
            if item["isFolder"] != true {
                read.paths.insert(path.trim_start_matches('/').to_owned());
            } else if let (Some(old), Some(new)) = (&old, &new) {
                read.folders.push(Edited {
                    path: path.to_owned(),
                    old: old.id.clone(),
                    new: new.id.clone(),
                });
            } else if change["changeType"] == "edit" {
                return Err("azure devops did not identify one of its folders".into());
            } else {
                moved.insert(path);
            }
            if let Some((folder, name)) = path.rsplit_once('/') {
                let name = name.to_owned();
                let changes = read.changes.entry(folder.to_owned()).or_default();
                changes.push(Change { name, old, new });
            }
        }
    }
    // git has no empty folders.
    if !moved.iter().all(|path| read.changes.contains_key(*path)) {
        return Err("azure devops did not say what is in one of its folders".into());
    }
    Ok(read)
}

/// an entry as azure devops lists it. it doesn't say whether a file is executable.
fn entry(item: &Value, id: &str) -> Option<Entry> {
    let id = item[id].as_str().filter(|id| object_id(id))?.to_owned();
    let mode = match item["gitObjectType"].as_str()? {
        "tree" => FOLDER,
        "commit" => "160000",
        _ if item["isSymLink"] == true => "120000",
        _ => PLAIN,
    };
    let mode = mode.to_owned();
    Some(Entry { mode, id })
}

/// something to read about a folder.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Wanted {
    /// what is in it at a commit.
    Entries { folder: String, commit: String },
    /// the modes of what is in it, by git's id of the folder.
    Modes { id: String },
}

/// what is known about the folders of a project. git's id of a folder stands
/// for what is in it, so what one pull request showed helps with the next.
#[derive(Default)]
pub(super) struct Folders {
    /// the ones whose modes are known, by their id.
    known: BTreeMap<String, From<Entries>>,
    /// the ones that were listed without modes, by their id.
    listed: BTreeMap<String, From<Entries>>,
    /// the id of the top folder of each commit, and the transcript that says so.
    tops: BTreeMap<String, (String, String)>,
    /// the last folder at each path whose modes were known, by its id.
    latest: BTreeMap<String, String>,
    /// what was tried as the start of a search, and for which id.
    tried: BTreeSet<(String, String)>,
    asked: BTreeSet<Wanted>,
    /// whether azure devops refuses to say the modes to this credential.
    refused: bool,
}

impl Folders {
    /// take in what a reading says about a folder.
    pub fn learn(&mut self, read: &Transcript) {
        let from = BTreeSet::from([read.id.clone()]);
        if read.contents.resource == FOLDER_MODES {
            self.refused |= matches!(
                read.contents.termination,
                Termination::Unauthenticated { .. } | Termination::PermissionDenied { .. }
            );
            let id = read.parameter("id").unwrap_or_default();
            if let Some(entries) = modes(read).filter(|entries| sha1(&object(entries).0) == id) {
                self.known.insert(id.into(), (entries, from));
            }
        } else if let Some((id, entries)) = listing(read) {
            if read.parameter("folder") == Some("/") {
                let commit = read.parameter("commit").unwrap_or_default();
                self.tops
                    .insert(commit.into(), (id.clone(), read.id.clone()));
            }
            self.listed.insert(id, (entries, from));
        }
    }

    /// every file that changed between the commits of a comparison, and the
    /// transcripts that say so. when that isn't known, what to read next. that
    /// is nothing when all of it was asked for before.
    pub fn files(&mut self, compared: &Compared) -> Result<From<BTreeSet<String>>, Vec<Wanted>> {
        let (common, newest) = &compared.commits;
        let mut paths = compared.paths.clone();
        let mut from = BTreeSet::from([compared.transcript.id.clone()]);
        let mut wanted = Vec::new();
        // the top folder is never listed.
        let mut top = None;
        if common != newest {
            for commit in [common, newest] {
                if !self.tops.contains_key(commit) {
                    let (folder, commit) = ("/".into(), commit.clone());
                    wanted.push(Wanted::Entries { folder, commit });
                }
            }
            if let (Some(old), Some(new)) = (self.tops.get(common), self.tops.get(newest)) {
                from.extend([old.1.clone(), new.1.clone()]);
                top = Some(Edited {
                    path: String::new(),
                    old: old.0.clone(),
                    new: new.0.clone(),
                });
            }
        }
        for folder in top.iter().chain(&compared.folders) {
            self.settle(compared, folder);
            let (old, new) = (self.known.get(&folder.old), self.known.get(&folder.new));
            if let (Some((old, one)), Some((new, other))) = (old, new) {
                from.extend(one.iter().chain(other).cloned());
                let changed = differences(old, new);
                let changed = changed.map(|name| format!("{}/{name}", folder.path));
                paths.extend(changed.map(|path| path.trim_start_matches('/').to_owned()));
                continue;
            }
            // the other one usually follows from the first and the comparison.
            let (id, commit) = match new {
                None => (&folder.new, newest),
                Some(_) => (&folder.old, common),
            };
            wanted.push(if self.listed.contains_key(id) {
                Wanted::Modes { id: id.clone() }
            } else {
                let folder = match folder.path.as_str() {
                    "" => "/",
                    path => path,
                };
                Wanted::Entries {
                    folder: folder.to_owned(),
                    commit: commit.clone(),
                }
            });
        }
        if wanted.is_empty() {
            return Ok((paths, from));
        }
        wanted.retain(|wanted| self.asked.insert(wanted.clone()));
        Err(wanted)
    }

    /// whether asking is of no use, since azure devops refused the same before.
    pub fn refuses(&self, wanted: &Wanted) -> bool {
        self.refused && matches!(wanted, Wanted::Modes { .. })
    }

    /// find out what a folder held before and after, as far as what was read
    /// says so.
    fn settle(&mut self, compared: &Compared, folder: &Edited) {
        // the first may only follow from the second.
        for _ in 0..2 {
            for (id, other) in [(&folder.new, &folder.old), (&folder.old, &folder.new)] {
                if !self.known.contains_key(id) {
                    let carried = self.carry(compared, folder, id, other);
                    if let Some(found) = carried.or_else(|| self.search(folder, id)) {
                        self.known.insert(id.clone(), found);
                    }
                }
                if self.known.contains_key(id) {
                    self.latest.insert(folder.path.clone(), id.clone());
                }
            }
        }
    }

    /// what a folder held on one side of a comparison, from what it held on the
    /// other and what changed.
    fn carry(
        &mut self,
        compared: &Compared,
        folder: &Edited,
        id: &str,
        other: &str,
    ) -> Option<From<Entries>> {
        let (start, mut from) = self.known.get(other)?.clone();
        let mut entries = start.clone();
        let changes = compared.changes.get(&folder.path);
        let changes = changes.into_iter().flatten().map(|change| {
            if id == folder.new {
                (&change.name, &change.old, &change.new)
            } else {
                (&change.name, &change.new, &change.old)
            }
        });
        // a file can make way for a folder of the same name.
        for (name, ..) in changes.clone().filter(|(_, gone, _)| gone.is_some()) {
            entries.remove(name);
        }
        for (name, _, there) in changes {
            entries.extend(there.clone().map(|entry| (name.clone(), entry)));
        }
        let entries = self.solve(like(entries, &start), id)?;
        from.insert(compared.transcript.id.clone());
        Some((entries, from))
    }

    /// what a folder held, from a list of it. its files are most likely
    /// executable when they were at another commit.
    fn search(&mut self, folder: &Edited, id: &str) -> Option<From<Entries>> {
        let (mut entries, from) = self.listed.get(id)?.clone();
        let latest = self.latest.get(&folder.path);
        if let Some((latest, _)) = latest.and_then(|latest| self.known.get(latest)) {
            entries = like(entries, latest);
        }
        Some((self.solve(entries, id)?, from))
    }

    fn solve(&mut self, entries: Entries, id: &str) -> Option<Entries> {
        let start = (sha1(&object(&entries).0), id.to_owned());
        self.tried.insert(start).then(|| solve(entries, id))?
    }
}

/// the names of what differs between two folders, without the folders in them.
fn differences<'a>(old: &'a Entries, new: &'a Entries) -> impl Iterator<Item = &'a String> {
    let names = old.keys().chain(new.keys()).collect::<BTreeSet<_>>();
    names.into_iter().filter(|name| {
        let sides = [old.get(*name), new.get(*name)];
        let file = |entry: &Entry| entry.mode != FOLDER;
        sides[0] != sides[1] && sides.into_iter().flatten().any(file)
    })
}

/// the same entries, with the files executable that are so in `other`.
fn like(mut entries: Entries, other: &Entries) -> Entries {
    for (name, entry) in &mut entries {
        let executable = other
            .get(name)
            .is_some_and(|other| other.mode == EXECUTABLE);
        if entry.mode == PLAIN && executable {
            EXECUTABLE.clone_into(&mut entry.mode);
        }
    }
    entries
}

/// git's id of a folder and what is in it, from a list without modes.
fn listing(read: &Transcript) -> Option<(String, Entries)> {
    if read.contents.termination.gap().is_some() {
        return None;
    }
    let folder = read.parameter("folder")?;
    let (mut id, mut entries) = (None, Entries::new());
    for item in values(read) {
        let path = item["path"].as_str()?;
        let entry = entry(&item, "objectId")?;
        if path == folder {
            id = Some(entry.id);
        } else {
            entries.insert(path.rsplit_once('/')?.1.to_owned(), entry);
        }
    }
    Some((id?, entries))
}

/// what is in a folder, from a list with modes.
fn modes(read: &Transcript) -> Option<Entries> {
    if read.contents.termination.gap().is_some() {
        return None;
    }
    let body = serde_json::from_str::<Value>(read.bodies().last()?).ok()?;
    let entries = body["treeEntries"].as_array()?.iter().map(|entry| {
        let mode = entry["mode"].as_str()?.trim_start_matches('0').to_owned();
        let id = entry["objectId"].as_str()?.to_owned();
        Some((
            entry["relativePath"].as_str()?.to_owned(),
            Entry { mode, id },
        ))
    });
    entries.collect()
}

/// find out which files of a folder are executable: the ones that give it its
/// id. few files are, so the fewest changes to `entries` are tried first.
/// `None` when nothing fits, such as when `entries` lacks something.
fn solve(mut entries: Entries, id: &str) -> Option<Entries> {
    let (mut object, files) = object(&entries);
    let mut tries = EFFORT / object.len();
    let starts = files.iter().map(|(start, _)| *start).collect::<Vec<_>>();
    if !(0..=starts.len()).any(|count| fits(&mut object, &starts, count, id, &mut tries)) {
        return None;
    }
    for (start, name) in files {
        let mode = &object[start..start + PLAIN.len()];
        if let Some(entry) = entries.get_mut(&name) {
            entry.mode = String::from_utf8_lossy(mode).into_owned();
        }
    }
    Some(entries)
}

/// whether changing the modes of `count` of the files at `starts` gives a
/// folder this id. the folder is left with the modes that do.
fn fits(object: &mut [u8], starts: &[usize], count: usize, id: &str, tries: &mut usize) -> bool {
    if count == 0 {
        *tries = tries.saturating_sub(1);
        return sha1(object) == id;
    }
    for (index, start) in starts.iter().enumerate() {
        if *tries == 0 || starts.len() - index < count {
            return false;
        }
        flip(object, *start);
        if fits(object, &starts[index + 1..], count - 1, id, tries) {
            return true;
        }
        flip(object, *start);
    }
    false
}

/// make the file whose mode is at `start` executable, or not any more.
fn flip(object: &mut [u8], start: usize) {
    let mode = &mut object[start..start + PLAIN.len()];
    let other = if mode == PLAIN.as_bytes() {
        EXECUTABLE
    } else {
        PLAIN
    };
    mode.copy_from_slice(other.as_bytes());
}

/// a folder as git stores it, and where the mode of each file is in that.
fn object(entries: &Entries) -> (Vec<u8>, Vec<(usize, String)>) {
    // git sorts a folder as if its name ended in a slash.
    let mut sorted = entries.iter().collect::<Vec<_>>();
    sorted.sort_by_key(|(name, entry)| {
        let end = if entry.mode == FOLDER { "/" } else { "" };
        format!("{name}{end}")
    });
    let (mut body, mut files) = (Vec::new(), Vec::new());
    for (name, entry) in sorted {
        if entry.mode == PLAIN || entry.mode == EXECUTABLE {
            files.push((body.len(), name.clone()));
        }
        body.extend(format!("{} {name}\0", entry.mode).bytes());
        let digits = entry.id.as_bytes().chunks(2);
        body.extend(digits.filter_map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        }));
    }
    let mut object = format!("tree {}\0", body.len()).into_bytes();
    for (start, _) in &mut files {
        *start += object.len();
    }
    object.extend(body);
    (object, files)
}

/// the sha-1 of some bytes, in hex. git's ids are made with it.
fn sha1(bytes: &[u8]) -> String {
    let mut state = [
        0x6745_2301_u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let (whole, rest) = bytes.as_chunks::<64>();
    // the end is padded to a whole block with a one, zeros, and the length in bits.
    let mut end = rest.to_vec();
    end.push(0x80);
    while end.len() % 64 != 56 {
        end.push(0);
    }
    end.extend((bytes.len() as u64 * 8).to_be_bytes());
    for block in whole.iter().chain(end.as_chunks::<64>().0) {
        let mut words = [0_u32; 80];
        for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = bytes
                .iter()
                .fold(0, |word, byte| word << 8 | u32::from(*byte));
        }
        for at in 16..80 {
            let word = words[at - 3] ^ words[at - 8] ^ words[at - 14] ^ words[at - 16];
            words[at] = word.rotate_left(1);
        }
        let mut now = state;
        for (at, word) in words.into_iter().enumerate() {
            let [first, x, y, z, last] = now;
            let (mixed, constant) = match at {
                0..20 => (x & y | !x & z, 0x5a82_7999),
                20..40 => (x ^ y ^ z, 0x6ed9_eba1),
                40..60 => (x & y | x & z | y & z, 0x8f1b_bcdc),
                _ => (x ^ y ^ z, 0xca62_c1d6),
            };
            let next = [mixed, last, constant, word]
                .into_iter()
                .fold(first.rotate_left(5), u32::wrapping_add);
            now = [next, first, x.rotate_left(30), y, z];
        }
        for (total, value) in state.iter_mut().zip(now) {
            *total = total.wrapping_add(value);
        }
    }
    state.map(|word| format!("{word:08x}")).concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// what git calls the folder below, as `git mktree` says.
    const ID: &str = "0cc9c7d93ff99eb65deabfe3d67cdc6223bf7243";

    fn folder(executable: &str) -> Entries {
        let entry = |(name, mode): (&str, &str)| {
            let mode = if name == executable { EXECUTABLE } else { mode };
            let (mode, id) = (mode.to_owned(), "a".repeat(40));
            (name.to_owned(), Entry { mode, id })
        };
        let entries = [
            ("README.md", PLAIN),
            ("build.sh", PLAIN),
            // git sorts this folder after the file.
            ("deploy", FOLDER),
            ("deploy.md", PLAIN),
            ("latest", "120000"),
            ("vendor", "160000"),
        ];
        entries.map(entry).into()
    }

    #[test]
    fn a_folder_has_the_id_git_gives_it() {
        assert_eq!(sha1(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        // the length doesn't fit into the block the text ends in.
        let text = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(sha1(text), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        assert_eq!(sha1(&object(&folder("build.sh")).0), ID);
    }

    #[test]
    fn the_id_says_which_files_are_executable() {
        let found = Some(folder("build.sh"));
        for start in ["", "build.sh", "README.md"] {
            assert_eq!(solve(folder(start), ID), found, "{start}");
        }
        let mut lacking = folder("build.sh");
        lacking.remove("latest");
        assert_eq!(solve(lacking, ID), None);
    }

    #[test]
    fn a_search_ends_after_its_tries() {
        let (mut object, files) = object(&folder(""));
        let starts = files.iter().map(|(start, _)| *start).collect::<Vec<_>>();
        // the second of the three files is the executable one.
        for (tries, found) in [(1, false), (2, true)] {
            let mut left = tries;
            let fits = fits(&mut object, &starts, 1, ID, &mut left);
            assert_eq!((fits, left), (found, 0), "{tries}");
        }
    }
}
