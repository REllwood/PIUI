//! The folders a person has opened, and whether they trusted each one.
//!
//! The WebView only ever holds an id. It cannot read this file or write to it,
//! so it cannot point an id at another folder or grant trust.

use super::atomic_file::{read_json, write_json};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::os::macos::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const VERSION: u8 = 1;
const MAX_REMEMBERED: usize = 32;

/// Tells a folder apart from another one put at the same path later. The device
/// number is left out because macOS can hand out a new one after a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FolderStamp {
    inode: u64,
    created_seconds: i64,
    created_nanoseconds: i64,
}

impl FolderStamp {
    pub(crate) fn of(folder: &File) -> Result<Self, String> {
        let metadata = folder.metadata().map_err(|_| "workspace unavailable")?;
        Ok(Self {
            inode: metadata.st_ino(),
            created_seconds: metadata.st_birthtime(),
            created_nanoseconds: metadata.st_birthtime_nsec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RememberedWorkspace {
    pub(crate) id: String,
    pub(crate) path: PathBuf,
    pub(crate) stamp: FolderStamp,
    pub(crate) trusted: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Contents {
    version: u8,
    /// Oldest first.
    workspaces: Vec<RememberedWorkspace>,
}

impl Contents {
    fn is_valid(&self) -> bool {
        self.version == VERSION
            && self.workspaces.len() <= MAX_REMEMBERED
            && self.workspaces.iter().enumerate().all(|(index, entry)| {
                is_workspace_id(&entry.id)
                    && entry.path.is_absolute()
                    && self.workspaces[..index]
                        .iter()
                        .all(|earlier| earlier.id != entry.id && earlier.path != entry.path)
            })
    }
}

fn is_workspace_id(id: &str) -> bool {
    id.strip_prefix("workspace-").is_some_and(|rest| {
        rest.len() == 32
            && rest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

pub(crate) struct RememberedWorkspaces {
    file: PathBuf,
    access: Mutex<()>,
}

impl RememberedWorkspaces {
    pub(crate) fn new(file: PathBuf) -> Self {
        Self {
            file,
            access: Mutex::new(()),
        }
    }

    pub(crate) fn by_id(&self, id: &str) -> Option<RememberedWorkspace> {
        self.find(|entry| entry.id == id)
    }

    pub(crate) fn by_folder(&self, path: &Path, stamp: FolderStamp) -> Option<RememberedWorkspace> {
        self.find(|entry| entry.path == path && entry.stamp == stamp)
    }

    /// Makes this the most recent folder. Trust is kept only for the same folder.
    pub(crate) fn remember(&self, id: &str, path: &Path, stamp: FolderStamp) -> Result<(), String> {
        self.change(|workspaces| {
            let trusted = workspaces.iter().any(|entry| {
                entry.id == id && entry.path == path && entry.stamp == stamp && entry.trusted
            });
            workspaces.retain(|entry| entry.id != id && entry.path != path);
            if workspaces.len() >= MAX_REMEMBERED {
                workspaces.remove(0);
            }
            workspaces.push(RememberedWorkspace {
                id: id.into(),
                path: path.into(),
                stamp,
                trusted,
            });
        })
    }

    pub(crate) fn trust(&self, id: &str) -> Result<(), String> {
        self.change(|workspaces| {
            for entry in workspaces.iter_mut().filter(|entry| entry.id == id) {
                entry.trusted = true;
            }
        })
    }

    /// Succeeds only once no later launch can bring this trust back. If the
    /// change cannot be saved, every remembered folder is dropped instead.
    pub(crate) fn forget_trust(&self, id: &str) -> Result<(), String> {
        let saved = self.change(|workspaces| {
            for entry in workspaces.iter_mut().filter(|entry| entry.id == id) {
                entry.trusted = false;
            }
        });
        if saved.is_ok() {
            return Ok(());
        }
        match fs::remove_file(&self.file) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err("workspace-trust-not-forgotten".into())
            }
            _ => Ok(()),
        }
    }

    fn find(&self, matches: impl Fn(&RememberedWorkspace) -> bool) -> Option<RememberedWorkspace> {
        let _access = self.access.lock().ok()?;
        self.read().workspaces.into_iter().find(matches)
    }

    fn change(&self, edit: impl FnOnce(&mut Vec<RememberedWorkspace>)) -> Result<(), String> {
        let _access = self.access.lock().map_err(|_| "workspace unavailable")?;
        let mut contents = self.read();
        let before = contents.workspaces.clone();
        edit(&mut contents.workspaces);
        if contents.workspaces == before {
            return Ok(());
        }
        write_json(&self.file, &contents)
    }

    /// A missing or damaged file means nothing is remembered and nothing is trusted.
    fn read(&self) -> Contents {
        read_json::<Contents>(&self.file)
            .ok()
            .filter(Contents::is_valid)
            .unwrap_or(Contents {
                version: VERSION,
                workspaces: Vec::new(),
            })
    }
}
