use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::arg::Arg;

/// One manifest record: a source under `fixtures/corpus` and the constructor arguments it compiles with.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub id: String,
    pub ctor: Vec<Arg>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_return: bool,
}

#[derive(Clone, Debug)]
pub struct CorpusEntry {
    pub id: String,
    pub source: String,
    pub ctor: Vec<Arg>,
    pub allow_return: bool,
}

pub struct Corpus {
    pub entries: BTreeMap<String, CorpusEntry>,
}

pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

pub fn manifest_path() -> PathBuf {
    fixtures_dir().join("corpus.json")
}

/// Every `.sil` file under `fixtures/corpus`, as `group/name` ids.
pub fn source_ids() -> Vec<String> {
    let root = fixtures_dir().join("corpus");
    let mut ids = Vec::new();
    for group in fs::read_dir(&root).expect("corpus dir") {
        let group = group.expect("dir entry").path();
        if !group.is_dir() {
            continue;
        }
        for file in fs::read_dir(&group).expect("group dir") {
            let file = file.expect("dir entry").path();
            if file.extension().is_some_and(|ext| ext == "sil") {
                let id = format!(
                    "{}/{}",
                    group.file_name().unwrap().to_string_lossy(),
                    file.file_stem().unwrap().to_string_lossy()
                );
                ids.push(id);
            }
        }
    }
    ids.sort();
    ids
}

pub fn read_source(id: &str) -> String {
    let path = fixtures_dir().join("corpus").join(format!("{id}.sil"));
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

pub fn read_manifest() -> Vec<ManifestEntry> {
    let text = fs::read_to_string(manifest_path()).expect("read corpus.json");
    serde_json::from_str(&text).expect("parse corpus.json")
}

impl Corpus {
    pub fn load() -> Self {
        let entries = read_manifest()
            .into_iter()
            .map(|entry| {
                let source = read_source(&entry.id);
                (entry.id.clone(), CorpusEntry { id: entry.id, source, ctor: entry.ctor, allow_return: entry.allow_return })
            })
            .collect();
        Self { entries }
    }

    pub fn get(&self, id: &str) -> Result<&CorpusEntry, String> {
        self.entries.get(id).ok_or_else(|| format!("unknown corpus source `{id}`"))
    }
}
