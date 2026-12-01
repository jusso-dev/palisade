//! Read one offline release or a data repository's category/entry YAML tree.
use super::{Catalogue, Entry, MAX_ENTRIES};
use palisade_policy::dsl::{Limits, to_json_value};
use serde::{Deserialize, de::DeserializeOwned};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: String,
    version: String,
    date: String,
}

fn read<T: DeserializeOwned>(path: &Path, remaining: &mut usize) -> Result<T, String> {
    let mut source = String::new();
    File::open(path)
        .and_then(|file| file.take(*remaining as u64 + 1).read_to_string(&mut source))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    *remaining = remaining.checked_sub(source.len()).ok_or_else(|| {
        format!(
            "{}: catalogue exceeds the source size limit",
            path.display()
        )
    })?;
    let value =
        to_json_value(&source, &Limits::DEFAULT).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_value(value).map_err(|e| format!("{}: {e}", path.display()))
}

fn children(path: &Path) -> Result<Vec<fs::DirEntry>, String> {
    fs::read_dir(path)
        .and_then(Iterator::collect)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn from_tree(root: &Path, remaining: &mut usize) -> Result<Catalogue, String> {
    let header: Header = read(&root.join("catalogue.yaml"), remaining)?;
    let mut entries = Vec::new();
    for category in children(&root.join("entries"))? {
        if !category.file_type().map_err(|e| e.to_string())?.is_dir() {
            return Err(format!(
                "{}: expected a category directory",
                category.path().display()
            ));
        }
        for file in children(&category.path())? {
            let path = file.path();
            if !file.file_type().map_err(|e| e.to_string())?.is_file()
                || path.extension().and_then(|x| x.to_str()) != Some("yaml")
            {
                return Err(format!("{}: expected an entry YAML file", path.display()));
            }
            if entries.len() >= MAX_ENTRIES {
                return Err(format!("more than {MAX_ENTRIES} catalogue entries"));
            }
            let entry: Entry = read(&path, remaining)?;
            let spelling = serde_json::to_value(entry.category).map_err(|e| e.to_string())?;
            if path.file_stem().and_then(|x| x.to_str()) != Some(&entry.id)
                || spelling.as_str() != category.file_name().to_str()
            {
                return Err(format!(
                    "{}: category directory or filename differs from entry",
                    path.display()
                ));
            }
            entries.push(entry);
        }
    }
    Ok(Catalogue {
        format: header.format,
        version: header.version,
        date: header.date,
        entries,
    })
}

pub(crate) fn load(path: &Path) -> Result<Catalogue, String> {
    let mut remaining = Limits::DEFAULT.max_bytes;
    let mut catalogue: Catalogue = if path.is_dir() {
        from_tree(path, &mut remaining)?
    } else {
        read(path, &mut remaining)?
    };
    catalogue.validate().map_err(|e| e.to_string())?;
    catalogue.entries.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(catalogue)
}
