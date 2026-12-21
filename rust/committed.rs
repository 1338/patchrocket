use std::path::Path;

use crate::worker::git_bytes;

pub(crate) fn relative_path(path: &str) -> bool {
    path.len() <= 512
        && path.split('/').all(|part| {
            part.as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                && !part.ends_with('.')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        })
}

pub(crate) fn revision_id(id: &str) -> bool {
    matches!(id.len(), 40 | 64)
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn text(repo: &Path, revision: &str, file: &str) -> Result<String, &'static str> {
    String::from_utf8(bytes(repo, revision, file, 1_048_576)?)
        .map_err(|_| "The committed source file is not UTF-8.")
}

pub(crate) fn bytes(
    repo: &Path,
    revision: &str,
    file: &str,
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    if !relative_path(file) || !revision_id(revision) {
        return Err("Supply a committed regular file and full Git revision.");
    }
    if git_bytes(
        repo,
        &["--no-replace-objects", "cat-file", "-t", revision],
        64,
    )? != b"commit\n"
    {
        return Err("The recorded source revision is not a Git commit.");
    }
    let entry = git_bytes(
        repo,
        &[
            "--no-replace-objects",
            "--literal-pathspecs",
            "ls-tree",
            "-z",
            revision,
            "--",
            file,
        ],
        4096,
    )?;
    let entry =
        std::str::from_utf8(&entry).map_err(|_| "The committed source file is unavailable.")?;
    let (meta, path) = entry
        .strip_suffix('\0')
        .and_then(|entry| entry.split_once('\t'))
        .ok_or("The committed source file is unavailable.")?;
    let metadata = meta.split(' ').collect::<Vec<_>>();
    if path != file
        || metadata.len() != 3
        || !matches!(metadata[0], "100644" | "100755")
        || metadata[1] != "blob"
        || !revision_id(metadata[2])
    {
        return Err("The traced source path must be a committed regular file.");
    }
    git_bytes(
        repo,
        &["--no-replace-objects", "cat-file", "blob", metadata[2]],
        limit,
    )
}

pub(crate) fn single_line_patch(
    file: &str,
    raw: &str,
    edited: &str,
) -> Result<String, &'static str> {
    line_patch(file, raw, edited, 1)
}

pub(crate) fn line_patch(
    file: &str,
    raw: &str,
    edited: &str,
    expected_lines: usize,
) -> Result<String, &'static str> {
    let before = raw.split_inclusive('\n').collect::<Vec<_>>();
    let after = edited.split_inclusive('\n').collect::<Vec<_>>();
    if before.len() != after.len() || !relative_path(file) {
        return Err("The candidate is not a single-file static edit.");
    }
    let differences: Vec<_> = before
        .iter()
        .zip(&after)
        .enumerate()
        .filter_map(|(line, pair)| (pair.0 != pair.1).then_some(line))
        .collect();
    let [first_line, ..] = differences.as_slice() else {
        return Err("The candidate does not change the source file.");
    };
    if differences.len() != expected_lines {
        return Err("The candidate changes an unexpected number of lines.");
    }
    let start = first_line.saturating_sub(3);
    let end = (differences.last().unwrap_or(first_line) + 4).min(before.len());
    let count = end - start;
    let first = start + 1;
    let mut patch = format!(
        "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -{first},{count} +{first},{count} @@\n"
    );
    for index in start..end {
        if before[index] != after[index] {
            patch_line(&mut patch, '-', before[index]);
            patch_line(&mut patch, '+', after[index]);
        } else {
            patch_line(&mut patch, ' ', before[index]);
        }
    }
    if patch.len() > 300_000 {
        return Err("The candidate patch exceeds the worker patch size limit.");
    }
    Ok(patch)
}

fn patch_line(patch: &mut String, marker: char, value: &str) {
    patch.push(marker);
    patch.push_str(value);
    if !value.ends_with('\n') {
        patch.push_str("\n\\ No newline at end of file\n");
    }
}

pub(crate) fn patch_after_deletions(
    file: &str,
    raw: &str,
    edited: &str,
    deleted: &std::collections::BTreeSet<usize>,
) -> Result<String, &'static str> {
    let before = raw.split_inclusive('\n').collect::<Vec<_>>();
    let after = edited.split_inclusive('\n').collect::<Vec<_>>();
    if !relative_path(file) || before.len().checked_sub(deleted.len()) != Some(after.len()) {
        return Err("The candidate does not match the approved single-file edit.");
    }
    let mut patch = format!(
        "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -1,{} +1,{} @@\n",
        before.len(),
        after.len()
    );
    let mut after = after.into_iter();
    let mut replacements = 0;
    for (index, line) in before.into_iter().enumerate() {
        if deleted.contains(&index) {
            patch_line(&mut patch, '-', line);
        } else {
            let replacement = after
                .next()
                .ok_or("The overlay edit does not align with the source.")?;
            if line == replacement {
                patch_line(&mut patch, ' ', line);
            } else {
                replacements += 1;
                patch_line(&mut patch, '-', line);
                patch_line(&mut patch, '+', replacement);
            }
        }
    }
    if after.next().is_some() || replacements != 1 || patch.len() > 300_000 {
        return Err("The overlay edit is invalid or exceeds the worker patch size limit.");
    }
    Ok(patch)
}

pub(crate) fn branch_at(path: &Path, expected: &str) -> Option<String> {
    let branch =
        String::from_utf8(git_bytes(path, &["symbolic-ref", "--quiet", "HEAD"], 256).ok()?).ok()?;
    let branch = branch
        .trim_end()
        .strip_prefix("refs/heads/")
        .filter(|branch| crate::remote_git::valid_base(branch))?;
    let revision =
        String::from_utf8(git_bytes(path, &["rev-parse", "--verify", "HEAD^{commit}"], 256).ok()?)
            .ok()?;
    (revision.trim_end() == expected).then(|| branch.to_owned())
}
