use std::collections::BTreeMap;

use crate::error::Result;

pub const SUPPORTED_ARCHITECTURE: &str = "x86_64";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DependencyState {
    Resolved { via: String },
    Unresolved,
    PresentElsewhere,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyEdge {
    pub soname: String,
    pub state: DependencyState,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DependencyReport {
    pub attempted: bool,
    pub edges: Vec<DependencyEdge>,
    pub unsupported_tokens: Vec<String>,
    pub unsupported_paths: Vec<String>,
    pub present_elsewhere_without_search_dirs: Vec<String>,
}

pub struct PackageIndex {
    paths: Vec<String>,
    basenames: BTreeMap<String, Vec<String>>,
}

impl PackageIndex {
    #[must_use]
    pub fn from_members(members: impl IntoIterator<Item = String>) -> Self {
        let mut paths: Vec<String> = Vec::new();
        let mut basenames: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for path in members {
            if let Some((_, base)) = path.rsplit_once('/') {
                basenames
                    .entry(base.to_string())
                    .or_default()
                    .push(path.clone());
            } else {
                basenames
                    .entry(path.clone())
                    .or_default()
                    .push(path.clone());
            }
            paths.push(path);
        }
        PackageIndex { paths, basenames }
    }

    #[must_use]
    pub fn contains_path(&self, path: &str) -> bool {
        self.paths.iter().any(|member| member == path)
    }

    #[must_use]
    pub fn contains_basename(&self, soname: &str) -> bool {
        self.basenames.contains_key(soname)
    }
}

#[must_use]
pub fn is_core_soname(soname: &str) -> bool {
    matches!(
        soname,
        "libc.so.6"
            | "libm.so.6"
            | "libpthread.so.0"
            | "libdl.so.2"
            | "librt.so.1"
            | "libstdc++.so.6"
            | "libgcc_s.so.1"
    )
}

#[must_use]
pub fn object_directory(object_path: &str) -> String {
    object_path
        .rsplit_once('/')
        .map(|(directory, _)| directory.to_string())
        .unwrap_or_default()
}

fn join_path(directory: &str, relative: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let base = directory.split('/');
    for segment in base {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    for segment in relative.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

pub struct RunpathEntry {
    pub directory: Option<String>,
    pub unsupported_token: Option<String>,
    pub unsupported_path: Option<String>,
}

fn normalize_segments(expanded: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for segment in expanded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn dynamic_token_value(token: &str, object_dir: &str, architecture: &str) -> Option<String> {
    match token {
        "ORIGIN" => Some(if object_dir.is_empty() {
            ".".to_string()
        } else {
            object_dir.to_string()
        }),
        "LIB" if architecture == SUPPORTED_ARCHITECTURE => Some("lib64".to_string()),
        "PLATFORM" if architecture == SUPPORTED_ARCHITECTURE => {
            Some(SUPPORTED_ARCHITECTURE.to_string())
        }
        _ => None,
    }
}

fn expand_runpath(entry: &str, object_dir: &str, architecture: &str) -> RunpathEntry {
    let mut expanded = String::new();
    let mut rest = entry;
    let mut unsupported_token = None;
    let mut unsupported_path = None;
    let mut origin_expanded = false;
    while !rest.is_empty() {
        let Some(start) = rest.find('$') else {
            expanded.push_str(rest);
            break;
        };
        expanded.push_str(rest.get(..start).unwrap_or(""));
        let after = rest.get(start..).unwrap_or("");
        if let Some(body) = after.strip_prefix("${") {
            let Some(end) = body.find('}') else {
                unsupported_token = Some(rest.get(start..).unwrap_or("").to_string());
                break;
            };
            let token = body.get(..end).unwrap_or("");
            match dynamic_token_value(token, object_dir, architecture) {
                Some(value) => {
                    if token == "ORIGIN" {
                        origin_expanded = true;
                    }
                    expanded.push_str(&value);
                }
                None => unsupported_token = Some(format!("${{{token}}}")),
            }
            rest = body.get(end + 1..).unwrap_or("");
        } else {
            let after_token = after.get(1..).unwrap_or("");
            let end = after_token
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(after_token.len());
            let token = after_token.get(..end).unwrap_or("");
            match dynamic_token_value(token, object_dir, architecture) {
                Some(value) => {
                    if token == "ORIGIN" {
                        origin_expanded = true;
                    }
                    expanded.push_str(&value);
                }
                None => unsupported_token = Some(format!("${token}")),
            }
            rest = after_token.get(end..).unwrap_or("");
        }
    }
    let directory = if unsupported_token.is_some() {
        None
    } else if expanded.starts_with('/') {
        let mut parts: Vec<&str> = Vec::new();
        let mut escaped = false;
        for segment in expanded.split('/') {
            match segment {
                "" | "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        escaped = true;
                    }
                }
                other => parts.push(other),
            }
        }
        if escaped {
            unsupported_path = Some(entry.to_string());
            None
        } else {
            Some(format!("/{}", parts.join("/")))
        }
    } else if origin_expanded {
        normalize_segments(&expanded)
    } else {
        unsupported_path = Some(entry.to_string());
        None
    };
    RunpathEntry {
        directory,
        unsupported_token,
        unsupported_path,
    }
}

pub fn resolve(
    needed: &[String],
    rpaths: &[String],
    runpaths: &[String],
    object_path: &str,
    architecture: &str,
    index: &PackageIndex,
) -> Result<DependencyReport> {
    let object_dir = object_directory(object_path);
    let mut report = DependencyReport {
        attempted: true,
        ..DependencyReport::default()
    };
    let mut search_dirs: Vec<String> = Vec::new();
    let mut origin_labels: Vec<String> = Vec::new();
    // ld.so(8): DT_RPATH is consulted only when DT_RUNPATH is absent, so DT_RUNPATH
    // fully replaces it rather than supplementing it.
    let runpath_present = !runpaths.is_empty();
    let labeled: Vec<(&String, &str)> = if runpath_present {
        runpaths.iter().map(|entry| (entry, "DT_RUNPATH")).collect()
    } else {
        rpaths.iter().map(|entry| (entry, "DT_RPATH")).collect()
    };
    for (entry, source_label) in labeled {
        for raw in entry.split(':') {
            if raw.is_empty() {
                continue;
            }
            let expanded = expand_runpath(raw, &object_dir, architecture);
            if let Some(token) = expanded.unsupported_token {
                if !report.unsupported_tokens.contains(&token) {
                    report.unsupported_tokens.push(token);
                }
            }
            if let Some(path) = expanded.unsupported_path {
                if !report.unsupported_paths.contains(&path) {
                    report.unsupported_paths.push(path);
                }
            }
            if let Some(directory) = expanded.directory {
                let label = if raw.contains("$ORIGIN") || raw.contains("${ORIGIN}") {
                    "$ORIGIN"
                } else {
                    source_label
                };
                if !search_dirs.contains(&directory) {
                    search_dirs.push(directory.clone());
                    origin_labels.push(label.to_string());
                }
            }
        }
    }

    for soname in needed {
        if is_core_soname(soname) {
            continue;
        }
        let mut resolved = None;
        if soname.contains('/') {
            let candidate = if let Some(anchored) = soname.strip_prefix('/') {
                join_path("", anchored)
            } else {
                join_path(&object_dir, soname)
            };
            if let Some(candidate) = candidate {
                if index.contains_path(&candidate) {
                    let via = if soname.starts_with('/') {
                        format!("direct pathname ({candidate})")
                    } else {
                        format!("object-relative pathname ({candidate})")
                    };
                    resolved = Some(DependencyEdge {
                        soname: soname.clone(),
                        state: DependencyState::Resolved { via },
                    });
                }
            }
        } else {
            for (position, directory) in search_dirs.iter().enumerate() {
                if let Some(candidate) = join_path(directory, soname) {
                    if index.contains_path(&candidate) {
                        let via = origin_labels
                            .get(position)
                            .cloned()
                            .unwrap_or_else(|| "search path".to_string());
                        resolved = Some(DependencyEdge {
                            soname: soname.clone(),
                            state: DependencyState::Resolved {
                                via: format!("{via} ({candidate})"),
                            },
                        });
                        break;
                    }
                }
            }
        }
        let edge = resolved.unwrap_or_else(|| {
            if index.contains_basename(soname) {
                if !soname.contains('/')
                    && search_dirs.is_empty()
                    && !report
                        .present_elsewhere_without_search_dirs
                        .contains(soname)
                {
                    report
                        .present_elsewhere_without_search_dirs
                        .push(soname.clone());
                }
                DependencyEdge {
                    soname: soname.clone(),
                    state: DependencyState::PresentElsewhere,
                }
            } else {
                DependencyEdge {
                    soname: soname.clone(),
                    state: DependencyState::Unresolved,
                }
            }
        });
        if !report
            .edges
            .iter()
            .any(|existing| existing.soname == edge.soname)
        {
            report.edges.push(edge);
        }
    }
    report.edges.sort_by(|a, b| a.soname.cmp(&b.soname));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(paths: &[&str]) -> PackageIndex {
        PackageIndex::from_members(paths.iter().map(ToString::to_string))
    }

    #[test]
    fn origin_resolves_bundled_library_via_runpath() {
        let index = index(&["bin/app", "bin/lib/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$ORIGIN/lib".to_string()],
            "bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        let edge = report.edges.first().expect("edge recorded");
        assert_eq!(edge.soname, "libhelper.so.1");
        match &edge.state {
            DependencyState::Resolved { via } => {
                assert!(via.contains("$ORIGIN"), "via was {via}");
                assert!(via.contains("bin/lib/libhelper.so.1"), "via was {via}");
            }
            other => panic!("expected resolved, got {other:?}"),
        }
    }

    #[test]
    fn missing_bundled_library_is_unresolved_or_present_elsewhere() {
        let with_elsewhere = index(&["bin/app", "other/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$ORIGIN/lib".to_string()],
            "bin/app",
            "x86_64",
            &with_elsewhere,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::PresentElsewhere)
        );

        let without_hint = index(&["bin/app"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$ORIGIN/lib".to_string()],
            "bin/app",
            "x86_64",
            &without_hint,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::Unresolved)
        );
    }

    #[test]
    fn unsupported_runpath_tokens_are_reported() {
        let index = index(&["bin/app"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$CAPS/lib".to_string(), "${UNKNOWN}/lib".to_string()],
            "bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert!(report.unsupported_tokens.contains(&"$CAPS".to_string()));
        assert!(report
            .unsupported_tokens
            .contains(&"${UNKNOWN}".to_string()));
    }

    #[test]
    fn core_sonames_are_not_bundle_dependencies() {
        let index = index(&["bin/app"]);
        let report = resolve(
            &["libc.so.6".to_string(), "libm.so.6".to_string()],
            &[],
            &["$ORIGIN/lib".to_string()],
            "bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(report.edges, [] as [DependencyEdge; 0]);
    }

    #[test]
    fn origin_escape_above_root_has_no_search_directory() {
        let index = index(&["app", "usr/lib/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$ORIGIN/../lib".to_string()],
            "app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::PresentElsewhere)
        );
    }

    #[test]
    fn absolute_path_escape_above_root_is_unsupported() {
        let index = index(&["app", "lib/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["/../lib".to_string()],
            "app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert!(report.unsupported_paths.contains(&"/../lib".to_string()));
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::PresentElsewhere)
        );
    }

    #[test]
    fn lib_token_expands_to_lib64_on_the_supported_architecture() {
        let index = index(&["app/bin/app", "app/bin/lib64/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$ORIGIN/$LIB".to_string()],
            "app/bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        match &report.edges.first().map(|edge| edge.state.clone()) {
            Some(DependencyState::Resolved { via }) => {
                assert!(
                    via.contains("app/bin/lib64/libhelper.so.1"),
                    "via was {via}"
                );
            }
            other => panic!("expected resolved via lib64, got {other:?}"),
        }
    }

    #[test]
    fn lib_token_is_unsupported_on_other_architectures() {
        let index = index(&["app/bin/app"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$ORIGIN/$LIB".to_string()],
            "app/bin/app",
            "aarch64",
            &index,
        )
        .expect("resolution succeeds");
        assert!(report.unsupported_tokens.contains(&"$LIB".to_string()));
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::Unresolved)
        );
    }

    #[test]
    fn platform_token_expands_on_the_supported_architecture() {
        let index = index(&["app/bin/app", "app/bin/x86_64/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$ORIGIN/${PLATFORM}".to_string()],
            "app/bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::Resolved {
                via: "$ORIGIN (app/bin/x86_64/libhelper.so.1)".to_string(),
            })
        );
    }

    #[test]
    fn runpath_replaces_rpath_like_the_dynamic_loader() {
        let index = index(&["app/bin/app", "app/bin/rpath/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &["$ORIGIN/rpath".to_string()],
            &["$ORIGIN/nowhere".to_string()],
            "app/bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        match &report.edges.first().map(|edge| edge.state.clone()) {
            Some(DependencyState::Resolved { via }) => {
                panic!("rpath must not resolve when runpath exists, got {via}")
            }
            other => assert_eq!(
                other,
                &Some(DependencyState::PresentElsewhere),
                "rpath must not resolve when runpath exists"
            ),
        }
    }

    #[test]
    fn rpath_is_used_when_runpath_is_absent() {
        let index = index(&["app/bin/app", "app/bin/rpath/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &["$ORIGIN/rpath".to_string()],
            &[],
            "app/bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        match &report.edges.first().map(|edge| edge.state.clone()) {
            Some(DependencyState::Resolved { via }) => {
                assert!(
                    via.contains("app/bin/rpath/libhelper.so.1"),
                    "via was {via}"
                );
                assert!(!via.contains("DT_RUNPATH"), "via was {via}");
            }
            other => panic!("expected rpath resolution, got {other:?}"),
        }
    }

    #[test]
    fn empty_runpath_entry_still_disables_rpath() {
        let index = index(&["app/bin/app", "app/bin/rpath/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &["$ORIGIN/rpath".to_string()],
            &[String::default()],
            "app/bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::PresentElsewhere)
        );
        assert_eq!(report.unsupported_paths, [] as [String; 0]);
        assert_eq!(
            report.present_elsewhere_without_search_dirs,
            ["libhelper.so.1".to_string()]
        );
    }

    #[test]
    fn lowercase_dynamic_tokens_are_unsupported() {
        let index = index(&["app/bin/app", "app/bin/lib/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &["$origin/lib".to_string(), "${platform}".to_string()],
            "app/bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert!(report.unsupported_tokens.contains(&"$origin".to_string()));
        assert!(report
            .unsupported_tokens
            .contains(&"${platform}".to_string()));
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::PresentElsewhere)
        );
    }

    #[test]
    fn relative_entry_without_origin_is_an_unsupported_path() {
        let index = index(&["app/bin/app", "app/bin/lib/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &["lib".to_string()],
            &[],
            "app/bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(report.unsupported_paths, ["lib".to_string()]);
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::PresentElsewhere)
        );
    }

    #[test]
    fn slash_needed_resolves_against_the_archive_root() {
        let index = index(&["bin/app", "usr/lib/libhelper.so.1"]);
        let report = resolve(
            &["/usr/lib/libhelper.so.1".to_string()],
            &[],
            &[],
            "bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::Resolved {
                via: "direct pathname (usr/lib/libhelper.so.1)".to_string(),
            })
        );
    }

    #[test]
    fn slash_needed_resolves_relative_to_the_object_directory() {
        let index = index(&["bin/app", "lib/libhelper.so.1"]);
        let report = resolve(
            &["../lib/libhelper.so.1".to_string()],
            &[],
            &[],
            "bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::Resolved {
                via: "object-relative pathname (lib/libhelper.so.1)".to_string(),
            })
        );
    }

    #[test]
    fn slash_needed_without_exact_member_is_unresolved() {
        let index = index(&["bin/app", "elsewhere/libhelper.so.1"]);
        let report = resolve(
            &["/usr/lib/libhelper.so.1".to_string()],
            &[],
            &[],
            "bin/app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::Unresolved)
        );
        assert_eq!(
            report.present_elsewhere_without_search_dirs,
            [] as [String; 0]
        );
    }

    #[test]
    fn present_elsewhere_without_search_dirs_signals_uncertainty() {
        let index = index(&["app", "other/libhelper.so.1"]);
        let report = resolve(
            &["libhelper.so.1".to_string()],
            &[],
            &[],
            "app",
            "x86_64",
            &index,
        )
        .expect("resolution succeeds");
        assert_eq!(
            report.edges.first().map(|edge| edge.state.clone()),
            Some(DependencyState::PresentElsewhere)
        );
        assert_eq!(
            report.present_elsewhere_without_search_dirs,
            ["libhelper.so.1".to_string()]
        );
    }
}
