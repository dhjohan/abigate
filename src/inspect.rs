//! Target-free inspection: what an artifact requires, with no verdict.
//!
//! `abigate check` answers "does this artifact run on target X" and can only
//! answer once a target is chosen. Users frequently want the opposite first:
//! *what does this release artifact actually require*, with evidence, before
//! deciding which targets to gate on. `inspect` answers that and prints no
//! verdict at all - a verdict is `check`'s contract, and an inspection that
//! fabricated one would be the silent-pass defect this tool exists to
//! prevent.
//!
//! Everything reported here is already established by the analysis `check`
//! performs (loader, `DT_NEEDED`, versioned-symbol floors, declared and
//! observed ISA levels); no analysis is re-run and no policy is consulted.

use std::collections::BTreeMap;
use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::analyze::AnalyzedArtifact;
use crate::elf::VersionKind;

/// Schema marker for the inspection document. Additive-only from here, like
/// the report schema: new fields may appear, existing fields never change
/// meaning.
pub const INSPECTION_SCHEMA_VERSION: &str = "abigate.inspection/0.1.0";

/// One versioned-symbol floor: the lowest version required from one library
/// namespace, with the symbols that require it. This is the concrete answer
/// to "what glibc does this actually need" - the question `objdump -T`
/// greppers answer by hand.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionFloor {
    /// `GLIBC`, `GLIBCXX`, or `CXXABI`; unparsed namespaces keep their raw name.
    pub namespace: String,
    /// Dotted version, e.g. `2.38`.
    pub version: String,
    /// Symbols requiring this version, sorted, in `name@VERSION` form.
    pub symbols: Vec<String>,
}

/// Per-object requirements. Mirrors the facts `check` evaluates, without any
/// target to evaluate them against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionObject {
    pub object_path: String,
    pub size_bytes: u64,
    pub architecture: String,
    pub architecture_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_isa_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_isa_level: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_features: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub floors: Vec<InspectionFloor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unversioned_imports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// One analyzed artifact with its objects' requirements.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionArtifact {
    pub logical_path: String,
    pub format: String,
    pub size_bytes: u64,
    pub objects: Vec<InspectionObject>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_limits: Vec<String>,
}

/// The full inspection document. No verdict field exists, by design.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inspection {
    pub schema_version: String,
    pub tool_version: String,
    pub artifacts: Vec<InspectionArtifact>,
}

/// Derive a symbol-version floor from one object's imports.
///
/// Only supported namespaces (`GLIBC_`, `GLIBCXX_`, `CXXABI_`) form floors:
/// `GLIBC_PRIVATE` and unparsable names are left to the notes rather than
/// being guessed into a version.
fn floors_for(imports: &[crate::elf::ImportRequirement]) -> Vec<InspectionFloor> {
    let mut grouped: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for import in imports {
        if import.version.kind != VersionKind::Supported {
            continue;
        }
        let (Some(namespace), Some(version)) = (
            import.version.namespace.as_ref(),
            import.version.version.as_ref(),
        ) else {
            continue;
        };
        let symbols = grouped
            .entry((namespace.clone(), version.clone()))
            .or_default();
        symbols.push(format!("{}@{}", import.symbol, import.version.raw));
    }
    grouped
        .into_iter()
        .map(|((namespace, version), mut symbols)| {
            symbols.sort();
            symbols.dedup();
            InspectionFloor {
                namespace,
                version,
                symbols,
            }
        })
        .collect()
}

/// Turn one analyzed artifact into an inspection artifact. Pure: no analysis,
/// no policy, no verdict.
#[must_use]
pub fn inspect(analyzed: &AnalyzedArtifact) -> InspectionArtifact {
    let objects = analyzed
        .objects
        .iter()
        .map(|object| {
            let mut floors = floors_for(&object.elf.imports);
            floors.sort_by(|left, right| {
                (&left.namespace, &left.version).cmp(&(&right.namespace, &right.version))
            });
            InspectionObject {
                object_path: object.object_path.clone(),
                size_bytes: object.size_bytes,
                architecture: object.elf.architecture.clone(),
                architecture_supported: object.elf.architecture_supported,
                interpreter: object.elf.interpreter.clone(),
                declared_isa_level: object.elf.declared_isa_level.clone(),
                observed_isa_level: object
                    .elf
                    .instruction_scan
                    .as_ref()
                    .and_then(|scan| scan.observed_level.clone()),
                observed_features: object
                    .elf
                    .instruction_scan
                    .as_ref()
                    .map(|scan| scan.observed_features.iter().cloned().collect())
                    .unwrap_or_default(),
                needed: object.elf.needed.clone(),
                unversioned_imports: object.elf.unversioned_imports.clone(),
                notes: object.elf.notes.clone(),
                floors,
            }
        })
        .collect();
    InspectionArtifact {
        logical_path: analyzed.path.clone(),
        format: analyzed.format.to_string(),
        size_bytes: analyzed
            .objects
            .first()
            .map(|object| object.size_bytes)
            .unwrap_or_default(),
        objects,
        notes: analyzed.notes.clone(),
        unresolved: analyzed.unresolved.clone(),
        resource_limits: analyzed.resource_limits.clone(),
    }
}

/// Render the inspection as the human scorecard of requirements.
#[must_use]
pub fn render_human(inspection: &Inspection) -> String {
    let mut out = String::new();
    for artifact in &inspection.artifacts {
        let _ = writeln!(
            out,
            "artifact: {} ({}, {} bytes)",
            artifact.logical_path, artifact.format, artifact.size_bytes
        );
        for note in &artifact.notes {
            let _ = writeln!(out, "inspect: note: {note}");
        }
        for limit in &artifact.resource_limits {
            let _ = writeln!(out, "inspect: resource limit: {limit}");
        }
        for object in &artifact.objects {
            let _ = writeln!(
                out,
                "\nobject: {} (raw-elf, {} bytes)",
                object.object_path, object.size_bytes
            );
            let _ = writeln!(out, "  architecture: {}", object.architecture);
            if !object.architecture_supported {
                let _ = writeln!(
                    out,
                    "  architecture support: not analyzed (outside x86-64 support)"
                );
            }
            match &object.interpreter {
                Some(interp) => {
                    let _ = writeln!(out, "  interpreter: {interp}");
                }
                None => {
                    let _ = writeln!(out, "  interpreter: none (static)");
                }
            }
            let _ = writeln!(
                out,
                "  declared ISA: {}",
                object.declared_isa_level.as_deref().unwrap_or("-")
            );
            let observed_features = if object.observed_features.is_empty() {
                String::new()
            } else {
                format!(" ({})", object.observed_features.join(", "))
            };
            let _ = writeln!(
                out,
                "  observed ISA: {}{observed_features}",
                object.observed_isa_level.as_deref().unwrap_or("-"),
            );
            if object.needed.is_empty() {
                let _ = writeln!(out, "  DT_NEEDED: none");
            } else {
                let _ = writeln!(out, "  DT_NEEDED: {}", object.needed.join(", "));
            }
            if object.floors.is_empty() {
                let _ = writeln!(out, "  version floors: none observed");
            }
            for floor in &object.floors {
                let _ = writeln!(
                    out,
                    "  minimum {}: {} (requires {})",
                    floor.namespace,
                    floor.version,
                    floor.symbols.join(", ")
                );
            }
            if !object.unversioned_imports.is_empty() {
                let _ = writeln!(
                    out,
                    "  unversioned imports (presence not checked): {}",
                    object.unversioned_imports.join(", ")
                );
            }
            for note in &object.notes {
                let _ = writeln!(out, "  inspect: note: {note}");
            }
        }
        for unresolved in &artifact.unresolved {
            let _ = writeln!(out, "inspect: unresolved: {unresolved}");
        }
    }
    let _ = writeln!(
        out,
        "\nverdict: not run. `inspect` reports what the artifact requires; run \
         `abigate check <artifact> --target <target>` for a PASS / FAIL / \
         INCOMPLETE verdict."
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::{AnalyzedArtifact, AnalyzedObject};
    use crate::deps::DependencyReport;
    use crate::elf::{ElfFacts, ImportRequirement, NormalizedVersion};

    fn import(symbol: &str, soname: &str, raw: &str) -> ImportRequirement {
        let (namespace, version) = match raw {
            "GLIBC_2.38" => (Some("GLIBC".to_string()), Some("2.38".to_string())),
            "GLIBCXX_3.4.32" => (Some("GLIBCXX".to_string()), Some("3.4.32".to_string())),
            _ => (None, None),
        };
        ImportRequirement {
            symbol: symbol.to_string(),
            soname: soname.to_string(),
            version: NormalizedVersion {
                raw: raw.to_string(),
                kind: VersionKind::Supported,
                namespace,
                version,
            },
        }
    }

    fn facts() -> ElfFacts {
        ElfFacts {
            architecture: "x86_64".to_string(),
            architecture_supported: true,
            kind: "shared object".to_string(),
            interpreter: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            needed: vec!["libc.so.6".to_string(), "libm.so.6".to_string()],
            rpaths: vec![],
            runpaths: vec![],
            imports: vec![
                import("sqrtf", "libm.so.6", "GLIBC_2.38"),
                import("strtol", "libc.so.6", "GLIBC_2.38"),
                import("cxa_throw", "libstdc++.so.6", "GLIBCXX_3.4.32"),
            ],
            unversioned_imports: vec!["dlopen".to_string()],
            ifunc_symbols: vec![],
            gnu_property_isa_needed_bits: None,
            declared_isa_level: Some("x86-64-v2".to_string()),
            instruction_scan: None,
            notes: vec![],
        }
    }

    fn analyzed() -> AnalyzedArtifact {
        AnalyzedArtifact {
            path: "dist/myapp".to_string(),
            format: "raw-elf",
            objects: vec![AnalyzedObject {
                object_path: "dist/myapp".to_string(),
                size_bytes: 1048,
                elf: facts(),
                dependencies: DependencyReport::default(),
                layer: None,
            }],
            package: None,
            wheel: None,
            node: None,
            image: None,
            notes: vec![],
            unresolved: vec![],
            resource_limits: vec![],
        }
    }

    #[test]
    fn floors_group_by_namespace_and_version() {
        let inspection = inspect(&analyzed());
        let object = &inspection.objects[0];
        let glibc = object
            .floors
            .iter()
            .find(|f| f.namespace == "GLIBC")
            .expect("GLIBC floor");
        assert_eq!(glibc.version, "2.38");
        assert_eq!(glibc.symbols, vec!["sqrtf@GLIBC_2.38", "strtol@GLIBC_2.38"]);
        let libstdcxx = object
            .floors
            .iter()
            .find(|f| f.namespace == "GLIBCXX")
            .expect("GLIBCXX floor");
        assert_eq!(libstdcxx.version, "3.4.32");
    }

    #[test]
    fn human_output_reports_floors_and_no_verdict() {
        let inspection = Inspection {
            schema_version: INSPECTION_SCHEMA_VERSION.to_string(),
            tool_version: crate::model::TOOL_VERSION.to_string(),
            artifacts: vec![inspect(&analyzed())],
        };
        let text = render_human(&inspection);
        assert!(text.contains("minimum GLIBC: 2.38"), "{text}");
        assert!(text.contains("DT_NEEDED: libc.so.6, libm.so.6"), "{text}");
        assert!(text.contains("verdict: not run"), "{text}");
        for verdict in ["PASS", "FAIL", "INCOMPLETE"] {
            assert!(!text.contains(&format!("verdict {verdict}")), "{text}");
        }
    }

    #[test]
    fn private_and_unsupported_versions_do_not_form_floors() {
        let mut artifact = analyzed();
        artifact.objects[0].elf.imports.push(ImportRequirement {
            symbol: "memcpy".to_string(),
            soname: "libc.so.6".to_string(),
            version: NormalizedVersion {
                raw: "GLIBC_PRIVATE".to_string(),
                kind: VersionKind::Private,
                namespace: Some("GLIBC_PRIVATE".to_string()),
                version: None,
            },
        });
        let inspection = inspect(&artifact);
        let symbols: Vec<&str> = inspection.objects[0]
            .floors
            .iter()
            .flat_map(|floor| floor.symbols.iter().map(String::as_str))
            .collect();
        assert!(!symbols.contains(&"memcpy@GLIBC_PRIVATE"), "{symbols:?}");
    }
}
