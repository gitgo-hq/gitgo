//! The API version change each vendor sees, from what [`crate::detect`]
//! found and the versions pinned in the head tree.
//!
//! A version pinned in code decides the version a client sends, so:
//! 1. a changed pin is the change (an SDK change in the same pull request
//!    only travels along as evidence);
//! 2. an SDK change where the code pins a version and the pull request does
//!    not change the pin moves nothing: requests keep the pinned version;
//! 3. otherwise the change is between the versions the old and the new SDK
//!    release send ([`crate::default_api`]).
//!
//! Each package is resolved on its own: in a monorepo one app may pin its
//! version while another pins none, and the second app's requests move with
//! its own SDK release whatever the first one pins.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use gitgo_core::{ApiUsage, UsageKind};
use serde::Serialize;

use crate::detect::pins::{is_shopify_version, is_stripe_version, shopify_enum_member};
use crate::detect::{Detection, NullApiVersion, PinChange, SdkChange, SourceKind};
use crate::tables::{
    DefaultApi, SHOPIFY_NODE_VERSION_REQUIRED_SINCE, SHOPIFY_NODE_VERSION_REQUIRED_SOURCE,
    built_for, default_api,
};
use crate::vendor::{Ecosystem, Sdk, Vendor};
use crate::version::SdkVersion;

/// One side of a version change.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", content = "version", rename_all = "snake_case")]
pub enum ApiRef {
    Version(String),
    /// No version is sent, so Stripe uses the account's default, which only
    /// the account owner can see.
    AccountDefault,
    Unknown,
}

impl ApiRef {
    pub fn version(&self) -> Option<&str> {
        match self {
            Self::Version(v) => Some(v),
            Self::AccountDefault | Self::Unknown => None,
        }
    }

    fn from_default(default: DefaultApi) -> Self {
        match default {
            DefaultApi::Pinned { api, .. } => Self::Version(api.to_owned()),
            DefaultApi::AccountDefault { .. } => Self::AccountDefault,
            DefaultApi::Unknown => Self::Unknown,
        }
    }
}

impl fmt::Display for ApiRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(v) => write!(f, "`{v}`"),
            Self::AccountDefault => f.write_str("the account's default version"),
            Self::Unknown => f.write_str("a version GitGo could not determine"),
        }
    }
}

/// An API version pinned in the head tree, as the scanner reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CodePin {
    pub vendor: Vendor,
    /// Normalised: `ApiVersion.October24` is `2024-10`.
    pub value: String,
    pub path: String,
    /// One-based.
    pub line: u32,
}

impl CodePin {
    /// A [`UsageKind::VersionPin`] usage from `gitgo-ast` whose value is
    /// one of the vendor's version shapes.
    pub fn from_usage(usage: &ApiUsage) -> Option<Self> {
        if usage.kind != UsageKind::VersionPin {
            return None;
        }
        let vendor = Vendor::parse(&usage.vendor)?;
        let raw = usage.sdk_path.trim();
        let raw = raw.strip_prefix("ApiVersion.").unwrap_or(raw);
        let value = match vendor {
            Vendor::Shopify => shopify_enum_member(raw).unwrap_or_else(|| raw.to_owned()),
            Vendor::Stripe => raw.to_owned(),
        };
        let valid = match vendor {
            Vendor::Stripe => is_stripe_version(&value),
            Vendor::Shopify => is_shopify_version(&value),
        };
        if !valid {
            return None;
        }
        Some(Self {
            vendor,
            value,
            path: usage.span.file.clone(),
            line: usage.span.start.line + 1,
        })
    }
}

/// Why the version moved, or did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// A version pinned in code changed.
    PinChanged,
    /// The SDK release changed and the code pins no version, so the SDK's
    /// default decides.
    SdkDefault,
    /// The SDK release changed but the code pins the version, so requests
    /// keep it.
    PinnedInCode,
}

/// Something a reader needs to know, with where it comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Note {
    pub text: String,
    pub source: Option<&'static str>,
}

/// The API version one vendor's requests move between.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionChange {
    pub vendor: Vendor,
    pub from: ApiRef,
    pub to: ApiRef,
    pub why: Why,
    pub sdk_changes: Vec<SdkChange>,
    pub pin_changes: Vec<PinChange>,
    pub notes: Vec<Note>,
    /// Release notes that state which version each SDK release sends.
    pub sources: Vec<&'static str>,
    /// The code pins its version and the SDK release changes: the API
    /// versions the old and the new release are built for, when they
    /// differ. A release has no methods for endpoints removed before the
    /// version it is built for, so calls to them fail whatever version the
    /// requests carry (`subscriptionItems.createUsageRecord` is gone from
    /// stripe-node 18 even with `apiVersion: '2022-08-01'`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sdk_built_for: Option<(String, String)>,
    /// The code pins its version and the SDK release changes, but GitGo
    /// does not know which API version these releases (`stripe 99.0.0`, a
    /// major newer than its table) are built for. What they dropped is not
    /// known, which is not a pass, also when other releases in the same
    /// ecosystem give a span that is compared.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sdk_built_for_unknown: Vec<String>,
}

impl VersionChange {
    /// Both versions, when both are known and they differ: the pair to diff.
    pub fn versions(&self) -> Option<(&str, &str)> {
        match (self.from.version(), self.to.version()) {
            (Some(a), Some(b)) if a != b => Some((a, b)),
            _ => None,
        }
    }

    /// The requests may now use another API version. A side GitGo could
    /// not determine counts as a move, so it is reported as not checked
    /// rather than as unchanged.
    pub fn moves(&self) -> bool {
        self.from != self.to || self.from == ApiRef::Unknown || self.to == ApiRef::Unknown
    }

    /// The SDK release under pinned code changes its methods, or may: the
    /// versions it is built for differ, or GitGo does not know them.
    pub fn sdk_methods_change(&self) -> bool {
        self.sdk_built_for.is_some() || !self.sdk_built_for_unknown.is_empty()
    }

    /// Why the methods of [`Self::sdk_built_for_unknown`] were not checked.
    /// The release may be the old side of the move (one older than the
    /// table) as well as the new one.
    pub fn built_for_unknown_reason(&self) -> Option<String> {
        let (releases, verb) = match self.sdk_built_for_unknown.as_slice() {
            [] => return None,
            [one] => (one.clone(), "is"),
            many => (many.join(" and "), "are"),
        };
        Some(format!(
            "GitGo does not know which API version {releases} {verb} built for, so it could not \
             check which SDK methods this release change removes."
        ))
    }

    /// Why a change that moves was not compared when no API description is
    /// missing: GitGo cannot determine one side.
    pub fn not_compared_reason(&self) -> String {
        match (&self.from, self.vendor) {
            (_, Vendor::Shopify) => "GitGo cannot compare Shopify API versions yet.".to_owned(),
            (ApiRef::AccountDefault, _) => "the old version is the account's default, which \
                 GitGo cannot see. Compare against it by pinning it in code first."
                .to_owned(),
            _ => self
                .several_reason()
                .unwrap_or_else(|| match self.sends_unknown().as_slice() {
                    [] => "GitGo does not know which API version one of these SDK releases \
                           sends."
                        .to_owned(),
                    [one] => format!("GitGo does not know which API version {one} sends."),
                    many => format!(
                        "GitGo does not know which API version {} send.",
                        many.join(" and ")
                    ),
                }),
        }
    }

    /// Why a lockfile that lists several releases of the SDK on a side was
    /// not compared ([`moves_several`]). Only the lockfile's name and parsed
    /// versions are quoted: the rest is text from the pull request.
    fn several_reason(&self) -> Option<String> {
        self.sdk_changes
            .iter()
            .filter(|sdk| moves_several(sdk))
            .map(|sdk| {
                let side = |raw: Option<&str>| raw.map(releases_text).unwrap_or_default();
                let file = sdk.path.rsplit('/').next().unwrap_or(&sdk.path);
                format!(
                    "{file} lists more than one {} release (before: {}; after: {}), one per \
                     workspace project, so GitGo cannot tell which release moved. Change the \
                     range in the moved project's package.json too, and GitGo reads the move \
                     from it.",
                    sdk.package,
                    side(sdk.from.as_deref()),
                    side(sdk.to.as_deref())
                )
            })
            .next()
    }

    /// The Stripe releases on a side GitGo could not determine whose default
    /// version its table does not give (`stripe 99.0.0`, a major newer than
    /// the table).
    fn sends_unknown(&self) -> Vec<String> {
        let mut unknown = Vec::new();
        for sdk in self
            .sdk_changes
            .iter()
            .filter(|s| s.vendor == Vendor::Stripe)
        {
            let sides = [(&self.from, sdk.from_version), (&self.to, sdk.to_version)];
            for (side, version) in sides {
                let Some(version) = version else { continue };
                let name = format!("{} {version}", sdk.package);
                if *side == ApiRef::Unknown
                    && default_api(sdk.sdk, version) == DefaultApi::Unknown
                    && !unknown.contains(&name)
                {
                    unknown.push(name);
                }
            }
        }
        unknown
    }
}

/// How a lockfile reader writes a package it finds at more than one release
/// (`16.2.0, 18.1.0`: one workspace project on each). That side names no
/// single version, so it is not known which release moved.
const SEVERAL: &str = ", ";

/// `versions`, sorted, as one side that lists several releases.
pub(crate) fn several_releases(versions: &[String]) -> String {
    versions.join(SEVERAL)
}

fn is_several(raw: &str) -> bool {
    raw.contains(SEVERAL)
}

/// The releases a side lists, for a message: parsed, so text from the
/// pull request does not reach the Markdown, and at most a few.
fn releases_text(raw: &str) -> String {
    const SHOWN: usize = 4;
    let versions: Vec<String> = raw
        .split(SEVERAL)
        .filter_map(SdkVersion::parse)
        .map(|v| v.to_string())
        .collect();
    if versions.len() > SHOWN {
        format!(
            "{} and {} more",
            versions[..SHOWN - 1].join(", "),
            versions.len() - (SHOWN - 1)
        )
    } else {
        versions.join(" and ")
    }
}

/// A lockfile change where a side lists several releases of the SDK: in a
/// monorepo one project moves 16 to 20 while another stays at 18, and the
/// lockfile does not say which. Neither side has a version, so the change
/// is not compared rather than compared from a guess.
fn moves_several(change: &SdkChange) -> bool {
    change.source == SourceKind::Lockfile
        && change.from != change.to
        && change.from.is_some()
        && change.to.is_some()
        && [&change.from, &change.to]
            .into_iter()
            .flatten()
            .any(|raw| is_several(raw))
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// Whether a lockfile in `lock_dir` installs what a manifest in
/// `manifest_dir` asks for: the same directory or one above it (a
/// workspace root).
fn covers(lock_dir: &str, manifest_dir: &str) -> bool {
    lock_dir.is_empty()
        || manifest_dir == lock_dir
        || manifest_dir
            .strip_prefix(lock_dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// One SDK transition per SDK family and version pair. A lockfile entry
/// (the installed version) wins over a manifest entry (a range) in its own
/// directory or below it.
fn sdk_transitions(moves: &[&SdkChange]) -> Vec<SdkChange> {
    let locked: Vec<(Sdk, &str)> = moves
        .iter()
        .filter(|c| c.source == SourceKind::Lockfile)
        .map(|c| (c.sdk, dir_of(&c.path)))
        .collect();
    let mut seen = BTreeSet::new();
    moves
        .iter()
        .filter(|c| {
            c.source == SourceKind::Lockfile
                || !locked
                    .iter()
                    .any(|(sdk, dir)| *sdk == c.sdk && covers(dir, dir_of(&c.path)))
        })
        .filter(|c| seen.insert((c.sdk, c.from_version, c.to_version)))
        .map(|c| (*c).clone())
        .collect()
}

/// The SDK releases one package moves, and the directory that holds its
/// code.
struct Package {
    dir: String,
    sdks: Vec<SdkChange>,
}

fn push_new(sdks: &mut Vec<SdkChange>, sdk: &SdkChange) {
    if !sdks.contains(sdk) {
        sdks.push(sdk.clone());
    }
}

/// The packages whose SDK release moves, for one vendor and ecosystem.
///
/// npm: a manifest names the release for the code in its directory and
/// below (dubinc/dub: `apps/web` moves stripe-node 18 to 20,
/// `packages/stripe-app` keeps 13). The installed version is the evidence
/// when the nearest lockfile above the manifest installs no other manifest
/// that moved; a workspace lockfile names one version for all its projects
/// (`pnpm-lock.yaml`), so then each manifest is. A lockfile that moved
/// without its manifests (`npm update`) is a package of its own.
///
/// Python finds packages by environment, not by directory
/// (`requirements/base.txt` serves `saleor/`), so there one package at the
/// root holds every release.
fn packages(detection: &Detection, vendor: Vendor, ecosystem: Ecosystem) -> Vec<Package> {
    let mut moves: Vec<&SdkChange> = detection
        .sdk_changes
        .iter()
        .filter(|c| {
            c.vendor == vendor
                && c.sdk.ecosystem() == ecosystem
                && (c.is_upgrade_or_downgrade() || moves_several(c))
        })
        .collect();
    if moves.is_empty() {
        return Vec::new();
    }
    moves.sort_by(|a, b| (a.sdk, &a.path).cmp(&(b.sdk, &b.path)));
    if ecosystem != Ecosystem::Npm {
        return vec![Package {
            dir: String::new(),
            sdks: sdk_transitions(&moves),
        }];
    }
    let (manifests, locks): (Vec<&SdkChange>, Vec<&SdkChange>) = moves
        .into_iter()
        .partition(|c| c.source == SourceKind::Manifest);
    // Whether the lockfile at `lock` installs a manifest of `sdk` that moved
    // in a directory other than `dir`.
    let installs_another = |lock: &str, sdk: Sdk, dir: &str| {
        manifests
            .iter()
            .any(|m| m.sdk == sdk && dir_of(&m.path) != dir && covers(lock, dir_of(&m.path)))
    };
    let mut by_dir: BTreeMap<&str, Vec<SdkChange>> = BTreeMap::new();
    let mut used = BTreeSet::new();
    for manifest in &manifests {
        let dir = dir_of(&manifest.path);
        let lock = locks
            .iter()
            .enumerate()
            .filter(|(_, l)| l.sdk == manifest.sdk && covers(dir_of(&l.path), dir))
            .max_by_key(|(_, l)| dir_of(&l.path).len())
            // A lockfile listing several releases does not say which one
            // this manifest's project moved; the manifest does.
            .filter(|(_, l)| {
                !installs_another(dir_of(&l.path), manifest.sdk, dir) && !moves_several(l)
            });
        let evidence = match lock {
            Some((i, lock)) => {
                used.insert(i);
                *lock
            }
            None => *manifest,
        };
        push_new(by_dir.entry(dir).or_default(), evidence);
    }
    for (i, lock) in locks.iter().enumerate() {
        let dir = dir_of(&lock.path);
        let workspace = manifests
            .iter()
            .any(|m| m.sdk == lock.sdk && covers(dir, dir_of(&m.path)));
        if !used.contains(&i) && !workspace {
            push_new(by_dir.entry(dir).or_default(), lock);
        }
    }
    by_dir
        .into_iter()
        .map(|(dir, sdks)| Package {
            dir: dir.to_owned(),
            sdks,
        })
        .collect()
}

/// The package that holds `file`: the deepest whose directory does.
fn package_holding(packages: &[Package], file: &str) -> Option<usize> {
    packages
        .iter()
        .enumerate()
        .filter(|(_, p)| covers(&p.dir, dir_of(file)))
        .max_by_key(|(_, p)| p.dir.len())
        .map(|(i, _)| i)
}

/// Whether the code in `file` uses one of `change`'s SDK releases: npm code
/// in the directory of a manifest or lockfile that moved, or below it;
/// Python code anywhere, since Python finds packages by environment.
pub fn uses_sdk(change: &VersionChange, file: &str) -> bool {
    let ecosystem = Ecosystem::of_code(file);
    change.sdk_changes.iter().any(|sdk| {
        sdk.sdk.ecosystem() == ecosystem
            && (ecosystem != Ecosystem::Npm || covers(dir_of(&sdk.path), dir_of(file)))
    })
}

fn notes_for(sdk_changes: &[SdkChange], from: &ApiRef, to: &ApiRef) -> Vec<Note> {
    let mut notes = Vec::new();
    for change in sdk_changes {
        let (Some(a), Some(b)) = (change.from_version, change.to_version) else {
            continue;
        };
        if change.sdk == Sdk::ShopifyNode
            && a < SHOPIFY_NODE_VERSION_REQUIRED_SINCE
            && b >= SHOPIFY_NODE_VERSION_REQUIRED_SINCE
        {
            notes.push(Note {
                text: format!(
                    "From version {SHOPIFY_NODE_VERSION_REQUIRED_SINCE}, `@shopify/shopify-api` \
                     no longer exports `LATEST_API_VERSION`: the app must set `apiVersion` itself."
                ),
                source: Some(SHOPIFY_NODE_VERSION_REQUIRED_SOURCE),
            });
        }
    }
    if *from == ApiRef::AccountDefault && matches!(to, ApiRef::Version(_)) {
        notes.push(Note {
            text: format!(
                "The old release sent no API version, so Stripe used the account's default \
                 version, which GitGo cannot see. The new release sends {to} on every request. \
                 To keep the old behaviour, set the API version in code to the account's default."
            ),
            source: None,
        });
    }
    notes.dedup();
    notes
}

fn sources_for(sdk_changes: &[SdkChange]) -> Vec<&'static str> {
    let mut sources = Vec::new();
    for change in sdk_changes {
        for version in [change.from_version, change.to_version]
            .into_iter()
            .flatten()
        {
            let source = match default_api(change.sdk, version) {
                DefaultApi::Pinned { source, .. } | DefaultApi::AccountDefault { source } => source,
                DefaultApi::Unknown => continue,
            };
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
    }
    sources
}

fn single(values: &[String]) -> ApiRef {
    match values {
        [one] => ApiRef::Version(one.clone()),
        _ => ApiRef::Unknown,
    }
}

/// Push `change` into `out`, merging it with an entry for the same
/// vendor, versions and reason.
fn merge(out: &mut Vec<VersionChange>, change: VersionChange) {
    if let Some(existing) = out.iter_mut().find(|c| {
        c.vendor == change.vendor
            && c.from == change.from
            && c.to == change.to
            && c.why == change.why
            && c.sdk_built_for == change.sdk_built_for
            && c.sdk_built_for_unknown == change.sdk_built_for_unknown
    }) {
        for sdk in change.sdk_changes {
            if !existing.sdk_changes.contains(&sdk) {
                existing.sdk_changes.push(sdk);
            }
        }
        existing.pin_changes.extend(change.pin_changes);
        for note in change.notes {
            if !existing.notes.contains(&note) {
                existing.notes.push(note);
            }
        }
        for source in change.sources {
            if !existing.sources.contains(&source) {
                existing.sources.push(source);
            }
        }
    } else {
        out.push(change);
    }
}

/// The version an SDK side sends by default, from the transitions of its
/// ecosystem; [`ApiRef::Unknown`] when there is not exactly one.
fn sdk_side(sdks: &[SdkChange], new: bool) -> ApiRef {
    let sides: BTreeSet<ApiRef> = sdks
        .iter()
        .map(|sdk| {
            let version = if new {
                sdk.to_version
            } else {
                sdk.from_version
            };
            version.map_or(ApiRef::Unknown, |v| {
                ApiRef::from_default(default_api(sdk.sdk, v))
            })
        })
        .collect();
    match sides.len() {
        1 => sides.into_iter().next().unwrap_or(ApiRef::Unknown),
        _ => ApiRef::Unknown,
    }
}

/// The oldest API version the old releases are built for and the newest
/// the new ones are, across the packages that pin one version: in a
/// monorepo each app may start from another release
/// (stripe-samples/subscription-use-cases moves stripe-node 16 and 17, and
/// stripe-python 10.9 to 11.4, to one release each).
/// Releases whose version is not known are left out; `None` when either
/// side has none or both sides are the same.
fn built_for_span(sdks: &[SdkChange]) -> Option<(String, String)> {
    let side = |new: bool| {
        sdks.iter().filter_map(move |sdk| {
            let version = if new {
                sdk.to_version
            } else {
                sdk.from_version
            }?;
            built_for(sdk.sdk, version).map(str::to_owned)
        })
    };
    let from = side(false).min()?;
    let to = side(true).max()?;
    (from != to).then_some((from, to))
}

/// The Stripe SDK releases whose API version GitGo's table does not give:
/// `stripe 99.0.0`, a major newer than the table, or one older than it.
/// Shopify's SDKs have no such table: requests and methods follow the
/// version the code sets.
fn built_for_unknown(sdks: &[SdkChange]) -> Vec<String> {
    let mut unknown = Vec::new();
    for sdk in sdks.iter().filter(|s| s.vendor == Vendor::Stripe) {
        for (version, raw) in [(sdk.from_version, &sdk.from), (sdk.to_version, &sdk.to)] {
            let name = match (version, raw.as_deref()) {
                (Some(version), _) if built_for(sdk.sdk, version).is_none() => {
                    format!("{} {version}", sdk.package)
                }
                // A lockfile side listing several releases: which one this
                // package has is not known, so neither is its version.
                (None, Some(raw)) if is_several(raw) => {
                    format!(
                        "{} {}",
                        sdk.package,
                        releases_text(raw).replace(" and ", " or ")
                    )
                }
                _ => continue,
            };
            if !unknown.contains(&name) {
                unknown.push(name);
            }
        }
    }
    unknown
}

fn safe_location(path: &str, line: u32) -> String {
    let clean: String = path
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !matches!(c, '`' | '\\' | '|' | '[' | ']' | '<' | '>') && !c.is_control())
        .collect();
    if clean.is_empty() {
        format!("line {line}")
    } else {
        format!("`{clean}:{line}`")
    }
}

fn null_api_version_note(ov: &NullApiVersion) -> Note {
    Note {
        text: format!(
            "{} sets `apiVersion: null`, so wire requests use the Stripe account default \
             (which GitGo cannot see) while SDK types and methods follow the installed SDK.",
            safe_location(&ov.path, ov.line)
        ),
        source: None,
    }
}

fn push_unique_note(notes: &mut Vec<Note>, note: Note) {
    if !notes.contains(&note) {
        notes.push(note);
    }
}

fn from_pin(
    pin: &PinChange,
    sdks: &[SdkChange],
    null_overrides: &[&NullApiVersion],
) -> VersionChange {
    // A pin replaced with `apiVersion: null` uses the Stripe account default;
    // a pin simply removed falls back to the SDK's default.
    let to = if pin.to.is_empty() {
        if null_overrides.is_empty() {
            sdk_side(sdks, true)
        } else {
            ApiRef::AccountDefault
        }
    } else {
        single(&pin.to)
    };
    let from = single(&pin.from);
    let mut notes = notes_for(sdks, &from, &to);
    for ov in null_overrides {
        push_unique_note(&mut notes, null_api_version_note(ov));
    }
    VersionChange {
        vendor: pin.vendor,
        notes,
        sources: sources_for(sdks),
        from,
        to,
        why: Why::PinChanged,
        sdk_changes: sdks.to_vec(),
        pin_changes: vec![pin.clone()],
        sdk_built_for: None,
        sdk_built_for_unknown: Vec::new(),
    }
}

/// The newest API version the new releases in `sdks` are built for, when
/// GitGo knows one.
fn newest_built_for(sdks: &[SdkChange]) -> Option<&'static str> {
    sdks.iter()
        .filter_map(|sdk| built_for(sdk.sdk, sdk.to_version?))
        .max()
}

/// The deepest of `roots` (package directories, `""` for the repository)
/// that holds `file`.
fn package_of<'r>(file: &str, roots: &'r [String]) -> &'r str {
    roots
        .iter()
        .filter(|root| covers(root, dir_of(file)))
        .max_by_key(|root| root.len())
        .map_or("", String::as_str)
}

/// Whether the code in `file` sends `change`'s new version. `pins` are the
/// versions the head tree pins; `roots` the directories holding a package
/// manifest. Code in a package that pins this vendor's version only for
/// other versions keeps those: in a monorepo with an app per directory, one
/// app moving its pin does not move the others
/// (stripe-samples/subscription-use-cases pins three versions in three
/// apps). Code whose package pins nothing, or pins the new version, does.
/// An SDK's default reaches only code that uses that SDK release and whose
/// package pins no version at all.
pub fn reaches(change: &VersionChange, file: &str, pins: &[CodePin], roots: &[String]) -> bool {
    let Some(new) = change.to.version() else {
        return true;
    };
    let ecosystem = Ecosystem::of_code(file);
    let package = package_of(file, roots);
    let mut local = pins
        .iter()
        .filter(|p| {
            p.vendor == change.vendor
                && Ecosystem::of_code(&p.path) == ecosystem
                && package_of(&p.path, roots) == package
        })
        .peekable();
    if change.why == Why::SdkDefault {
        return local.peek().is_none() && uses_sdk(change, file);
    }
    local.peek().is_none() || local.any(|p| p.value == new)
}

/// The version change each vendor sees. `head_pins` are the versions the
/// head tree pins (all of them, not only those the pull request touches);
/// pass none when they are not known, and SDK defaults decide. Python code
/// pins the Python SDK's version and other code the npm SDK's, so each
/// ecosystem is resolved on its own.
pub fn resolve(detection: &Detection, head_pins: &[CodePin]) -> Vec<VersionChange> {
    let mut out = Vec::new();
    for vendor in Vendor::ALL {
        for ecosystem in [Ecosystem::Npm, Ecosystem::PyPi, Ecosystem::Cargo] {
            resolve_packages(&mut out, detection, head_pins, vendor, ecosystem);
        }
    }
    out
}

/// One vendor's changes in one ecosystem, package by package: a package
/// whose code pins a version keeps it, one whose code pins none moves with
/// its own SDK release, whatever the other packages pin.
fn resolve_packages(
    out: &mut Vec<VersionChange>,
    detection: &Detection,
    head_pins: &[CodePin],
    vendor: Vendor,
    ecosystem: Ecosystem,
) {
    let packages = packages(detection, vendor, ecosystem);
    let pin_changes: Vec<&PinChange> = detection
        .pin_changes
        .iter()
        .filter(|p| p.vendor == vendor && p.ecosystem == ecosystem)
        .collect();
    let null_overrides: Vec<&NullApiVersion> = detection
        .null_api_versions
        .iter()
        .filter(|n| n.vendor == vendor && n.ecosystem == ecosystem)
        .collect();
    let mut attached_nulls = vec![false; null_overrides.len()];
    // A changed pin is the change for its package; that package's SDK
    // release only travels along as evidence.
    let mut pinning = vec![false; packages.len()];
    for pin in &pin_changes {
        let package = package_holding(&packages, &pin.path);
        let sdks = package.map_or(&[][..], |i| packages[i].sdks.as_slice());
        let mut pin_nulls = Vec::new();
        for (idx, ov) in null_overrides.iter().enumerate() {
            let same_pkg = match package {
                Some(pkg_i) => package_holding(&packages, &ov.path) == Some(pkg_i),
                None => ov.path == pin.path || pin.also_in.iter().any(|p| p == &ov.path),
            };
            if same_pkg {
                attached_nulls[idx] = true;
                pin_nulls.push(*ov);
            }
        }
        merge(out, from_pin(pin, sdks, &pin_nulls));
        if let Some(i) = package {
            pinning[i] = true;
        }
    }
    // Packages that keep their pin still get the new SDK release, which may
    // have no methods for what they call (stripe-samples/subscription-use-cases:
    // one app moves its pin, the others keep theirs and call
    // `invoices.retrieveUpcoming`). The versions a pin change moved to are
    // that change's, in the package whose pin moved only: another package
    // that already pinned the same version keeps it under its own new
    // release, which is checked. Nor is the version skipped when the
    // package's new release is built for a later one: comparing the old pin
    // with the new one does not cover the methods the release dropped after
    // it (stripe-node 16 to 20 with the pin moved to 2025-03-31.basil: 20 is
    // built for 2025-12-15.clover). A pin outside every package that moved
    // keeps its own release (dubinc/dub: `packages/stripe-app` keeps
    // stripe-node 13 and its `2023-08-16` pin).
    let moved_to: BTreeSet<(usize, &str)> = pin_changes
        .iter()
        .filter_map(|p| Some((package_holding(&packages, &p.path)?, p)))
        .flat_map(|(i, p)| p.to.iter().map(move |v| (i, v.as_str())))
        .filter(|(i, v)| newest_built_for(&packages[*i].sdks).is_none_or(|built| built <= *v))
        .collect();
    let mut held: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for pin in head_pins
        .iter()
        .filter(|p| p.vendor == vendor && Ecosystem::of_code(&p.path) == ecosystem)
    {
        let Some(i) = package_holding(&packages, &pin.path) else {
            continue;
        };
        pinning[i] = true;
        if !moved_to.contains(&(i, pin.value.as_str())) {
            held.entry(pin.value.as_str()).or_default().insert(i);
        }
    }
    pinned_sdk_changes(
        out,
        vendor,
        &packages,
        &held,
        &null_overrides,
        &mut attached_nulls,
    );
    for (pkg_idx, (package, _)) in packages
        .iter()
        .zip(&pinning)
        .enumerate()
        .filter(|(_, (_, pins))| !**pins)
    {
        let mut pkg_notes = Vec::new();
        for (idx, ov) in null_overrides.iter().enumerate() {
            if package_holding(&packages, &ov.path) == Some(pkg_idx) {
                attached_nulls[idx] = true;
                push_unique_note(&mut pkg_notes, null_api_version_note(ov));
            }
        }
        for sdk in &package.sdks {
            let mut vc = sdk_default(vendor, sdk);
            for note in &pkg_notes {
                push_unique_note(&mut vc.notes, note.clone());
            }
            merge(out, vc);
        }
    }
    emit_unattached_null_overrides(out, vendor, &null_overrides, &attached_nulls);
}

fn emit_unattached_null_overrides(
    out: &mut Vec<VersionChange>,
    vendor: Vendor,
    null_overrides: &[&NullApiVersion],
    attached_nulls: &[bool],
) {
    for (idx, ov) in null_overrides.iter().enumerate() {
        if attached_nulls[idx] || !ov.introduced {
            continue;
        }
        merge(
            out,
            VersionChange {
                vendor,
                from: ApiRef::AccountDefault,
                to: ApiRef::AccountDefault,
                why: Why::PinChanged,
                sdk_changes: Vec::new(),
                pin_changes: Vec::new(),
                notes: vec![null_api_version_note(ov)],
                sources: Vec::new(),
                sdk_built_for: None,
                sdk_built_for_unknown: Vec::new(),
            },
        );
    }
}

/// A new SDK release under code that pins no version: requests move from
/// the version the old release sends to the one the new release does.
fn sdk_default(vendor: Vendor, sdk: &SdkChange) -> VersionChange {
    let group = vec![sdk.clone()];
    let (from, to) = (sdk_side(&group, false), sdk_side(&group, true));
    VersionChange {
        vendor,
        notes: notes_for(&group, &from, &to),
        sources: sources_for(&group),
        from,
        to,
        why: Why::SdkDefault,
        sdk_changes: group,
        pin_changes: Vec::new(),
        sdk_built_for: None,
        sdk_built_for_unknown: Vec::new(),
    }
}

/// A new SDK release under code that pins a version: requests keep it, but
/// the SDK's methods are the new release's. Each version is checked
/// against the releases of the packages that pin it (`held`), and versions
/// pinned in the same packages share one check: the methods are gone from
/// the SDK whichever version each client pins.
fn pinned_sdk_changes(
    out: &mut Vec<VersionChange>,
    vendor: Vendor,
    packages: &[Package],
    held: &BTreeMap<&str, BTreeSet<usize>>,
    null_overrides: &[&NullApiVersion],
    attached_nulls: &mut [bool],
) {
    let mut checked: BTreeSet<&BTreeSet<usize>> = BTreeSet::new();
    for (value, holders) in held {
        let mut sdks = Vec::new();
        for &i in holders {
            for sdk in &packages[i].sdks {
                push_new(&mut sdks, sdk);
            }
        }
        let first = checked.insert(holders);
        let version = ApiRef::Version((*value).to_owned());
        let mut notes = notes_for(&sdks, &version, &version);
        for (idx, ov) in null_overrides.iter().enumerate() {
            if package_holding(packages, &ov.path).is_some_and(|p| holders.contains(&p)) {
                attached_nulls[idx] = true;
                push_unique_note(&mut notes, null_api_version_note(ov));
            }
        }
        merge(
            out,
            VersionChange {
                vendor,
                from: version.clone(),
                to: version.clone(),
                why: Why::PinnedInCode,
                notes,
                sources: sources_for(&sdks),
                sdk_built_for: if first { built_for_span(&sdks) } else { None },
                // Releases GitGo has no version for are named even when
                // the others give a span: one app moving to a known release
                // does not check another moving to an unknown one.
                sdk_built_for_unknown: if first {
                    built_for_unknown(&sdks)
                } else {
                    Vec::new()
                },
                sdk_changes: sdks,
                pin_changes: Vec::new(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;
    use crate::detect::{FileChange, detect};

    fn lock(from: &str, to: &str) -> FileChange {
        let body = |v: &str| {
            format!(
                r#"{{"lockfileVersion": 3, "packages": {{"node_modules/stripe": {{"version": "{v}"}}}}}}"#
            )
        };
        FileChange {
            path: "package-lock.json".into(),
            base: Some(body(from)),
            head: Some(body(to)),
        }
    }

    fn manifest(from: &str, to: &str) -> FileChange {
        let body = |v: &str| format!(r#"{{"dependencies": {{"stripe": "{v}"}}}}"#);
        FileChange {
            path: "package.json".into(),
            base: Some(body(from)),
            head: Some(body(to)),
        }
    }

    #[test]
    fn sdk_major_moves_the_default_version() {
        let found = detect(&[manifest("^15.12.0", "^16.0.0"), lock("15.12.0", "16.0.0")]);
        let changes = resolve(&found, &[]);
        assert_eq!(changes.len(), 1);
        let c = &changes[0];
        assert_eq!(c.vendor, Vendor::Stripe);
        assert_eq!(c.why, Why::SdkDefault);
        assert_eq!(c.versions(), Some(("2024-04-10", "2024-06-20")));
        // The lockfile, not the manifest range, is the evidence kept.
        assert_eq!(c.sdk_changes.len(), 1);
        assert_eq!(c.sdk_changes[0].path, "package-lock.json");
        assert_eq!(c.sources.len(), 2);
    }

    #[test]
    fn a_pin_in_code_holds_the_version() {
        let found = detect(&[lock("15.12.0", "16.0.0")]);
        let pin = CodePin {
            vendor: Vendor::Stripe,
            value: "2023-10-16".into(),
            path: "src/stripe.ts".into(),
            line: 3,
        };
        let changes = resolve(&found, &[pin]);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].why, Why::PinnedInCode);
        assert!(!changes[0].moves());
        assert_eq!(changes[0].versions(), None);
    }

    /// stripe-samples/subscription-use-cases 23b989f ("update stripe sdk"):
    /// `stripe` ^16.0.0 to ^20.2.0 while every server pins `2022-08-01`.
    /// Requests keep the pinned version, but stripe-node 20 is built for
    /// 2025-12-15.clover and lost the methods of endpoints removed since.
    #[test]
    fn a_pinned_sdk_major_names_the_versions_it_is_built_for() {
        let found = detect(&[manifest("^16.0.0", "^20.2.0")]);
        let pins: Vec<CodePin> = ["2022-08-01", "2024-09-30.acacia"]
            .into_iter()
            .map(|value| CodePin {
                vendor: Vendor::Stripe,
                value: value.into(),
                path: "server/node/server.js".into(),
                line: 49,
            })
            .collect();
        let changes = resolve(&found, &pins);
        assert_eq!(changes.len(), 2);
        assert!(
            changes
                .iter()
                .all(|c| c.why == Why::PinnedInCode && !c.moves())
        );
        let built: Vec<_> = changes
            .iter()
            .filter_map(|c| c.sdk_built_for.clone())
            .collect();
        assert_eq!(
            built,
            vec![("2024-06-20".to_owned(), "2025-12-15.clover".to_owned())],
            "reported once, not once per pinned version"
        );
        // A minor release built for the same version moves nothing.
        let same = resolve(&detect(&[lock("16.0.0", "16.12.0")]), &pins[..1]);
        assert_eq!(same[0].sdk_built_for, None);
        assert!(!same[0].sdk_methods_change());
        // stripe-node 11 sends no version but has the methods of 2022-11-15.
        let old = resolve(&detect(&[lock("11.2.0", "16.0.0")]), &pins[..1]);
        assert_eq!(
            old[0].sdk_built_for,
            Some(("2022-11-15".to_owned(), "2024-06-20".to_owned()))
        );
        // A major newer than the table: not known, so not a pass.
        let newer = resolve(&detect(&[lock("17.7.0", "99.0.0")]), &pins[..1]);
        assert_eq!(newer.len(), 1);
        assert_eq!(newer[0].sdk_built_for, None);
        assert_eq!(newer[0].sdk_built_for_unknown, ["stripe 99.0.0"]);
        assert!(newer[0].sdk_methods_change());
        // A release older than the table is the old side of the move: the
        // reason does not call it the release that dropped methods.
        let older = resolve(&detect(&[lock("8.0.0", "17.7.0")]), &pins[..1]);
        assert_eq!(older[0].sdk_built_for, None);
        assert_eq!(older[0].sdk_built_for_unknown, ["stripe 8.0.0"]);
        assert_eq!(
            older[0].built_for_unknown_reason().as_deref(),
            Some(
                "GitGo does not know which API version stripe 8.0.0 is built for, so it could \
                 not check which SDK methods this release change removes."
            )
        );
        // Two apps pin the same version; one moves to a known release and
        // the other to an unknown one: the span of the known ones is
        // compared, the unknown one named. A pin counts where a manifest
        // that moved covers it. (Before packages were resolved on their
        // own, only `a` pinned here; `b` now pins too, since an app that pins
        // nothing gets its own change: see
        // `an_app_without_a_pin_moves_with_its_own_release`.)
        let pin_in = |dir: &str| CodePin {
            path: format!("{dir}/server.js"),
            ..pins[0].clone()
        };
        let to = |dir: &str, from: &str, to: &str| FileChange {
            path: format!("{dir}/package.json"),
            ..manifest(from, to)
        };
        let mixed = resolve(
            &detect(&[to("a", "16.0.0", "17.7.0"), to("b", "17.0.0", "99.0.0")]),
            &[pin_in("a"), pin_in("b")],
        );
        assert_eq!(mixed.len(), 1);
        assert!(mixed[0].sdk_built_for.is_some(), "{mixed:#?}");
        assert_eq!(mixed[0].sdk_built_for_unknown, ["stripe 99.0.0"]);
        // Two apps on different releases move to one: the span runs from the
        // older one's version (the real commit 23b989f moves stripe-node 17.0.0
        // and ^16.0.0 to ^20.2.0 in two apps, which both pin a version).
        let app = |dir: &str, from: &str| FileChange {
            path: format!("{dir}/package.json"),
            ..manifest(from, "^20.2.0")
        };
        let two = resolve(
            &detect(&[app("fixed", "17.0.0"), app("legacy", "^16.0.0")]),
            &[pin_in("fixed"), pin_in("legacy")],
        );
        assert_eq!(
            two[0].sdk_built_for,
            Some(("2024-06-20".to_owned(), "2025-12-15.clover".to_owned()))
        );
    }

    /// A monorepo where app `a` pins its version and app `b` pins none, and
    /// the pull request moves stripe-node in both. `b`'s requests move from
    /// its old release's version to its new one's, whatever `a` pins; `a`'s
    /// pin is checked against `a`'s releases only.
    #[test]
    fn an_app_without_a_pin_moves_with_its_own_release() {
        let app = |dir: &str, from: &str, to: &str| FileChange {
            path: format!("{dir}/package.json"),
            ..manifest(from, to)
        };
        let pin = CodePin {
            vendor: Vendor::Stripe,
            value: "2022-08-01".into(),
            path: "a/server.js".into(),
            line: 2,
        };
        let changes = resolve(
            &detect(&[app("a", "^16.0.0", "^20.2.0"), app("b", "17.0.0", "18.0.0")]),
            std::slice::from_ref(&pin),
        );
        assert_eq!(changes.len(), 2, "{changes:#?}");
        let held = &changes[0];
        assert_eq!(held.why, Why::PinnedInCode);
        assert_eq!(held.to.version(), Some("2022-08-01"));
        assert_eq!(
            held.sdk_built_for,
            Some(("2024-06-20".to_owned(), "2025-12-15.clover".to_owned())),
            "from a's releases only"
        );
        assert_eq!(held.sdk_changes.len(), 1);
        assert_eq!(held.sdk_changes[0].path, "a/package.json");
        let own = &changes[1];
        assert_eq!(own.why, Why::SdkDefault);
        assert_eq!(
            own.versions(),
            Some(("2024-09-30.acacia", "2025-03-31.basil"))
        );
        assert_eq!(own.sdk_changes[0].path, "b/package.json");
        // `b`'s change reaches `b`'s code, not `a`'s, which pins.
        let roots: Vec<String> = ["", "a", "b"].into_iter().map(String::from).collect();
        let pins = std::slice::from_ref(&pin);
        assert!(reaches(own, "b/server.js", pins, &roots));
        assert!(!reaches(own, "a/server.js", pins, &roots));
        assert!(
            !reaches(own, "c/server.js", pins, &roots),
            "c's SDK did not move"
        );
        assert!(uses_sdk(held, "a/lib/stripe.js"));
        assert!(!uses_sdk(held, "b/server.js"));

        // `b` moves to a major newer than the table: it is not compared, and
        // the release is named, on `b`'s change rather than under `a`'s pin.
        let changes = resolve(
            &detect(&[app("a", "^16.0.0", "^20.2.0"), app("b", "17.0.0", "99.0.0")]),
            std::slice::from_ref(&pin),
        );
        assert_eq!(changes.len(), 2, "{changes:#?}");
        assert_eq!(changes[0].why, Why::PinnedInCode);
        assert!(changes[0].sdk_built_for.is_some());
        assert_eq!(changes[0].sdk_built_for_unknown, Vec::<String>::new());
        let own = &changes[1];
        assert_eq!(own.why, Why::SdkDefault);
        assert_eq!(own.from, ApiRef::Version("2024-09-30.acacia".into()));
        assert_eq!(own.to, ApiRef::Unknown);
        assert!(own.moves());
        assert_eq!(
            own.not_compared_reason(),
            "GitGo does not know which API version stripe 99.0.0 sends."
        );

        // A pin change in `a` leaves `b` to its own release too.
        let code = |v: &str| {
            format!("import Stripe from 'stripe';\nnew Stripe(k, {{apiVersion: '{v}'}});\n")
        };
        let moved = FileChange {
            path: "a/server.js".into(),
            base: Some(code("2022-08-01")),
            head: Some(code("2025-03-31.basil")),
        };
        let basil = CodePin {
            value: "2025-03-31.basil".into(),
            ..pin.clone()
        };
        let changes = resolve(
            &detect(&[
                app("a", "^16.0.0", "^20.2.0"),
                app("b", "17.0.0", "18.0.0"),
                moved,
            ]),
            &[basil],
        );
        // `a`'s new release is also checked for its methods under the
        // moved pin: stripe-node 20 is built for a version after basil.
        let whys: Vec<Why> = changes.iter().map(|c| c.why).collect();
        assert_eq!(
            whys,
            [Why::PinChanged, Why::PinnedInCode, Why::SdkDefault],
            "{changes:#?}"
        );
        assert_eq!(changes[0].sdk_changes[0].path, "a/package.json");
        assert_eq!(changes[1].sdk_changes[0].path, "a/package.json");
        assert_eq!(changes[2].sdk_changes[0].path, "b/package.json");
    }

    /// A workspace lockfile names one version for all its projects, so with
    /// two projects moving, each manifest is the evidence for its own; with
    /// one, the lockfile's installed version is.
    #[test]
    fn a_workspace_lockfile_is_evidence_for_one_moved_project_only() {
        let app = |dir: &str, from: &str, to: &str| FileChange {
            path: format!("{dir}/package.json"),
            ..manifest(from, to)
        };
        let both = resolve(
            &detect(&[
                lock("16.0.0", "18.0.0"),
                app("a", "^16.0.0", "^17.0.0"),
                app("b", "^16.0.0", "^18.0.0"),
            ]),
            &[],
        );
        let paths: Vec<&str> = both
            .iter()
            .flat_map(|c| c.sdk_changes.iter().map(|s| s.path.as_str()))
            .collect();
        assert_eq!(paths, ["a/package.json", "b/package.json"], "{both:#?}");
        let one = resolve(
            &detect(&[lock("16.0.0", "18.0.0"), app("b", "^16.0.0", "^18.0.0")]),
            &[],
        );
        assert_eq!(one.len(), 1, "{one:#?}");
        assert_eq!(one[0].sdk_changes[0].path, "package-lock.json");
    }

    /// stripe-samples/subscription-use-cases, the legacy usage sample moved
    /// to 2025-03-31.basil: the two other apps pin their own versions and
    /// keep them; a shared module with no pin of its own follows the change.
    #[test]
    fn a_pin_change_reaches_only_packages_that_send_it() {
        let code = |v: &str| {
            format!("import Stripe from 'stripe';\nnew Stripe(k, {{apiVersion: '{v}'}});\n")
        };
        let found = detect(&[FileChange {
            path: "legacy/server/node/server.js".into(),
            base: Some(code("2022-08-01")),
            head: Some(code("2025-03-31.basil")),
        }]);
        let changes = resolve(&found, &[]);
        let change = &changes[0];
        let pin = |path: &str, value: &str| CodePin {
            vendor: Vendor::Stripe,
            value: value.into(),
            path: path.into(),
            line: 1,
        };
        let pins = [
            pin("legacy/server/node/server.js", "2025-03-31.basil"),
            pin("legacy/server/python/server.py", "2025-03-31.basil"),
            pin("fixed/server/node/server.js", "2022-08-01"),
            pin("usage/server/node/server.js", "2024-09-30.acacia"),
        ];
        let roots: Vec<String> = [
            "",
            "legacy/server/node",
            "fixed/server/node",
            "usage/server/node",
            "shared",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert!(reaches(
            change,
            "legacy/server/node/reportUsage.js",
            &pins,
            &roots
        ));
        assert!(!reaches(
            change,
            "fixed/server/node/server.js",
            &pins,
            &roots
        ));
        assert!(!reaches(
            change,
            "usage/server/node/lib/prices.js",
            &pins,
            &roots
        ));
        assert!(reaches(change, "shared/billing.ts", &pins, &roots));
        // Without package manifests everything is one package, which pins
        // the new version among others.
        assert!(reaches(
            change,
            "fixed/server/node/server.js",
            &pins,
            &[String::new()]
        ));
    }

    #[test]
    fn a_changed_pin_decides() {
        let code = |v: &str| {
            format!("import Stripe from 'stripe';\nnew Stripe(k, {{apiVersion: '{v}'}});\n")
        };
        let found = detect(&[
            lock("15.12.0", "16.0.0"),
            FileChange {
                path: "src/stripe.ts".into(),
                base: Some(code("2024-04-10")),
                head: Some(code("2024-06-20")),
            },
        ]);
        let changes = resolve(&found, &[]);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].why, Why::PinChanged);
        assert_eq!(changes[0].versions(), Some(("2024-04-10", "2024-06-20")));
        assert_eq!(changes[0].sdk_changes.len(), 1);
    }

    /// The engine review's repro (stripe-samples/subscription-use-cases at
    /// c2 against 23b989f~1): stripe-node moves to 20 while one app moves
    /// its pin to basil. An app that keeps its pin still gets stripe-node
    /// 20, which has no `invoices.retrieveUpcoming`; it was not checked.
    #[test]
    fn packages_that_keep_their_pin_are_checked_when_another_moves() {
        let code = |v: &str| {
            format!("import Stripe from 'stripe';\nnew Stripe(k, {{apiVersion: '{v}'}});\n")
        };
        let found = detect(&[
            lock("17.0.0", "20.0.0"),
            FileChange {
                path: "legacy/server/node/server.js".into(),
                base: Some(code("2022-08-01")),
                head: Some(code("2025-03-31.basil")),
            },
        ]);
        let pin = |path: &str, value: &str| CodePin {
            vendor: Vendor::Stripe,
            value: value.into(),
            path: path.into(),
            line: 1,
        };
        let pins = [
            pin("legacy/server/node/server.js", "2025-03-31.basil"),
            pin("fixed/server/node/server.js", "2022-08-01"),
        ];
        let changes = resolve(&found, &pins);
        // The legacy app's moved pin is kept too: stripe-node 20 is built
        // for a version after basil. Both apps are one package here (the
        // lockfile is at the root), so its release is checked once.
        assert_eq!(changes.len(), 3, "{changes:#?}");
        assert_eq!(changes[0].why, Why::PinChanged);
        assert_eq!(changes[1].why, Why::PinnedInCode);
        assert_eq!(changes[1].to.version(), Some("2022-08-01"));
        assert!(changes[1].sdk_built_for.is_some(), "{changes:#?}");
        assert_eq!(changes[2].to.version(), Some("2025-03-31.basil"));
    }

    /// dubinc/dub 6b463b4: `apps/web` moves stripe-node to 20 and its pin to
    /// clover; `packages/stripe-app` has its own stripe-node 13, unchanged,
    /// and pins `2023-08-16`. That package's SDK does not move, so its pin
    /// is no "unchanged" version under the new release. The workspace
    /// lockfile at the root does not say which project moved; the manifest
    /// does.
    #[test]
    fn a_pin_in_a_package_whose_sdk_did_not_move_is_left_out() {
        let code = |v: &str| {
            format!("import Stripe from 'stripe';\nnew Stripe(k, {{apiVersion: '{v}'}});\n")
        };
        let mut web = manifest("^17.0.0", "^20.0.0");
        web.path = "apps/web/package.json".into();
        let web_pin = FileChange {
            path: "apps/web/lib/stripe/index.ts".into(),
            base: Some(code("2025-03-31.basil")),
            head: Some(code("2025-12-15.clover")),
        };
        let pin = |path: &str, value: &str| CodePin {
            vendor: Vendor::Stripe,
            value: value.into(),
            path: path.into(),
            line: 1,
        };
        let pins = [
            pin("apps/web/lib/stripe/index.ts", "2025-12-15.clover"),
            pin("packages/stripe-app/src/utils/stripe.ts", "2023-08-16"),
        ];
        for files in [
            vec![web.clone(), web_pin.clone()],
            vec![lock("17.0.0", "20.0.0"), web.clone(), web_pin.clone()],
        ] {
            let changes = resolve(&detect(&files), &pins);
            assert_eq!(changes.len(), 1, "{changes:#?}");
            assert_eq!(changes[0].why, Why::PinChanged);
        }
        // The same SDK-only bump: `apps/web` keeps basil; the other pin is
        // still not under the new release.
        let pins = [
            pin("apps/web/lib/stripe/index.ts", "2025-03-31.basil"),
            pin("packages/stripe-app/src/utils/stripe.ts", "2023-08-16"),
        ];
        let changes = resolve(&detect(&[web.clone()]), &pins);
        assert_eq!(changes.len(), 1, "{changes:#?}");
        assert_eq!(changes[0].why, Why::PinnedInCode);
        assert_eq!(changes[0].to.version(), Some("2025-03-31.basil"));
        // A manifest at the root moves the release for every package.
        let changes = resolve(&detect(&[manifest("^17.0.0", "^20.0.0")]), &pins);
        assert_eq!(changes.len(), 2, "{changes:#?}");
        // Python is not resolved by directory: `requirements/base.txt`
        // serves the pin in `saleor/`.
        let found = detect(&[FileChange {
            path: "requirements/base.txt".into(),
            base: Some("stripe==10.0.0\n".into()),
            head: Some("stripe==12.0.0\n".into()),
        }]);
        let changes = resolve(&found, &[pin("saleor/payment/stripe.py", "2022-08-01")]);
        assert_eq!(changes.len(), 1, "{changes:#?}");
        assert_eq!(changes[0].why, Why::PinnedInCode);
    }

    #[test]
    fn leaving_the_account_default_is_explained() {
        let changes = resolve(&detect(&[lock("11.18.0", "12.0.0")]), &[]);
        assert_eq!(changes[0].from, ApiRef::AccountDefault);
        assert_eq!(changes[0].to, ApiRef::Version("2022-11-15".into()));
        assert_eq!(changes[0].versions(), None);
        assert_eq!(changes[0].notes.len(), 1);
    }

    #[test]
    fn same_api_version_is_not_a_move() {
        let changes = resolve(&detect(&[lock("16.0.0", "16.12.0")]), &[]);
        assert_eq!(changes.len(), 1);
        assert!(!changes[0].moves());
    }

    #[test]
    fn shopify_without_pins_is_unknown_with_a_note() {
        let body = |v: &str| format!(r#"{{"dependencies": {{"@shopify/shopify-api": "^{v}"}}}}"#);
        let found = detect(&[FileChange {
            path: "package.json".into(),
            base: Some(body("11.4.0")),
            head: Some(body("12.0.0")),
        }]);
        let changes = resolve(&found, &[]);
        assert_eq!(changes[0].vendor, Vendor::Shopify);
        assert_eq!(changes[0].from, ApiRef::Unknown);
        // Not "unchanged": the check cannot say, so it says so.
        assert!(changes[0].moves());
        assert_eq!(changes[0].versions(), None);
        assert_eq!(changes[0].notes.len(), 1);
        assert!(changes[0].notes[0].source.is_some());
    }

    #[test]
    fn code_pins_from_scanner_usages() {
        let usage = |vendor: &str, path: &str| ApiUsage {
            vendor: vendor.into(),
            kind: UsageKind::VersionPin,
            language: gitgo_core::Language::TypeScript,
            span: gitgo_core::Span {
                file: "src/a.ts".into(),
                bytes: gitgo_core::ByteRange { start: 0, end: 1 },
                start: gitgo_core::Point { line: 4, column: 0 },
                end: gitgo_core::Point { line: 4, column: 1 },
            },
            sdk_path: path.into(),
            operation: None,
            method: None,
            arguments: Vec::new(),
            response_fields: Vec::new(),
        };
        let pin = CodePin::from_usage(&usage("shopify", "ApiVersion.October24")).unwrap();
        assert_eq!((pin.value.as_str(), pin.line), ("2024-10", 5));
        let pin = CodePin::from_usage(&usage("stripe", "2024-06-20")).unwrap();
        assert_eq!(pin.vendor, Vendor::Stripe);
        assert_eq!(CodePin::from_usage(&usage("acme", "1")), None);
        assert_eq!(CodePin::from_usage(&usage("stripe", "v1")), None);
        assert_eq!(CodePin::from_usage(&usage("shopify", "2024")), None);
    }

    #[test]
    fn removing_a_pin_with_an_sdk_bump_moves_to_the_new_default() {
        let code =
            |opts: &str| format!("import Stripe from 'stripe';\nnew Stripe(k, {{{opts}}});\n");
        let found = detect(&[
            lock("15.12.0", "16.0.0"),
            FileChange {
                path: "src/stripe.ts".into(),
                base: Some(code("apiVersion: '2023-10-16'")),
                head: Some(code("")),
            },
        ]);
        let changes = resolve(&found, &[]);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].why, Why::PinChanged);
        assert_eq!(changes[0].versions(), Some(("2023-10-16", "2024-06-20")));
    }

    #[test]
    fn python_pins_do_not_hold_the_node_sdk() {
        let found = detect(&[lock("15.12.0", "16.0.0")]);
        let pin = CodePin {
            vendor: Vendor::Stripe,
            value: "2023-10-16".into(),
            path: "worker/billing.py".into(),
            line: 2,
        };
        let changes = resolve(&found, &[pin]);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].why, Why::SdkDefault);
        assert_eq!(changes[0].versions(), Some(("2024-04-10", "2024-06-20")));
    }

    /// A pnpm workspace where `apps/a` moves stripe-node 16 to 20 and
    /// `apps/b` stays at 18. The lockfile lists both releases on each side
    /// and does not say which project moved. Read as the highest on each
    /// side, it was compared as 18 to 20 and the move from 16 passed.
    #[test]
    fn a_lockfile_listing_several_releases_is_not_compared_from_a_guess() {
        let pnpm = |a: &str, b: &str| {
            format!(
                "lockfileVersion: '9.0'\nimporters:\n  apps/a:\n    dependencies:\n      stripe:\n        specifier: ^{a}\n        version: {a}\n  apps/b:\n    dependencies:\n      stripe:\n        specifier: ^{b}\n        version: {b}\n"
            )
        };
        let lockfile = FileChange {
            path: "pnpm-lock.yaml".into(),
            base: Some(pnpm("16.2.0", "18.1.0")),
            head: Some(pnpm("20.0.0", "18.1.0")),
        };
        let changes = resolve(&detect(std::slice::from_ref(&lockfile)), &[]);
        assert_eq!(changes.len(), 1, "{changes:#?}");
        assert!(changes[0].moves());
        assert_eq!(changes[0].versions(), None, "{changes:#?}");
        assert_eq!(
            changes[0].not_compared_reason(),
            "pnpm-lock.yaml lists more than one stripe release (before: 16.2.0 and 18.1.0; \
             after: 18.1.0 and 20.0.0), one per workspace project, so GitGo cannot tell which \
             release moved. Change the range in the moved project's package.json too, and \
             GitGo reads the move from it."
        );

        // The manifest of the project that moved says which release did.
        let manifest = FileChange {
            path: "apps/a/package.json".into(),
            ..manifest("^16.2.0", "^20.0.0")
        };
        let changes = resolve(&detect(&[lockfile.clone(), manifest]), &[]);
        assert_eq!(changes.len(), 1, "{changes:#?}");
        assert_eq!(changes[0].from, ApiRef::Version("2024-06-20".into()));
        assert_eq!(changes[0].sdk_changes[0].path, "apps/a/package.json");

        // Under pinned code, the SDK's methods are not checked from a guess
        // either.
        let pin = CodePin {
            vendor: Vendor::Stripe,
            value: "2022-08-01".into(),
            path: "apps/a/server.js".into(),
            line: 2,
        };
        let changes = resolve(&detect(std::slice::from_ref(&lockfile)), &[pin]);
        assert_eq!(changes.len(), 1, "{changes:#?}");
        assert_eq!(changes[0].why, Why::PinnedInCode);
        assert_eq!(changes[0].sdk_built_for, None, "{changes:#?}");
        assert_eq!(
            changes[0].sdk_built_for_unknown,
            ["stripe 16.2.0 or 18.1.0", "stripe 18.1.0 or 20.0.0"]
        );
        assert!(changes[0].sdk_methods_change());
    }

    /// Apps `a` and `b` each move stripe-node 16 to 20 and both pin
    /// 2025-03-31.basil in the head tree; only `a`'s pin moved there in this
    /// pull request. `b` keeps basil under stripe-node 20, which has no
    /// methods for endpoints removed before the version it is built for, so
    /// `b`'s release is checked. The skip for the version `a` moved to used
    /// to apply to every package, and `b` passed unchecked.
    #[test]
    fn a_pin_moved_in_one_package_does_not_skip_the_same_pin_in_another() {
        let app = |dir: &str| FileChange {
            path: format!("{dir}/package.json"),
            ..manifest("^16.0.0", "^20.2.0")
        };
        let code = |v: &str| {
            format!("import Stripe from 'stripe';\nnew Stripe(k, {{apiVersion: '{v}'}});\n")
        };
        let moved = FileChange {
            path: "a/server.js".into(),
            base: Some(code("2022-08-01")),
            head: Some(code("2025-03-31.basil")),
        };
        let pin = |dir: &str| CodePin {
            vendor: Vendor::Stripe,
            value: "2025-03-31.basil".into(),
            path: format!("{dir}/server.js"),
            line: 2,
        };
        let changes = resolve(&detect(&[app("a"), app("b"), moved]), &[pin("a"), pin("b")]);
        let whys: Vec<Why> = changes.iter().map(|c| c.why).collect();
        assert_eq!(whys, [Why::PinChanged, Why::PinnedInCode], "{changes:#?}");
        let held = &changes[1];
        assert_eq!(held.to.version(), Some("2025-03-31.basil"));
        // `a`'s release is checked too: stripe-node 20 is built for a later
        // version than the basil it moved to.
        let paths: Vec<&str> = held.sdk_changes.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(paths, ["a/package.json", "b/package.json"]);
        assert_eq!(
            held.sdk_built_for,
            Some(("2024-06-20".to_owned(), "2025-12-15.clover".to_owned()))
        );
    }

    /// One app moves stripe-node 16 to 20 and its pin to 2025-03-31.basil
    /// in the same pull request, the common upgrade. stripe-node 20 is built
    /// for 2025-12-15.clover, so it has no methods for endpoints removed
    /// after basil; comparing the old pin with basil does not show them. The
    /// release's methods are checked too. A pin moved to the version the new
    /// release is built for needs no such check (dubinc/dub, in
    /// `a_pin_in_a_package_whose_sdk_did_not_move_is_left_out`).
    #[test]
    fn a_pin_moved_short_of_the_new_release_still_checks_its_methods() {
        let code = |v: &str| {
            format!("import Stripe from 'stripe';\nnew Stripe(k, {{apiVersion: '{v}'}});\n")
        };
        let moved = |to: &str| FileChange {
            path: "src/stripe.ts".into(),
            base: Some(code("2024-06-20")),
            head: Some(code(to)),
        };
        let pin = |value: &str| CodePin {
            vendor: Vendor::Stripe,
            value: value.into(),
            path: "src/stripe.ts".into(),
            line: 2,
        };
        let changes = resolve(
            &detect(&[manifest("^16.0.0", "^20.2.0"), moved("2025-03-31.basil")]),
            &[pin("2025-03-31.basil")],
        );
        let whys: Vec<Why> = changes.iter().map(|c| c.why).collect();
        assert_eq!(whys, [Why::PinChanged, Why::PinnedInCode], "{changes:#?}");
        assert_eq!(
            changes[0].versions(),
            Some(("2024-06-20", "2025-03-31.basil"))
        );
        assert_eq!(
            changes[1].sdk_built_for,
            Some(("2024-06-20".to_owned(), "2025-12-15.clover".to_owned()))
        );
        // Moved to the version the release is built for: the pin change
        // covers it.
        let changes = resolve(
            &detect(&[manifest("^16.0.0", "^20.2.0"), moved("2025-12-15.clover")]),
            &[pin("2025-12-15.clover")],
        );
        let whys: Vec<Why> = changes.iter().map(|c| c.why).collect();
        assert_eq!(whys, [Why::PinChanged], "{changes:#?}");
    }

    #[test]
    fn a_lockfile_only_covers_its_own_tree() {
        let mut patch = lock("16.0.0", "16.0.1");
        patch.path = "apps/a/package-lock.json".into();
        let mut major = manifest("^15.12.0", "^16.0.0");
        major.path = "apps/b/package.json".into();
        let changes = resolve(&detect(&[patch, major]), &[]);
        assert!(
            changes
                .iter()
                .any(|c| c.versions() == Some(("2024-04-10", "2024-06-20"))),
            "{changes:?}"
        );
        assert!(covers("", "apps/b"));
        assert!(covers("apps", "apps/b"));
        assert!(!covers("apps/a", "apps/b"));
        assert!(!covers("app", "apps/b"));
    }

    #[test]
    fn null_api_version_override_emits_advisory_note_and_sets_account_default() {
        // Replacing a dated pin with `apiVersion: null as any` moves `to` to AccountDefault
        // and explains wire requests vs installed SDK types.
        let replaced = FileChange {
            path: "src/stripe.ts".into(),
            base: Some(
                "import Stripe from 'stripe';\nconst s = new Stripe(k, { apiVersion: '2024-06-20' });\n"
                    .into(),
            ),
            head: Some(
                "import Stripe from 'stripe';\nconst s = new Stripe(k, { apiVersion: null as any });\n"
                    .into(),
            ),
        };
        let changes = resolve(&detect(&[replaced]), &[]);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].from, ApiRef::Version("2024-06-20".into()));
        assert_eq!(changes[0].to, ApiRef::AccountDefault);
        assert!(
            changes[0]
                .notes
                .iter()
                .any(|n| n.text.contains("apiVersion: null")
                    && n.text.contains("Stripe account default")
                    && n.text.contains("installed SDK")),
            "{:?}",
            changes[0].notes
        );

        // Standalone `apiVersion: null` alongside an SDK upgrade attaches the advisory note.
        let standalone = FileChange {
            path: "src/client.ts".into(),
            base: Some("import Stripe from 'stripe';\nconst s = new Stripe(k);\n".into()),
            head: Some(
                "import Stripe from 'stripe';\nconst s = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
        };
        let with_sdk = resolve(&detect(&[lock("16.0.0", "18.0.0"), standalone]), &[]);
        assert_eq!(with_sdk.len(), 1);
        assert!(
            with_sdk[0]
                .notes
                .iter()
                .any(|n| n.text.contains("`src/client.ts:2`")
                    && n.text.contains("Stripe account default")
                    && n.text.contains("installed SDK")),
            "{:?}",
            with_sdk[0].notes
        );

        // Pre-existing unchanged `apiVersion: null` in a touched file must NOT make Detection
        // non-empty or emit an unattached advisory change.
        let preexisting = FileChange {
            path: "src/existing.ts".into(),
            base: Some(
                "import Stripe from 'stripe';\nconst s = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
            head: Some(
                "import Stripe from 'stripe';\n// comment tweak\nconst s = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
        };
        let det_pre = detect(&[preexisting]);
        assert!(det_pre.is_empty(), "{det_pre:?}");
        assert!(resolve(&det_pre, &[]).is_empty());

        // Newly introduced standalone `apiVersion: null` (without pin or SDK change) makes
        // Detection non-empty and emits an unattached advisory change.
        let introduced = FileChange {
            path: "src/new_null.ts".into(),
            base: Some("import Stripe from 'stripe';\nconst s = new Stripe(k);\n".into()),
            head: Some(
                "import Stripe from 'stripe';\nconst s = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
        };
        let det_new = detect(&[introduced]);
        assert!(!det_new.is_empty(), "{det_new:?}");
        let unattached = resolve(&det_new, &[]);
        assert_eq!(unattached.len(), 1, "{unattached:?}");
        assert_eq!(unattached[0].from, ApiRef::AccountDefault);
        assert_eq!(unattached[0].to, ApiRef::AccountDefault);

        // Removing a dated pin while a pre-existing `apiVersion: null` remains in head still
        // attaches the override and resolves `to` as AccountDefault.
        let removed_pin_with_existing_null = FileChange {
            path: "src/mixed.ts".into(),
            base: Some(
                "import Stripe from 'stripe';\nconst a = new Stripe(k, { apiVersion: '2024-06-20' });\nconst b = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
            head: Some(
                "import Stripe from 'stripe';\nconst a = new Stripe(k);\nconst b = new Stripe(k, { apiVersion: null });\n"
                    .into(),
            ),
        };
        let det_mixed = detect(&[removed_pin_with_existing_null]);
        assert!(!det_mixed.is_empty());
        let resolved_mixed = resolve(&det_mixed, &[]);
        assert_eq!(resolved_mixed.len(), 1, "{resolved_mixed:?}");
        assert_eq!(resolved_mixed[0].from, ApiRef::Version("2024-06-20".into()));
        assert_eq!(resolved_mixed[0].to, ApiRef::AccountDefault);
        assert!(
            resolved_mixed[0]
                .notes
                .iter()
                .any(|n| n.text.contains("`src/mixed.ts:3`")),
            "{:?}",
            resolved_mixed[0].notes
        );
    }
}
