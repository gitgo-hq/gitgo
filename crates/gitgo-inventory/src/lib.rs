//! Unified repository inventory, dependency lockfile/manifest parsing,
//! external API & vendor fingerprinting, and `.gitgo/config.toml` support.
//!
//! Shared across the GitGo CLI, MCP server, and watch service.

pub mod config;
pub mod ecosystem;
pub mod lockfile;
pub mod manifest;
pub mod scan;
pub mod vendors;
pub mod version;

pub use config::RepoConfig;
pub use ecosystem::{
    Ecosystem, LockPath, LockfileKind, MAX_LOCKFILE_BYTES, MAX_PACKAGES, Package, basename,
    lockfile_kind, unread_manifest,
};
pub use lockfile::{dedupe, parse_lockfile, parse_lockfile_distinct};
pub use manifest::{DirectDep, ManifestSummary, parse_manifest};
pub use scan::{KeyFile, LanguageStat, LicenseSummary, RepoInventory, ScanLimits, scan_directory};
pub use vendors::{DetectedVendor, VendorCallSite, detect_vendors};
