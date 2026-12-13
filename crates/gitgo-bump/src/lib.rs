//! `gitgo-bump`: what a pull request does to the vendor API version a
//! codebase talks to.
//!
//! Dependency bots (Renovate, Dependabot) and people raise vendor SDK
//! versions all the time. When the SDK pins an API version, a new major
//! often moves every request to a newer API version, and that is where
//! integrations break. This crate finds those changes and says which API
//! versions they move between; `gitgo-spec` and `gitgo-ast` then say what
//! breaks.
//!
//! * [`detect`]: version changes of `stripe` (npm and `PyPI`), the
//!   `@shopify/*` API client packages and `ShopifyAPI` in `package.json`,
//!   `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`,
//!   `pyproject.toml`, `poetry.lock` and `uv.lock`, and API versions pinned
//!   in TypeScript, JavaScript and Python code.
//! * [`tables`]: which API version each SDK release sends, generated from
//!   the SDKs' own release tags by `tools/stripe-api-versions.py`.
//! * [`resolve`]: the API version change each vendor sees, taking versions
//!   pinned in code over SDK defaults.
//! * [`report`]: the check run text and the pull request comment.
//!
//! Pure: no network, no file system. Callers fetch the files (the GitHub App
//! through the API, the CLI through git) and the API descriptions.

pub mod detect;
pub mod errata;
pub mod report;
pub mod resolve;
pub mod tables;
mod vendor;
mod version;
pub mod wording;

pub use detect::{
    Detection, FileChange, NullApiVersion, PinChange, SdkChange, SourceKind, detect, is_candidate,
    upgrades,
};
pub use resolve::{ApiRef, CodePin, VersionChange, reaches, resolve, uses_sdk};
pub use tables::{
    DefaultApi, KnownRemoval, default_api, newest_release, stripe_openapi_tag, stripe_spec_url,
};
pub use vendor::{Ecosystem, Sdk, Vendor};
pub use version::SdkVersion;
