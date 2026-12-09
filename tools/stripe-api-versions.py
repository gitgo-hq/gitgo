#!/usr/bin/env python3
"""Regenerate `crates/gitgo-bump/src/tables/stripe.rs`: which Stripe API
version each release of stripe-node (npm `stripe`) and stripe-python (PyPI
`stripe`) pins, and which `stripe/openapi` tag it was generated from.

Sources, all public and read-only:
  * each SDK's CHANGELOG.md: the releases that say "This release changes the
    pinned API version to `X`";
  * at each such release tag: the SDK's own API version file
    (stripe-node `src/apiVersion.ts` or `lib/apiVersion.js`, stripe-python
    `stripe/_api_version.py` or `stripe/api_version.py`), which must agree
    with the changelog, and `OPENAPI_VERSION`, the `stripe/openapi` tag the
    release was generated from.
  * stripe/openapi `openapi/spec3.sdk.yaml` at that tag, whose
    `info.version` must be the pinned version. `gitgo bump --list-specs`
    points at `spec3.sdk.json`, the description the SDKs are generated
    from: unlike `spec3.json` it keeps fields the SDKs still have
    (`line_item.plan`) and lists each resource's SDK methods
    (`x-stripeOperations`). It sometimes lags or leads the SDK's generation
    tag (stripe-node 11.0.0 was generated from v207, which still describes
    2022-08-01); then the nearest tag that states the version is used, and
    none when no tag does, so `gitgo bump` never diffs one version's
    description under another's name.

Releases before the SDK sent its pinned version on every request
(stripe-node 12.0.0, stripe-python 6.0.0) used the Stripe account's default
API version unless the code set one; the table records that cut-over too.

Run from the repository root:  python3 tools/stripe-api-versions.py
"""

import re
import sys
import urllib.error
import urllib.request

RAW = "https://raw.githubusercontent.com"
OUT = "crates/gitgo-bump/src/tables/stripe.rs"

SDKS = [
    {
        "key": "Node",
        "repo": "stripe/stripe-node",
        "version_files": ["src/apiVersion.ts", "lib/apiVersion.js"],
        # 12.0.0: "Stripe API Version `2022-11-15` ... will be sent by default
        # on all requests. The previous default was to use your Stripe
        # account's default API version."
        "sends_since": "12.0.0",
        "sends_source": "https://github.com/stripe/stripe-node/blob/master/CHANGELOG.md#12-0-0",
    },
    {
        "key": "Python",
        "repo": "stripe/stripe-python",
        "version_files": ["stripe/_api_version.py", "stripe/api_version.py"],
        # 6.0.0: same wording, for `2023-08-16`.
        "sends_since": "6.0.0",
        "sends_source": "https://github.com/stripe/stripe-python/blob/master/CHANGELOG.md#6-0-0",
    },
]

HEADING = re.compile(r'^## (?:<a id="([^"]*)"></a>)?\[?(\d+\.\d+\.\d+)\]? - (\d{4}-\d{2}-\d{2})')
PIN = re.compile(r"changes the pinned API version to `?(\d{4}-\d{2}-\d{2}(?:\.[a-z]+)?)`?")
API = re.compile(r"\d{4}-\d{2}-\d{2}(?:\.[a-z]+)?")


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "gitgo-tools"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return None
        raise


SPEC_VERSIONS = {}
# How far from the SDK's generation tag to look for one that states the
# version. Stripe tags the repository several times a week.
SPEC_SEARCH = 40


def spec_version(number):
    """`info.version` of the SDK description at tag `v{number}`, None when
    the tag does not exist. Streams the YAML and stops at `info`."""
    if number not in SPEC_VERSIONS:
        url = f"{RAW}/stripe/openapi/v{number}/openapi/spec3.sdk.yaml"
        request = urllib.request.Request(url, headers={"User-Agent": "gitgo-tools"})
        found = None
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                in_info = False
                for raw in response:
                    line = raw.decode("utf-8", "replace").rstrip("\n")
                    if line == "info:":
                        in_info = True
                    elif in_info and line.startswith("  version:"):
                        found = line.split(":", 1)[1].strip().strip("'\"")
                        break
                    elif in_info and line and not line.startswith(" "):
                        break
        except urllib.error.HTTPError as err:
            if err.code != 404:
                raise
        SPEC_VERSIONS[number] = found
    return SPEC_VERSIONS[number]


def spec_tag(api, tag):
    """The tag nearest `tag` whose SDK description states `api`: `tag`
    itself, else the first later one, else the last earlier one. Stops at a
    tag stating a version past `api` in that direction."""
    if tag is None:
        return None
    start = int(tag[1:])
    if spec_version(start) == api:
        return tag
    date = api[:10]
    for step in (1, -1):
        for number in range(start + step, start + step * SPEC_SEARCH, step):
            version = spec_version(number)
            if version is None:
                break
            if version == api:
                return f"v{number}"
            if (version[:10] > date) if step == 1 else (version[:10] < date):
                break
    return None


def parse_version(text):
    return tuple(int(p) for p in text.split("."))


def pins_from_changelog(text):
    """(sdk version, date, heading anchor id, api version), oldest first, one per release."""
    found = {}
    current = None
    for line in text.splitlines():
        heading = HEADING.match(line)
        if heading:
            current = (heading.group(2), heading.group(3), heading.group(1))
            continue
        pin = PIN.search(line)
        if pin and current and current[0] not in found:
            found[current[0]] = (current[1], current[2], pin.group(1))
    rows = [(v, d, a, api) for v, (d, a, api) in found.items()]
    rows.sort(key=lambda r: parse_version(r[0]))
    return rows


def anchor(version, date, explicit):
    """The heading's own `<a id>` when it has one, else GitHub's generated slug."""
    return explicit or f"{version.replace('.', '')}---{date}"


def rows_for(sdk):
    changelog = fetch(f"{RAW}/{sdk['repo']}/master/CHANGELOG.md")
    if changelog is None:
        sys.exit(f"no CHANGELOG.md in {sdk['repo']}")
    rows = []
    for version, date, explicit, api in pins_from_changelog(changelog):
        tag = f"v{version}"
        file_api = None
        for path in sdk["version_files"]:
            body = fetch(f"{RAW}/{sdk['repo']}/{tag}/{path}")
            if body:
                match = API.search(body)
                file_api = match.group(0) if match else None
                break
        if file_api is not None and file_api != api:
            sys.exit(f"{sdk['repo']} {tag}: changelog says {api}, {path} says {file_api}")
        openapi = fetch(f"{RAW}/{sdk['repo']}/{tag}/OPENAPI_VERSION")
        openapi = openapi.strip() if openapi else None
        if openapi is not None and not re.fullmatch(r"v\d+", openapi):
            sys.exit(f"{sdk['repo']} {tag}: unexpected OPENAPI_VERSION {openapi!r}")
        described = spec_tag(api, openapi)
        source = f"https://github.com/{sdk['repo']}/blob/master/CHANGELOG.md#{anchor(version, date, explicit)}"
        rows.append((version, api, described, file_api is not None, source))
        print(
            f"{sdk['repo']} {version}: {api} openapi={openapi} spec={described} "
            f"file={'yes' if file_api else 'no'}",
            file=sys.stderr,
        )
    return rows


def rust_version(text):
    major, minor, patch = parse_version(text)
    return f"SdkVersion::new({major}, {minor}, {patch})"


def main():
    out = [
        "// @generated by tools/stripe-api-versions.py. Do not edit by hand: re-run the",
        "// script, review the diff, and commit it.",
        "//",
        "// Each row: the first SDK release that pins `api`, the `stripe/openapi` tag",
        "// whose SDK description (`spec3.sdk.json`) states `api` (the tag the release",
        "// was generated from, `OPENAPI_VERSION`, or the nearest one that states it;",
        "// none when no tag does), whether the SDK's own API version file at the release",
        "// tag was read and agreed with the changelog, and the changelog entry.",
        "",
        "use super::{SdkVersion, StripePin};",
        "",
    ]
    for sdk in SDKS:
        rows = rows_for(sdk)
        name = sdk["key"].upper()
        out.append(f"/// First stripe-{sdk['key'].lower()} release that sends its pinned API version")
        out.append("/// on every request; earlier releases used the account's default.")
        out.append(f"/// Source: <{sdk['sends_source']}>")
        out.append(f"pub(crate) const {name}_SENDS_PIN_SINCE: SdkVersion = {rust_version(sdk['sends_since'])};")
        out.append(f'pub(crate) const {name}_SENDS_PIN_SOURCE: &str = "{sdk["sends_source"]}";')
        out.append("")
        out.append(f"pub(crate) const {name}: &[StripePin] = &[")
        for version, api, openapi, verified, source in rows:
            tag = f'Some("{openapi}")' if openapi else "None"
            out.append("    StripePin {")
            out.append(f"        since: {rust_version(version)},")
            out.append(f'        api: "{api}",')
            out.append(f"        openapi_tag: {tag},")
            out.append(f"        verified_at_tag: {'true' if verified else 'false'},")
            out.append(f'        source: "{source}",')
            out.append("    },")
        out.append("];")
        out.append("")
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
    print(f"wrote {OUT}", file=sys.stderr)


if __name__ == "__main__":
    main()
