# Repository config gitgo-merge runs git with

`Repo::open` and every call that runs git with the user's config
(`run_as_user`: the fast-forward in a checkout, its status, its undo)
first read the repository's config with
`git config --list --show-scope --show-origin -z --includes`. Any key the
repository set that is not below refuses the repository (at open) or parks the
move of its checkout, naming the key and the file to remove it from.

"The repository set" is decided by where the entry came from: scope `local` or
`worktree`, or a file inside the repository's git directories or checkout,
whatever scope git prints. Xcode's git prints its own system file
(`/Applications/Xcode.app/.../gitconfig`) as scope `unknown`; that file is
outside the repository, so it is the user's own and is not checked here. The
command line (`command` scope) is this crate's own pins.

`core.worktree` refuses/parks in any scope except the verified back-pointer
`git submodule add` writes in `local` scope (`.git/modules/<name>/config`)
when `dir/.git` is a regular gitfile resolving to `git_dir` (not a linked
worktree) and `core.worktree` resolved against `git_dir` points right back to
`dir`. `include.*` and `includeIf.*` are not on the list, so an include
refuses the repository whatever it pulls in.

Sections and names compare without case; `*` is one subsection, any name.

The commands this crate runs: `rev-parse`, `for-each-ref`, `symbolic-ref`,
`cat-file`, `ls-tree`, `ls-files`, `rev-list`, `log`, `merge-base`,
`merge-tree`, `commit-tree`, `update-ref`, `diff-tree`, `diff-index`,
`patch-id`, `grep`, `check-attr`, `hash-object`, `fast-import`, `read-tree`,
`update-index`, `write-tree`, `status`, `checkout <commit> --pathspec-from-file` (undo),
`reset`, `worktree add/remove/prune`, `pack-refs`, `sparse-checkout
check-rules`, `config`, `version`. None of them is `fetch`, `push`, `pull`,
`merge`, `commit`, `tag`, `gc` or `submodule`.

Pins on every call (command line beats every config file):

- Plain calls: `core.hooksPath=/dev/null`, `core.fsmonitor=false`,
  `core.attributesFile=/dev/null`, `submodule.recurse=false`, `gc.auto=0`,
  `maintenance.auto=false`, `diff.external=`, the signing pins, the transport
  pins; config from the repository only (`GIT_CONFIG_GLOBAL=/dev/null`,
  `GIT_CONFIG_NOSYSTEM=1`).
- Calls with the user's config: `--no-pager`, `core.hooksPath=/dev/null`,
  `core.fsmonitor=false`, `diff.external=`, `submodule.recurse=false`,
  `gc.auto=0`, `maintenance.auto=false`, the signing pins, the transport
  pins, `GIT_NO_LAZY_FETCH=1`, `GIT_PAGER=cat`, `GIT_EDITOR=true`.
- Signing pins: `commit.gpgSign=false`, `tag.gpgSign=false`,
  `merge.verifySignatures=false`, `gpg.program=false`,
  `gpg.openpgp.program=false`, `gpg.ssh.program=false`,
  `gpg.x509.program=false`.
- Transport pins: `protocol.allow=never` and `protocol.<name>.allow=never` for
  `file`, `git`, `ssh`, `http`, `https`, `ftp`, `ftps`, `ext`, `fd`.

Each row: the key, which of the commands above read it (git source), and why
it starts no program. "Added" marks keys added to the coordinator's list in
build AL, each for a repository git or a common tool sets up by itself.

| Key | Read by (git source) | Why inert | Added |
|---|---|---|---|
| `core.repositoryformatversion` | every command: `setup.c` repository format check | a number; git refuses versions it does not know | |
| `core.filemode` | `git_default_core_config`; index stat checks in `status`, `read-tree -u`, `checkout`, `update-index`, `diff-index` | boolean: whether the exec bit counts | |
| `core.bare` | every command: `setup.c` | a boolean; `Repo::open` refuses `core.bare=true` in a `.git` folder, and names a bare repository explicitly | |
| `core.logallrefupdates` | `refs/files-backend.c`: `update-ref` | boolean: whether a reflog is written | |
| `core.ignorecase` | `git_default_core_config`; `dir.c`, `name-hash.c` (`status`, `read-tree -u`, `ls-files`) | boolean | |
| `core.precomposeunicode` | `compat/precompose_utf8.c`, every command on macOS | boolean | |
| `core.symlinks` | `git_default_core_config`; `entry.c` (`read-tree -u`, `checkout`) | boolean: symlink or plain file | |
| `core.autocrlf` | `convert.c` (`read-tree -u`, `checkout`, `status`, `hash-object`) | git's own line-ending conversion; pinned `false` on plain calls, the user's choice on checkout calls | |
| `core.eol` | `convert.c` | as `core.autocrlf` | |
| `core.untrackedcache` | `repo-settings.c`, `dir.c` (`status`) | a cache in the index | |
| `core.sparsecheckout` | `unpack-trees.c` (`read-tree -m -u`, `checkout`), `ls-files`, `sparse-checkout` | pattern matching; the train parks when the patterns leave out a path the move touches or no longer match the checkout | |
| `core.sparsecheckoutcone` | as `core.sparsecheckout` | as `core.sparsecheckout` | |
| `core.hookspath` | `hook.c` find_hook: `read-tree`/`update-index`/`status` (post-index-change), `update-ref` (reference-transaction), `checkout`/`worktree add` (post-checkout) | pinned `core.hooksPath=/dev/null` on every call | |
| `core.excludesfile` | `dir.c` (`status`, `ls-files --exclude-standard`) | names a file git reads patterns from | yes: tests and users set it per repository |
| `core.fscache` | Git for Windows only | boolean | yes: Git for Windows sets it |
| `core.longpaths` | Git for Windows only | boolean | yes: Git for Windows sets it |
| `core.preloadindex` | `preload-index.c` (`status`, `diff-index`) | boolean: threads for stat | yes |
| `core.splitindex` | `read-cache.c`, any index writer | an index file format; pinned `false` on plain calls | yes |
| `core.commitgraph` | `repo-settings.c`, `commit-graph.c` (`rev-list`, `log`, `merge-base`, `merge-tree`) | boolean: read the commit-graph file | yes |
| `core.protectntfs` | `read-cache.c` verify_path (`read-tree`, `update-index`, `checkout`) | only `true` passes the check: the protection stays on | yes |
| `core.protecthfs` | as `core.protectntfs` | only `true` passes the check | yes |
| `index.version` | `read-cache.c`, `repo-settings.c` | an index file format | yes: `feature.manyFiles` and `git update-index --index-version` |
| `feature.manyfiles` | `repo-settings.c` | sets `index.version=4` and `core.untrackedCache=true` | yes: `scalar` and large repositories |
| `fetch.writecommitgraph` | `repo-settings.c`, used by `fetch` only | this crate never fetches | yes: `scalar` |
| `gc.auto` | `builtin/gc.c` (`gc --auto`, started by `commit`, `merge`, `fetch`, `am`, `rebase`) | none of those runs; pinned `gc.auto=0` | yes |
| `maintenance.auto` | `run-command.c` run_auto_maintenance (`commit`, `merge`, `fetch`, `am`, `rebase`) | none of those runs; pinned `maintenance.auto=false` | yes: `git maintenance register` |
| `maintenance.strategy` | `builtin/gc.c` (`git maintenance`) | not run here; its tasks are git's own | yes: `git maintenance register`, `scalar` |
| `maintenance.*.enabled` | `builtin/gc.c` (`git maintenance`) | as `maintenance.strategy` | yes |
| `maintenance.*.schedule` | `builtin/gc.c` (`git maintenance run --schedule`) | as `maintenance.strategy` | yes |
| `extensions.worktreeconfig` | `setup.c`; `config.c` then reads `config.worktree` | turns on a config file, whose keys pass this same check (scope `worktree`) | |
| `extensions.objectformat` | `setup.c` | the hash (`sha256`) | yes: `git init --object-format=sha256` |
| `extensions.partialclone` | `setup.c`, `promisor-remote.c` lazy fetch | the lazy fetch is a transport: transport pins and `GIT_NO_LAZY_FETCH=1`; missing objects are found before the merge and stop it | yes: every partial clone |
| `remote.*.url` | `remote.c`; used by a transport only (`fetch`, `push`, lazy fetch) | transport pins; a value that starts with `-` or is `<transport>::<address>` (which runs `git-remote-<transport>`) refuses the repository | |
| `remote.*.pushurl` | as `remote.*.url` | as `remote.*.url` | |
| `remote.*.fetch` | `remote.c` (`for-each-ref` upstream, `status` tracking) | a refspec | |
| `remote.*.promisor` | `promisor-remote.c` lazy fetch | transport pins, `GIT_NO_LAZY_FETCH=1` | |
| `remote.*.partialclonefilter` | `promisor-remote.c`, `fetch` | as `remote.*.promisor` | |
| `branch.*.remote` | `remote.c` tracking (`for-each-ref`, `status`) | a remote's name | |
| `branch.*.merge` | `remote.c` tracking | a ref name | |
| `branch.*.rebase` | `builtin/pull.c` | `pull` never runs | |
| `branch.*.description` | `builtin/branch.c`, `format-patch` | text | |
| `branch.*.vscode-merge-base` | not git: VS Code's | text | |
| `user.name` | `ident.c` (`commit-tree`, reflog of `update-ref`) | text | |
| `user.email` | `ident.c` | text | |
| `user.signingkey` | `gpg-interface.c`, only when signing | signing pins: nothing signs, and the programs are `false` | |
| `commit.gpgsign` | `builtin/commit-tree.c` | pinned `commit.gpgSign=false` | |
| `tag.gpgsign` | `builtin/tag.c` | `tag` never runs; pinned `false` | |
| `gpg.format` | `gpg-interface.c` | chooses which program; every program is pinned `false` | |
| `gpg.program` | `gpg-interface.c`, when signing or verifying (`merge --verify-signatures`, `log --show-signature`, `%G?`) | pinned `gpg.program=false`; no command here verifies (the fast-forward is `read-tree` + `update-ref`, not `merge`) | yes: GPG users set it per repository |
| `gpg.openpgp.program`, `gpg.ssh.program`, `gpg.x509.program` | `gpg-interface.c` (`openpgp`, `ssh`, `x509`) | explicitly allow-listed (no wildcard) and pinned `false` each | |
| `gpg.*.allowedsignersfile` | `gpg-interface.c`, ssh verification only | a file path; the verifier (`gpg.ssh.program`) is pinned `false` | |
| `push.autosetupremote` | `builtin/push.c` | `push` never runs | |
| `push.default`, `push.followtags` | `builtin/push.c` | `push` never runs | yes |
| `pull.rebase`, `pull.ff` | `builtin/pull.c` | `pull` never runs | yes |
| `fetch.prune`, `fetch.prunetags`, `fetch.parallel` | `builtin/fetch.c` | `fetch` never runs | yes |
| `rerere.enabled`, `rerere.autoupdate` | `rerere.c` | `merge`/`rebase` never run | yes |
| `rebase.autostash`, `rebase.autosquash`, `rebase.updaterefs` | `builtin/rebase.c` | `rebase` never runs | yes |
| `merge.ff`, `merge.conflictstyle`, `merge.renamelimit` | `builtin/merge.c`, `merge-ort.c` | pure in-memory merge options; no external command | yes |
| `diff.algorithm`, `diff.colormoved`, `diff.renames` | `diff.c` | pure diff algorithm/rename flags; `diff.external` is pinned empty | yes |
| `init.defaultbranch`, `status.showuntrackedfiles` | `builtin/init-db.c`, `wt-status.c` | branch/status display preferences | yes |
| `branch.autosetuprebase`, `branch.autosetupmerge`, `branch.sort`, `tag.sort` | `branch.c`, `ref-filter.c` | tracking/sorting preferences | yes |
| `remote.*.tagopt`, `remote.*.prune`, `remote.*.gh-resolved`, `branch.*.gh-merge-base`, `github.user` | `remote.c` / GitHub CLI | fetch options / inert text metadata | yes |
| `advice.detachedhead`, `advice.statushints`, `advice.skippedcherrypicks`, `advice.addignoredfile`, `advice.resolveconflict` | `advice.c` | hint display booleans | yes |
| `color.ui` | `color.c` | pinned `color.ui=false` | yes |
| `submodule.active` | `submodule.c`, when recursing | pinned `submodule.recurse=false`; no `--recurse-submodules` | |
| `submodule.*.url` | `submodule-config.c`, `git submodule` | as `submodule.active`; transport pins | |
| `submodule.*.active`, `submodule.*.branch`, `submodule.*.shallow` | `submodule.c` | as `submodule.active` | yes |
| `lfs.repositoryformatversion` | not git: `git-lfs` | git ignores it; LFS filters themselves are not on the list (`filter.lfs.*` in the repository parks) | |

Keys a pin makes inert are tested by mutation: removing the pin makes
`hooks_and_signing_programs_the_allow_list_lets_through_never_run` (in
`tests/regressions.rs`) find the program's mark. Value checks are unit tests
in `src/git.rs` (`the_allow_list_matches_keys_as_git_prints_them`).
