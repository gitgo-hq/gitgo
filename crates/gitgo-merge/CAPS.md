# gitgo-merge caps, limits and timeouts (build AL)

Every size cap, budget, timeout, truncated read and `take()` in the merge
tools, and what happens when one is hit. The rule: a hit limit is never read
as "nothing found" — a check that hits one holds (`UNCHECKED`), defers
(`not_scanned`), refuses, or counts the line as lost; a snapshot leaves the
file out and says so, or saves nothing and says why.

`Held` waits for a person. `Deferred` (a `not_scanned` block) is checked
again on the next run.

## drop.rs and resolve.rs

| constant or site | limit | what happens when hit | test that hits it, and what it shows |
|---|---|---|---|
| `MAX_LEN` (look-alikes) `src/drop.rs` | 300 chars | A longer line is not compared as an edit of another line, so no look-alike rescues it: reported lost (fail-closed). | `drop_al::a_dropped_line_over_the_length_limit_is_still_a_drop` (held `drops`) |
| `MAX_FILE` (blobs in `check`) `src/drop.rs` | 64 MiB | Old or new side not read: path pushed to `unchecked`, train holds `UNCHECKED`. | `regressions::a_file_too_big_for_the_drop_check_holds_the_branch` |
| `KEEP` `src/drop.rs` | 500 lines per file | Lines past it are not listed; `DropReport::without` keeps them counted (fail-closed). | n/a |
| `MAX_HIT_FILES` (`pick`) `src/drop.rs` | 2000 files | Keys whose files exceed it come back `uncounted`; reported lost (fail-closed). | `conditions::r11_a_boilerplate_line_wrapped_in_a_block_comment_is_held` |
| `MAX_WANTED` `src/drop.rs` | 1000 distinct lines | No line is searched for elsewhere: every one is reported lost (fail-closed). | n/a |
| `OLD_VERSIONS` `src/drop.rs` | 10 merges | Merges past it are not read: nothing they wrote rescues a line (fail-closed). | n/a |
| `REBASED` `src/drop.rs` | 100 commits | `rebased_more`: every file with a lost line is `unchecked`, held `UNCHECKED`. | n/a |
| `budget` (`TrainOptions::drop_budget`) `src/drop.rs` | configurable | `partial`: train defers (`DROP_CHECK_TIMED_OUT`), or keeps report + warns under `--report-drops`. | `regressions::a_drop_check_out_of_time_defers_the_branch`, `regressions::a_drop_check_out_of_time_is_said_when_drops_only_report` |
| `take(8000)` NUL sniff `src/drop.rs` | first 8000 bytes | Binary (not UTF-16): path `unchecked`, held `UNCHECKED`. | `drop_al::a_squash_that_reverts_a_binary_file_is_held_unchecked` |
| `STALE_READS.reads` / `.suspect` `src/drop.rs` | 2000 / 200 per reset | `NotChecked`, held `UNCHECKED` naming the commit. | n/a |
| `STALE_FILE` (`carries_stale`, R1-1) `src/drop.rs` | 8 MiB | Blob over cap (`blobs_at` distinguishes from missing) is `NotChecked`, held `UNCHECKED`. | `drop_al::a_squash_over_the_reset_checks_file_cap_is_held` |
| `STALE_PATHS` (`carries_stale`) `src/drop.rs` | 200 files | `NotChecked`, held `UNCHECKED` (`removes lines from over 200 files`). | `drop_al::a_commit_after_a_reset_past_the_file_limit_is_held_unchecked` |
| `STALE_BETWEEN` (`stale_removal`) `src/drop.rs` | 200 commits | `NotChecked`, held `UNCHECKED`. | n/a |
| `HEAD_LOG` (`head_logs`, R1-6) `src/drop.rs` | 64 MiB per HEAD log | Log over 64 MiB is not read or tail-cut; `NotChecked`, held `UNCHECKED`. | `drop_al::a_reset_before_a_long_head_log_is_still_seen`, `drop_al::a_head_log_past_its_cap_holds_the_branch_unchecked` |
| `LOOKBACK` (`late_removals`) `src/drop.rs` | 2000 target commits per file | `unsure`: path `unchecked`, held `UNCHECKED`. | `regressions::a_drop_older_than_the_lookback_is_held_unchecked` |
| `MAX_CONFLICT` / `side_bytes` `src/resolve.rs` | 64 MiB per side or merged file | `resolve start` / `finish` refuses (`Conflict`); never read as empty. | `resolve::a_conflict_too_big_to_read_is_refused`, `resolve::finish_refuses_when_a_side_is_too_big_to_judge` |
| `unsaved` leftover filter (R1-2) `src/resolve.rs` | job paths | Job files are never leftovers; only `<jobfile>.orig`, `<jobfile>~`, `.<jobfile>.swp/.swo` are ignored. | `resolve::abort_keeps_edits_to_a_conflicted_file_named_like_a_leftover`, `resolve::only_a_leftover_of_a_job_file_is_not_work`, `resolve::finish_keeps_a_late_edit_to_a_file_named_like_a_leftover` |

## gate.rs, policy.rs, snapshot.rs, git.rs, gitgo-cli merge.rs

| constant or site | limit | what happens when hit | test that hits it and shows the hold or defer |
|---|---|---|---|
| `CONFIG_CAP` / `CONFIG_READ_TIME` `src/git.rs` | 1 MiB / 60 s | `NotChecked`: repository refused at open, checkout move parked. | `git::tests::a_config_too_long_to_read_whole_refuses_the_repository`, `regressions::a_config_too_long_to_read_whole_parks_the_checkout` |
| `DEFAULT_MAX_OUTPUT` / `Drain::take` `src/git.rs` | 64 MiB / 10 s pipe close | Output past limit or held open by leftover process is an error, never a truncated answer. | `git::tests::output_past_the_limit_is_an_error_not_a_short_answer`, `git::tests::output_a_leftover_process_holds_open_is_an_error` |
| `MAX_TEXT` / `LARGE_BUDGET` `src/gate.rs` | 4 MiB / 256 MiB | Over `LARGE_BUDGET`: `not_scanned` block (Deferred). | `guards::g34_a_large_file_past_the_read_budget_defers_the_merge`, `guards::g12_secrets_behind_a_nul_or_in_large_files_are_still_found` |
| `TEXT_BUDGET` / `GATE_TIME` `src/gate.rs` | 1 GiB / 180 s | `not_scanned` block: Deferred. | n/a |
| `HISTORY_BUDGET` / `HISTORY_FILES` `src/gate.rs` | 256 MiB / 20,000 versions | `not_scanned` block: Deferred. | `guards::g37_what_a_check_cannot_read_defers_or_holds_the_merge` |
| `MESSAGE_BUDGET` `src/gate.rs` | 16 MiB of commit messages | `not_scanned` block: Deferred. | n/a |
| `repo.symlinks(tree, 4096)` (R3-7) `src/gate.rs` | 4096 bytes / missing blob | `not_scanned` block naming first unread link: Deferred. | `guards::g53_a_link_a_partial_clone_cannot_read_defers_the_merge` |
| `hooks_dirs` (R3-4) `src/gate.rs` | config read error/timeout | `NotChecked` -> `not_scanned` block: Deferred. | `guards::g51_ci_and_hook_files_outside_the_known_list_are_held` |
| `MAX_UNTRACKED` `src/snapshot.rs` | 5000 untracked files | Largest directories left out and named; tracked work still saved. | `regressions::too_many_untracked_files_leave_out_only_their_directory` |
| `READ_MAX` / `read_once` (R3-5) `src/snapshot.rs` | 8 MiB per file | Left out with reason; never hashed or saved unread. | `snapshot::tests::the_bytes_scanned_are_the_bytes_stored`, `snapshot::r3_5_a_file_changed_after_the_listing_is_not_saved_unread` |
| `EXCLUDES_MAX` (R3-9) `src/snapshot.rs` | 1 MiB per excludes file | Nothing saved (`Err`), refs unchanged. | `snapshot::r3_9_an_excludes_file_is_read_as_bytes_and_one_too_big_saves_nothing` |
| `BLOB_BATCH` `src/snapshot.rs` | 32 MiB per `fast-import` | Batched blob writes of exact vetted bytes; failure saves nothing. | `snapshot::r3_2_credential_files_are_never_hashed_into_the_object_store` |
| `depth >= 4` / `try_lock` (R3-10) `src/snapshot.rs` | 4 levels / `snapshot.lock` | Past 4 levels errors; busy submodule is skipped with `BUSY` and marks `snapshot.pending`. | `snapshot_lock::a_submodule_another_run_is_saving_is_skipped_with_a_note` |
| `replace_with_new_file` (R3-8) `crates/gitgo-cli/src/merge.rs` | `create_new(true)` | Existing file at tmp name is never removed on error. | `merge::tests::a_file_already_at_the_temporary_name_is_never_removed` |
