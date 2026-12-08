# Changelog

All notable changes to `uru-doctor` (the library) and `uru-doctor-cli` (the
command-line frontend) are recorded here. The two distributions are versioned
independently from a single repository; where an entry touches only one of
them, it says so.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). While either
package is pre-1.0, a minor bump may change its public surface; the library's
public surface is the set of names re-exported from `uru_doctor/__init__.py`.

## [Unreleased]

## [0.3.0] - 2026-12-07

The queue becomes importable. For anyone using `uru-doctor` as a command-line
tool nothing changes; for anyone importing the library, the worklist/queue
layer is now part of the supported surface rather than a submodule the
library does not promise to keep.

### Added

- **The worklist/queue layer is part of the supported public surface**
  (`uru_doctor/__init__.py`). `classify`, `Worklist`, `Item`, `Bucket`,
  `BUCKET_HELP` and `importance_rank` from `uru_doctor.worklist`, and
  `TriageRow` and `BugState` from `uru_doctor.store`, are re-exported from
  the top-level package: an external consumer can now build the triage
  queue -- `cluster_runs` over `Store.signature_rows()`, then
  `classify(store.triage_rows(primary_only=True), clusters)` -- without
  importing an internal module. The frontend itself is unchanged; its
  dependency pin moves with the minor series, to `uru-doctor>=0.3,<0.4`.

### Fixed

Calibration fixes from a full audit of a live 62-item worklist (146 stored
runs): every prediction was checked against the attached logs, Launchpad's
recorded verdicts, and the tool's own cluster digests.

- **A non-diagnosis has no duplicate identity** (`uru_doctor.dedup`).
  `build_signature` now returns a `None` `cause_tuple` when the primary
  finding's cause is `no_failure_recorded`, `unknown` or `upgrade_succeeded`:
  two reports that both recorded no failure share the *absence* of a finding,
  and "same cause and root packages at the same stage" is vacuously true of
  that absence. In the audited corpus, twenty-two reports with nothing
  attached had been clustered as one another's duplicates on exactly that
  vacuum, and one of them (LP#2170586) was reported as contradicting a
  duplicate link Launchpad had already made. `Store.signature_rows` applies
  the same rule to cause tuples stamped before this change, so a corpus does
  not need re-ingesting for its queue to stop grouping reports that share
  nothing but unreadable logs; re-ingest rewrites the column properly.
- **A duplicate marking requires complete evidence on the duplicate's side**
  (`uru_doctor.worklist`). An identical blamed subgraph can survive in logs
  that stop mid-run, and a marking proposed from partial evidence is an
  assertion the logs cannot back -- the cluster lead stays visible through
  `uru-doctor related`, it is merely no longer offered as mechanical work.
  Eleven rows of the audited corpus (LP#2174350 and kin) were being proposed
  as "safe to act on" on truncated logs.
- **A cluster of non-diagnoses cannot report a duplicate conflict**
  (`uru_doctor.worklist`). A conflict row claims "the logs put it under X";
  when the cluster was built on the absence of a finding, the logs put it
  nowhere, and Launchpad's link stands uncontradicted.
- **Launchpad's master inside the tool's own cluster is agreement, not
  conflict** (`uru_doctor.worklist`). The conflict gate already reconciled
  masters joined through Launchpad's own duplicate chains; it now also
  reconciles a master that is itself a member of the cluster this tool
  computed -- LP#2173794's shape, where Launchpad files the bug under
  LP#2173791 while the tool files LP#2173791 under the same LP#2169177
  cluster. Only the choice of representative differs, and the tool's view of
  the group is carried by that member's own row instead.
- **The no-rule title no longer claims an absence** (`uru_doctor.title`). The
  fallback title for a run no rule matched read "no failure recorded in the
  attached logs", which is a falsehood when a log *records* a failure no rule
  could name: LP#2170729's `main.log` ends with `Dist-upgrade failed:
  'E:Error, pkgProblemResolver::Resolve generó cortes, ...'` and no rule
  fires, because the resolver trace it would need was never attached. The
  title now claims an inability -- "no cause could be named from the attached
  logs" -- which is true in every case a rule can fail to match.
- **A recorded duplicate link counts even when the cached flag does not**
  (`uru_doctor.worklist`). "Already a duplicate" was decided by the
  ``is_duplicate`` cache alone, and the passes that write ``bug_state`` in a
  live corpus do not maintain that cache equally -- LP#2173794 and
  LP#2172021 arrived with a master link recorded and the flag never written,
  and LP#2173794 was then proposed for marking against a second master of the
  very cluster Launchpad's link already pointed into. The link is the fact;
  the flag is a cache.
- **The freshness line reports the age of the proposals, not of the newest
  check** (CLI). `queue` and `todo` introduced a worklist as "Launchpad state
  as of 0h ago" while its oldest actionable row had been checked six days
  earlier. `Worklist` carries `oldest_actionable_check` -- the oldest check
  behind a row still waiting on a decision -- the terminal and JSON views
  both report it, and the machine digest gained the field alongside
  `newest_check` and `oldest_check`.

## [0.2.0] - 2026-10-05

The library/frontend split. For anyone using `uru-doctor` as a command-line
tool nothing visible changes; for anyone importing it, the import paths below
are the whole story.

### Changed

- **The project is now two distributions.** `uru-doctor` is the library --
  log parsing, diagnosis, dedup, titles, reports, the record store -- and its
  only runtime dependency is `pydantic`. The commands and the read-only
  Launchpad client moved to a new `uru-doctor-cli` distribution, which
  provides the `uru-doctor` command as before and depends on
  `uru-doctor>=0.2,<0.3`. A test (`tests/test_layering.py`) fails any import
  of `typer`, `rich`, `httpx` or the CLI package from the library.
- `uru_doctor.cli` moved to `uru_doctor_cli.cli`.
- `uru_doctor.lp.read` moved to `uru_doctor_cli.lp`.
- `uru_doctor.config` now holds only the sections the library reads
  (`ingest`, `apt`, `rules`, `dedup`, `title`, `report`). `PathsConfig`,
  `LaunchpadConfig` and `QueueConfig` moved to `uru_doctor_cli.config`, whose
  `CliConfig` subclasses the library's `Config`. `load_config` gained a
  `model` parameter so frontends validate against their own tree.
- The Launchpad user-agent now tracks the CLI package version instead of a
  hardcoded string.
- Stored records stamp the *library* version as `tool_version`. Records
  written by 0.1.0 will report policy drift on first read after the upgrade
  and are re-ingested, exactly as the drift mechanism is designed to do.

### Added

- A curated public API in `uru_doctor/__init__.py` (`ingest_directory`,
  `ingest_attachments`, `diagnose`, `propose_title`, `build_signature`,
  `Store`, `MemoryBackend`, and friends). These names are the supported
  surface; anything reachable only through a submodule may move.
- `uru_doctor.memory.MemoryBackend`: an in-memory interning backend, so a
  one-shot diagnosis needs no SQLite database. It deliberately reports no
  document frequency, which degrades dedup scoring to the plain Jaccard
  ratio; use `uru_doctor.Store` for a corpus.
- This changelog, and tests that pin the version agreement between
  `pyproject.toml`, each package's `__version__`, and the newest entry here.

### Removed

- `uru_doctor.diagnose.signature_for`, a placeholder that returned an empty
  `Signature`. The real implementation is `uru_doctor.dedup.build_signature`.

## [0.1.0]

Pre-split development: one distribution containing the analysis code, the
commands and the Launchpad client.

[Unreleased]: https://github.com/BAMF0/uru-doctor/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/BAMF0/uru-doctor/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/BAMF0/uru-doctor/releases/tag/v0.2.0
