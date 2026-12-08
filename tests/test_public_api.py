# SPDX-License-Identifier: GPL-2.0-or-later
"""The supported surface: what ``uru_doctor/__init__.py`` re-exports.

The package docstring promises that the names re-exported at the top level are
the supported surface, and that anything reachable only through a submodule is
internal and may move. A name crossing that line is a release decision, so the
worklist/queue names added in 0.3.0 are pinned here: importable from the
package, the very objects the submodules define, and declared in ``__all__``
-- not merely present as a side effect of an import.
"""

from __future__ import annotations

import uru_doctor
from uru_doctor import (
    BUCKET_HELP,
    Bucket,
    BugState,
    Item,
    TriageRow,
    Worklist,
    classify,
    importance_rank,
    store,
    worklist,
)


class TestWorklistSurface:
    """Building the triage queue must not require importing a submodule."""

    def test_the_queue_names_are_reexported(self) -> None:
        assert classify is worklist.classify
        assert importance_rank is worklist.importance_rank
        assert BUCKET_HELP is worklist.BUCKET_HELP
        assert Bucket is worklist.Bucket
        assert Item is worklist.Item
        assert Worklist is worklist.Worklist

    def test_the_row_types_are_reexported(self) -> None:
        """``classify`` consumes rows a caller cannot construct otherwise.

        ``TriageRow`` is what ``Store.triage_rows`` projects, and every
        classification rule reads its ``state`` -- a ``BugState`` -- so a
        consumer who types or builds a row for a test of their own needs both
        names. Reaching into ``uru_doctor.store`` for them would be importing
        a module the library does not promise to keep.
        """
        assert TriageRow is store.TriageRow
        assert BugState is store.BugState

    def test_the_new_names_are_declared_public(self) -> None:
        added = {
            "BUCKET_HELP",
            "Bucket",
            "BugState",
            "Item",
            "TriageRow",
            "Worklist",
            "classify",
            "importance_rank",
        }
        assert added <= set(uru_doctor.__all__), (
            f"re-exported but not in __all__: {sorted(added - set(uru_doctor.__all__))}"
        )


class TestDunderAll:
    def test_every_name_in_all_is_importable(self) -> None:
        """A name listed but never imported surfaces only under ``import *``.

        ``__all__`` is hand-maintained and alphabetically sorted, so an entry
        that drifts from the imports above it is an easy silent mistake.
        """
        missing = [name for name in uru_doctor.__all__ if not hasattr(uru_doctor, name)]
        assert not missing, f"__all__ names nothing the package exports: {missing}"
