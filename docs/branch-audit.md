# Safe sprint branch audit (dry run only)

The owner asked to prepare branch pruning, not to delete any branches. This
helper audits the exact current heads on the official public repository:

    python scripts/audit_sprint_branches.py
    python scripts/audit_sprint_branches.py --json-out sprint-audit.json

The script lists all remote heads for the count, but only fetches main and
explicitly named sprint/* refs into a new temporary bare Git directory;
nothing in the current checkout or remote is modified. The full fetched
commit graph is used to check exact ancestry and unique commits. If a
branch or main changes during the audit, or ancestry cannot be established,
the affected branch is retained. Main, release, production and all other
non-sprint heads are outside scope. A sprint branch whose tip is an ancestor
of current main with zero unique commits is only eligible for manual review;
this is not proof that the branch is stale or unprotected.

For a follow-up review, copy the report's eligible_review_template into a new
reviewed.json, manually remove any branch you do not expressly approve, and
check each candidate's protection/status on GitHub. Then validate the explicit
list against a fresh live audit:

    python scripts/audit_sprint_branches.py --review-list reviewed.json --confirm-reviewed REVIEWED-MERGED-SPRINT-BRANCHES

The review file binds each exact branch name and tip to the exact main digest.
Any missing, duplicate, moved, unmerged or out-of-scope branch is rejected.
**No command in this script deletes a branch, even in reviewed-list mode.**
It never calls git push or uses wildcard deletion/force options. A separate
human-approved operation, explicitly rechecking the live tip and protection,
would be required to delete a reviewed branch. This avoids ever removing
unmerged unique commits based on an old report. No automatic pruning.

## Observed audit on 2026-12-25

Official remote main was stable at cddbcc3c785f288e08e30a9f7c3a9ac036e31ee3.
There were 75 remote branch heads: nine in the sprint namespace, 66 outside
scope. Every sprint branch had commits not reachable from main:

| Exact branch | Ancestor of main? | Unique commits |
|---|---:|---:|
| sprint/bytesort-candidate | No | 1 |
| sprint/cobs-roundtrip | No | 1 |
| sprint/csvstat-candidate | No | 1 |
| sprint/libc-string-probe | No | 1 |
| sprint/minilibc-owned | No | 2 |
| sprint/qoi-roundtrip | No | 1 |
| sprint/simd-pand-por | No | 1 |
| sprint/simd-xorps | No | 1 |
| sprint/stack-alignment-exact | No | 1 |

**Eligible for pruning: zero.** These branches may hold useful evidence or
unique work even if their changes were integrated by other means. No branch
was deleted. This is a dated remote snapshot, not an authorization.
