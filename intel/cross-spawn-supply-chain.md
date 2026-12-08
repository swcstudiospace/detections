# Cross-spawn supply-chain class

In December 2026 the estate's audit gate flagged cross-spawn 7.0.x
(GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f — ReDoS / improper input
neutralisation) across the stack's lockfiles. The fix (7.1.2) was a
one-line lockfile change, but the vulnerable range had sat as an
accepted risk while new code kept being written against it.

Detection shape: any stack event that records a dependency version from
a known-vulnerable range fires `stack_vulnerable_dependency_version`.
The rule carries the range as a regex over the recorded version; new
advisories extend the rule (or add siblings) through the ordinary PR
pipeline — intel proposes, the pipeline disposes.
