# Changelog

## 0.1.0 (2026-12-06)

* Initial public extraction of the static-analysis families from the
  Beyond the Security platform: `misra_guard`, `prover_guard`,
  `bugfinder_guard`, and the unified `verifier.bugfinder_scan` pipeline.
* cppcheck integration ships as a community-engine subprocess bridge.
* Optional copyrighted rule catalogs (MISRA/AUTOSAR official texts) and
  vendor-derived datasets are intentionally NOT redistributed; the affected
  lanes degrade honestly when they are absent.
