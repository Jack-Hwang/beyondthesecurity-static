# Changelog

## 0.1.1 (2026-12-06)

* Unified pipeline (`verifier.bugfinder_scan`): the `bugfinder_guard`
  domain scanners (crypto / cpp / control / resource / concurrency-quality)
  now run as named layer 4 (`bugfinder_domains`) -- the previously
  unwired package reaches its API entry point.
* `prover_guard.front.parse_c`: simple value typedefs (`typedef unsigned
  char u8;`) are collected and recognized as int/float kinds across
  function returns, params and locals; pointer/struct/array/function-
  pointer typedefs stay unsupported (honest skip).
* Return statements NIV-check returned locals (classic uninit-read case).
* +12 tests (308 passed / 248 honest optional-data skips / 0 failed).

## 0.1.0 (2026-12-06)

* Initial public extraction of the static-analysis families from the
  Beyond the Security platform: `misra_guard`, `prover_guard`,
  `bugfinder_guard`, and the unified `verifier.bugfinder_scan` pipeline.
* cppcheck integration ships as a community-engine subprocess bridge.
* Optional copyrighted rule catalogs (MISRA/AUTOSAR official texts) and
  vendor-derived datasets are intentionally NOT redistributed; the affected
  lanes degrade honestly when they are absent.
