# Contributing

* `python -m pytest -q` must be green before every PR.
* Honesty contract: a checker's claimed detection capability must match
  what its code actually executes. Capability statements live in
  `misra_guard/capabilities.py` and `bugfinder_guard/capabilities.py` and
  are runtime-derived.
* Do not commit third-party copyrighted rule texts (MISRA/AUTOSAR/CERT
  official wording) or vendor-derived datasets.
