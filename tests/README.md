# Offline tests for context-aware payload adaptation

These tests run fully offline. The real `fuzzywuzzy` dependency cannot be
installed in an air-gapped environment, so a standard-library shim with the
same `fuzz.partial_ratio` contract lives under `tests/support/fuzzywuzzy`.

Run them with:

```
PYTHONPATH=tests/support python3 -m unittest discover -s tests -v
```

## What is covered

- `test_context_classification.py` - html / attribute / script / comment
  classification, including the parser fixes for mid-line script reflections,
  unterminated comments and malformed markup that must be labelled `unknown`.
- `test_payload_adaptation.py` - per-context full/partial adaptation, the
  inert fallback degradation when breakers are filtered, and preservation of
  the legacy `{1..11: set()}` generator output contract.
- `test_acceptance_ab.py` - quantified A/B comparison against the baseline
  generator and parser captured in `tests/support/baseline_*.py`.

## Acceptance metrics

The A/B harness in `tests/support/evaluation.py` drives both the baseline and
the adaptive pipeline through the same simulated reflected-XSS scenarios in
`tests/support/simulated_app.py` and reports:

- hit rate per injection context (a generated vector that the simulated
  parser would actually execute in that context),
- false positives (vectors reported as executable on non-exploitable pages),
- degraded adaptations and undetermined contexts, which must always be
  labelled rather than silently treated as confirmed vulnerabilities.
