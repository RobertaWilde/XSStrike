"""
Backward-compatible payload generation entry point.

The legacy ``generator(occurences, response)`` call used to build the
``{confidence: set(payload)}`` mapping on its own. Payload construction now
lives in :mod:`core.contextAdapter`, which adapts every vector to the
injection context (html / attribute / script / comment), degrades to inert
fallback probes when the required breakers are filtered and records the
adaptation metadata per reflection.

This wrapper preserves the original function signature and return shape so
existing callers (``modes/scan.py``, ``modes/crawl.py``) keep working, while
new callers can use :func:`generator_with_metadata` to obtain the metadata.
"""

from core.contextAdapter import adapt_payloads


def generator_with_metadata(occurences, response):
    """Return ``(vectors, metadata)`` for the reflected parameters."""
    return adapt_payloads(occurences, response)


def generator(occurences, response):
    """Legacy entry point; identical return shape to the old generator."""
    vectors, _metadata = adapt_payloads(occurences, response)
    return vectors
