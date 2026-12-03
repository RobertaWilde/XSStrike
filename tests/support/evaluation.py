"""
Offline evaluation pipeline for context-aware payload adaptation.

Replaces the HTTP layer of a real scan with :mod:`tests.support.simulated_app`
so hit-rate and false-positive numbers are reproducible without a network or
browser. The same pipeline can drive the legacy generator (git baseline) or
the context-adaptive generator, which is what powers the A/B comparison.
"""

import importlib
from urllib.parse import unquote

from core.config import fallbackConfidence
from core.filterChecker import filterChecker
from core.htmlParser import htmlParser


class FakeResponse:
    def __init__(self, text):
        self.text = text
        self.status_code = 200


def _occurrences(scenario):
    response = FakeResponse(scenario.baseline_response())
    return response, htmlParser(response, None)


def _occurrences_with(scenario, parser_module):
    response = FakeResponse(scenario.baseline_response())
    occurrences = parser_module.htmlParser(response, None)
    return response, occurrences


def _score_occurrences(scenario, occurrences):
    environments = {'<', '>'}
    for entry in occurrences.values():
        context = entry['context']
        details = entry['details']
        if context == 'comment':
            environments.add('-->')
        elif context == 'script':
            environments.add(details.get('quote'))
            environments.add('</scRipT/>')
        elif context == 'attribute':
            if details.get('quote'):
                environments.add(details['quote'])
            if details.get('name') == 'srcdoc':
                environments.add('&lt;')
                environments.add('&gt;')
    scores = scenario.probe_scores(environments)
    for entry in occurrences.values():
        entry['score'] = dict(scores)
    return occurrences


def _generator_module(adaptive):
    if adaptive:
        return importlib.import_module('core.generator')
    return importlib.import_module('tests.support.baseline_generator')


def evaluate_scenario(scenario, adaptive=True):
    if adaptive:
        parser_module = importlib.import_module('core.htmlParser')
    else:
        parser_module = importlib.import_module(
            'tests.support.baseline_htmlParser')
    response, occurrences = _occurrences_with(scenario, parser_module)
    occurrences = _score_occurrences(scenario, occurrences)

    module = _generator_module(adaptive)
    if adaptive:
        vectors, metadata = module.generator_with_metadata(
            occurrences, response.text)
    else:
        vectors = module.generator(occurences=occurrences,
                                   response=response.text)
        metadata = {}

    all_payloads = []
    for confidence, payloads in vectors.items():
        for payload in payloads:
            all_payloads.append((confidence, payload))

    confirmed = []
    reflected_fallbacks = []
    for confidence, payload in all_payloads:
        # scan.py unquotes vectors before sending them over POST, so the
        # application sees the decoded form (e.g. %09 -> tab).
        sent_payload = unquote(payload)
        rendered = scenario.render(sent_payload)
        reflected = sent_payload in rendered or payload in rendered
        if confidence <= fallbackConfidence:
            if reflected:
                reflected_fallbacks.append(payload)
            continue
        if reflected and scenario.executes(payload):
            confirmed.append((confidence, payload))

    determined = all(meta.get('determined', True)
                     for meta in metadata.values()) if metadata else True
    undetermined = [position for position, meta in metadata.items()
                    if not meta.get('determined', True)]
    degraded = [meta for meta in metadata.values()
                if meta.get('status') == 'fallback']

    return {
        'scenario': scenario,
        'context': scenario.context,
        'exploitable': scenario.exploitable,
        'hit': bool(confirmed),
        'false_positive': bool(confirmed) and not scenario.exploitable,
        'confirmed': confirmed,
        'fallback_reflected': reflected_fallbacks,
        'determined': determined,
        'undetermined': undetermined,
        'degraded': degraded,
        'metadata': metadata,
        'vector_count': len(all_payloads),
    }


def run_evaluation(adaptive=True, scenarios=None):
    if scenarios is None:
        from tests.support.simulated_app import build_scenarios
        scenarios = build_scenarios()
    return [evaluate_scenario(scenario, adaptive=adaptive)
            for scenario in scenarios]


def summarize(results):
    summary = {
        'total': len(results),
        'hits': sum(1 for result in results if result['hit']),
        'false_positives': sum(
            1 for result in results if result['false_positive']),
        'undetermined': sum(
            1 for result in results if result['undetermined']),
        'degraded': sum(1 for result in results if result['degraded']),
        'by_context': {},
    }
    for result in results:
        bucket = summary['by_context'].setdefault(
            result['context'],
            {'total': 0, 'hits': 0, 'false_positives': 0,
             'exploitable': 0})
        bucket['total'] += 1
        bucket['exploitable'] += int(result['exploitable'])
        bucket['hits'] += int(result['hit'])
        bucket['false_positives'] += int(result['false_positive'])
    return summary
