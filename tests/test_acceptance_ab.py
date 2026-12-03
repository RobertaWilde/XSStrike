import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                'support'))

from tests.support.evaluation import run_evaluation, summarize
from tests.support.simulated_app import build_scenarios


class AcceptanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scenarios = build_scenarios()
        cls.baseline = summarize(run_evaluation(False, scenarios))
        cls.adaptive = summarize(run_evaluation(True, scenarios))
        cls.adaptive_results = run_evaluation(True, scenarios)

    def test_hit_rate_improves_in_three_contexts(self):
        improved = []
        for context in ('html', 'attribute', 'script', 'comment'):
            before = self.baseline['by_context'][context]['hits']
            after = self.adaptive['by_context'][context]['hits']
            if after > before:
                improved.append((context, before, after))
        self.assertGreaterEqual(
            len(improved), 3,
            'expected measurable improvement in >= 3 contexts, got %r'
            % (improved,))

    def test_hit_rate_numbers_are_reported(self):
        for context in ('html', 'attribute', 'comment'):
            before = self.baseline['by_context'][context]
            after = self.adaptive['by_context'][context]
            self.assertGreaterEqual(after['hits'], before['hits'])
        self.assertGreater(self.adaptive['hits'], self.baseline['hits'])

    def test_false_positives_do_not_increase(self):
        self.assertEqual(self.adaptive['false_positives'], 0)
        self.assertLessEqual(
            self.adaptive['false_positives'],
            self.baseline['false_positives'])

    def test_fallback_probes_are_inert_on_non_exploitable_pages(self):
        for result in self.adaptive_results:
            if result['scenario'].exploitable:
                continue
            for payload in result['fallback_reflected']:
                self.assertFalse(
                    result['scenario'].executes(payload),
                    'fallback payload %r must not execute on %s'
                    % (payload, result['scenario'].name))

    def test_undetermined_contexts_are_always_labelled(self):
        from core.config import xsschecker
        from core.htmlParser import htmlParser

        class Response:
            def __init__(self, text):
                self.text = text

        for body in ('< %s' % xsschecker,
                     '<div < %s' % xsschecker):
            database = htmlParser(Response(body), None)
            for entry in database.values():
                self.assertIn(entry['context'],
                              ('html', 'attribute', 'script', 'comment',
                               'unknown'))
                if entry['context'] == 'unknown':
                    self.assertIn('reason', entry['details'])

    def test_every_fallback_is_recorded_in_metadata(self):
        for result in self.adaptive_results:
            for metadata in result['metadata'].values():
                if metadata['status'] == 'fallback':
                    self.assertIn(metadata['bucket'], (3,))
                    self.assertFalse(metadata['status'] == 'full')


if __name__ == '__main__':
    unittest.main()
