import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                'support'))

from core.config import fallbackProbes
from core.contextAdapter import (
    FULL, PARTIAL, FALLBACK, UNKNOWN, adapt_payloads)


def occurrence(context, score, details=None):
    return {
        0: {
            'position': 0,
            'context': context,
            'details': details or {},
            'score': score,
        }
    }


class HtmlAdaptationTest(unittest.TestCase):
    def test_full_markup_adaptation(self):
        vectors, metadata = adapt_payloads(
            occurrence('html', {'<': 100, '>': 100}), '<div>v3dm0s</div>')
        self.assertEqual(metadata[0]['status'], FULL)
        self.assertTrue(vectors[10])
        self.assertTrue(any('<' in payload for payload in vectors[10]))

    def test_degrades_when_angle_brackets_encoded(self):
        vectors, metadata = adapt_payloads(
            occurrence('html', {'<': 0, '>': 0}), '<div>v3dm0s</div>')
        self.assertEqual(metadata[0]['status'], FALLBACK)
        self.assertFalse(any(vectors[level] for level in (4, 5, 6, 7, 8, 9, 10, 11)))
        self.assertEqual(set(vectors[3]), set(fallbackProbes))
        self.assertNotIn('<', ''.join(vectors[3]))


class AttributeAdaptationTest(unittest.TestCase):
    def test_quoted_attribute_full_breakout(self):
        entry = occurrence('attribute', {'"': 100, '>': 100},
                           {'type': 'value', 'quote': '"', 'name': 'value',
                            'value': 'v3dm0s', 'tag': 'input'})
        vectors, metadata = adapt_payloads(entry, '<input value="v3dm0s">')
        self.assertEqual(metadata[0]['status'], FULL)
        self.assertTrue(vectors[9])
        self.assertTrue(all('"' in payload for payload in vectors[9]))

    def test_backslash_escaped_quote_partial_adaptation(self):
        entry = occurrence('attribute', {'"': 90, '>': 100},
                           {'type': 'value', 'quote': '"', 'name': 'value',
                            'value': 'v3dm0s', 'tag': 'input'})
        vectors, metadata = adapt_payloads(entry, '<input value="v3dm0s">')
        self.assertEqual(metadata[0]['status'], PARTIAL)
        self.assertTrue(vectors[7])
        self.assertTrue(all(payload.startswith('\\"') for payload in vectors[7]))

    def test_unquoted_attribute_adaptation(self):
        entry = occurrence('attribute', {'>': 100},
                           {'type': 'value', 'quote': '', 'name': 'value',
                            'value': 'v3dm0s', 'tag': 'input'})
        vectors, metadata = adapt_payloads(entry, '<input value=v3dm0s>')
        self.assertEqual(metadata[0]['status'], FULL)
        self.assertTrue(any(p.startswith('>') for p in vectors[9]))

    def test_quote_encoded_forces_fallback(self):
        entry = occurrence('attribute', {'"': 0, '>': 100},
                           {'type': 'value', 'quote': '"', 'name': 'value',
                            'value': 'v3dm0s', 'tag': 'input'})
        vectors, metadata = adapt_payloads(entry, '<input value="v3dm0s">')
        self.assertEqual(metadata[0]['status'], FALLBACK)
        self.assertEqual(set(vectors[3]), set(fallbackProbes))


class ScriptAdaptationTest(unittest.TestCase):
    def test_script_tag_breakout(self):
        entry = occurrence('script',
                           {'</scRipT/>': 100, '>': 100, '"': 100},
                           {'quote': '"'})
        vectors, metadata = adapt_payloads(
            entry, '<script>var a="v3dm0s";</script>')
        self.assertEqual(metadata[0]['status'], FULL)
        self.assertTrue(vectors[10])

    def test_script_degrades_when_nothing_breaks(self):
        entry = occurrence('script',
                           {'</scRipT/>': 0, '>': 0, '"': 0},
                           {'quote': '"'})
        vectors, metadata = adapt_payloads(
            entry, '<script>var a="v3dm0s";</script>')
        self.assertEqual(metadata[0]['status'], FALLBACK)
        self.assertEqual(set(vectors[3]), set(fallbackProbes))


class CommentAdaptationTest(unittest.TestCase):
    def test_comment_close_and_markup(self):
        entry = occurrence('comment', {'-->': 100, '<': 100, '>': 100})
        vectors, metadata = adapt_payloads(entry, '<!-- v3dm0s -->')
        self.assertEqual(metadata[0]['status'], FULL)
        self.assertTrue(all(p.startswith('-->') for p in vectors[10]))

    def test_comment_close_stripped_forces_fallback(self):
        entry = occurrence('comment', {'-->': 0, '<': 100, '>': 100})
        vectors, metadata = adapt_payloads(entry, '<!-- v3dm0s -->')
        self.assertEqual(metadata[0]['status'], FALLBACK)
        self.assertEqual(set(vectors[3]), set(fallbackProbes))


class UnknownContextTest(unittest.TestCase):
    def test_unknown_context_only_emits_fallback_and_is_labelled(self):
        entry = occurrence('unknown', {}, {'reason': 'malformed-markup'})
        vectors, metadata = adapt_payloads(entry, 'v3dm0s')
        self.assertEqual(metadata[0]['status'], UNKNOWN)
        self.assertFalse(metadata[0]['determined'])
        self.assertEqual(metadata[0]['strategy'], 'malformed-markup')
        self.assertEqual(set(vectors[3]), set(fallbackProbes))
        self.assertFalse(any(vectors[level] for level in (4, 5, 6, 7, 8, 9, 10, 11)))


class OutputCompatibilityTest(unittest.TestCase):
    def test_legacy_bucket_shape_is_preserved(self):
        entry = occurrence('html', {'<': 100, '>': 100})
        vectors, _metadata = adapt_payloads(entry, '<div>v3dm0s</div>')
        self.assertEqual(sorted(vectors), list(range(1, 12)))
        for payloads in vectors.values():
            self.assertIsInstance(payloads, set)

    def test_generator_wrapper_matches_legacy_contract(self):
        import random
        random.seed(1337)
        from core.generator import generator, generator_with_metadata
        entry = occurrence('html', {'<': 100, '>': 100})
        legacy = generator(entry, '<div>v3dm0s</div>')
        random.seed(1337)
        new_vectors, metadata = generator_with_metadata(
            entry, '<div>v3dm0s</div>')
        self.assertEqual(legacy, new_vectors)
        self.assertEqual(sorted(legacy), list(range(1, 12)))
        self.assertIn(0, metadata)


if __name__ == '__main__':
    unittest.main()
