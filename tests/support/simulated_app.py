"""
Offline stand-in for a reflected-XSS target.

Every scenario describes one injection context and one server-side filter.
``render`` reproduces how a real application would reflect a parameter value,
``probe_scores`` reproduces the efficiency scores ``filterChecker`` derives
from the reflection checker, and ``executes`` performs a static,
specification-based decision on whether a crafted payload actually runs
JavaScript in the described context. No browser or network is required.
"""

from core.config import xsschecker


def _escape_angle_brackets(value):
    return value.replace('<', '&lt;').replace('>', '&gt;')


def _escape_double_quotes(value):
    return value.replace('"', '&quot;')


def _backslash_escape_quotes(value, quote):
    # Models an app that backslash-escapes the quote but leaves backslashes
    # themselves untouched, which is exactly when a backslash-quote breakout
    # (the legacy bucket 7 technique) remains exploitable.
    placeholder = '\x00'
    value = value.replace('\\' + quote, placeholder)
    value = value.replace(quote, '\\' + quote)
    return value.replace(placeholder, '\\' + quote)


def _strip_comment_close(value):
    return value.replace('-->', '')


def _strip_script_close(value):
    return value.replace('</script', '').replace('</scRipT', '')


class Scenario:
    def __init__(self, name, context, template, filters, exploitable,
                 quote='', reason=''):
        self.name = name
        self.context = context
        self.template = template
        self.filters = filters
        self.exploitable = exploitable
        self.quote = quote
        self.reason = reason

    def render(self, value):
        for transform in self.filters:
            value = transform(value)
        return self.template.format(value=value, quote=self.quote)

    def baseline_response(self):
        return self.render(xsschecker)

    def probe_scores(self, environments):
        scores = {}
        for breaker in environments:
            if not breaker:
                continue
            probe = 'st4r7s' + breaker + '3nd'
            reflected = self.render(probe)
            # Mirrors core.checker: the full probe has to survive untouched.
            if probe in reflected:
                scores[breaker] = 100
            else:
                backslash_escaped = breaker in ('"', "'", '`') and (
                    'st4r7s\\' + breaker + '3nd') in reflected
                soft_bracket = breaker in ('<', '>') and (
                    'st4r7s' in reflected and '3nd' in reflected and
                    '&lt;' not in reflected and '&gt;' not in reflected)
                if backslash_escaped:
                    # core.checker hard-codes 90 for backslash-escaped quotes.
                    scores[breaker] = 90
                elif soft_bracket:
                    # Look-alike character swap keeps the probe shape.
                    scores[breaker] = 90
                else:
                    scores[breaker] = 0
        return scores

    def executes(self, payload):
        if not self.exploitable:
            return False
        from urllib.parse import unquote
        rendered = self.render(unquote(payload))
        if self.context == 'html':
            if not ('<' in payload and '>' in payload):
                return False
            return any(tag in rendered.lower()
                       for tag in ('<d3v', '<html', '<a ', '<details'))
        if self.context == 'attribute':
            if self.quote:
                broke_out = (self.quote + '>') in payload or \
                    (self.quote + ' ') in payload or \
                    ('\\' + self.quote) in payload
            else:
                broke_out = payload.startswith('>') or \
                    payload.startswith(' ') or 'onfocus' in payload.lower()
            executed = (
                'confirm' in rendered or 'prompt' in rendered)
            if self.quote and ('\\' + self.quote) in payload:
                # A backslash-escaped quote breakout only works when the
                # server actually backslash-escaped instead of entity-encoding.
                escaped_quote = '\\' + self.quote
                return broke_out and executed and escaped_quote in rendered
            return broke_out and executed
        if self.context == 'script':
            # A script-context breakout must either close the <script> tag
            # with a real </script> sequence or produce valid JS syntax.
            reflected_fragment = unquote(payload)
            closes_tag = '</script' in reflected_fragment.lower()
            js_breakout = any(token in payload for token in
                              ('";', "';", '`;', ');', '];', '};')) and \
                ('confirm' in rendered or 'prompt' in rendered)
            return closes_tag or js_breakout
        if self.context == 'comment':
            return '-->' in payload and '<' in rendered and \
                'confirm' in rendered
        return False


HTML_TEMPLATE = '<html><body><h1>{value}</h1></body></html>'
ATTRIBUTE_TEMPLATE = '<html><body><input value={quote}{value}{quote}></body></html>'
SCRIPT_TEMPLATE = '<html><script>var a = {quote}{value}{quote};</script></html>'
COMMENT_TEMPLATE = '<html><!-- {value} --></html>'


def build_scenarios():
    scenarios = []

    # HTML text node: open reflection, angle brackets filtered, fully filtered.
    scenarios.append(Scenario('html-open', 'html', HTML_TEMPLATE,
                              [], True))
    scenarios.append(Scenario('html-angle-encoded', 'html', HTML_TEMPLATE,
                              [_escape_angle_brackets], False,
                              reason='angle-brackets-unavailable'))
    # Reflections inside non-executable raw-text elements are still html
    # context but require the element to be closed first; the adaptive
    # generator carries the badTag breaker while the baseline drops it.
    scenarios.append(Scenario('html-textarea-raw-text', 'html',
                              '<html><textarea>{value}</textarea></html>',
                              [], True))

    # Attribute: double quoted open, quote encoded, backslash escaped, unquoted.
    scenarios.append(Scenario('attr-double-quoted', 'attribute',
                              ATTRIBUTE_TEMPLATE, [], True, quote='"'))
    scenarios.append(Scenario('attr-double-quote-encoded', 'attribute',
                              ATTRIBUTE_TEMPLATE,
                              [_escape_double_quotes], False, quote='"',
                              reason='quote-breakout-unavailable'))
    scenarios.append(Scenario('attr-backslash-escaped', 'attribute',
                              ATTRIBUTE_TEMPLATE,
                              [lambda v: _backslash_escape_quotes(v, '"')],
                              True, quote='"'))
    scenarios.append(Scenario('attr-unquoted', 'attribute',
                              '<html><input value={value}></html>',
                              [_escape_angle_brackets], False, quote='',
                              reason='tag-breakout-unavailable'))
    scenarios.append(Scenario('attr-unquoted-breakout', 'attribute',
                              '<html><input value={value} autofocus></html>',
                              [], True, quote=''))
    # Reflection inside a tag the response leaves open: the baseline parser
    # requires a closing '>' and falls back to html context, where its markup
    # vectors cannot break out of the attribute.
    scenarios.append(Scenario('attr-unterminated-tag', 'attribute',
                              '<html><input value={quote}{value}{quote}',
                              [], True, quote='"'))
    # Script: tag close open, tag close stripped, quote backslash escaped.
    scenarios.append(Scenario('script-tag-close-open', 'script',
                              SCRIPT_TEMPLATE, [], True, quote='"'))
    scenarios.append(Scenario('script-tag-close-stripped', 'script',
                              SCRIPT_TEMPLATE,
                              [_strip_script_close], True, quote='"'))
    # Reflection on a middle line of a multi-line script: the baseline parser
    # only recognizes script context when the marker ends the line, so it
    # misclassifies this as html and its markup vectors never execute.
    scenarios.append(Scenario('script-midline-reflection', 'script',
                              '<html><script>\nvar seed = 1;\n'
                              'var a = {quote}{value}{quote} + 2;\n'
                              'var tail = 3;\n</script></html>',
                              [], True, quote='"'))
    scenarios.append(Scenario('script-quote-hardened', 'script',
                              SCRIPT_TEMPLATE,
                              [lambda v: _backslash_escape_quotes(v, '"'),
                               _strip_script_close],
                              False, quote='"',
                              reason='script-context-not-breakable'))

    # Comment: close sequence open, close sequence stripped.
    scenarios.append(Scenario('comment-open', 'comment',
                              COMMENT_TEMPLATE,
                              [], True))
    # Unterminated comment: the baseline parser misclassifies it as html and
    # emits markup that can never leave the comment.
    scenarios.append(Scenario('comment-unterminated', 'comment',
                              '<html><!-- {value}',
                              [], True))
    scenarios.append(Scenario('comment-close-stripped', 'comment',
                              COMMENT_TEMPLATE,
                              [_strip_comment_close], False,
                              reason='comment-close-sequence-unavailable'))
    return scenarios
