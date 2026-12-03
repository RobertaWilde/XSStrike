import re

from core.config import xsschecker
from core.utils import isBadContext


def _attribute_details(match, reflection_index):
    """Extract tag/type/quote/name/value details for a tag-context reflection."""
    tag_match = re.match(r'<\s*([^\s/>]+)', match)
    tag = tag_match.group(1) if tag_match else ''
    details = {'tag': tag, 'type': '', 'quote': '', 'value': '', 'name': ''}
    for attr in re.finditer(
            r'([^\s=<>]+)(?:\s*=\s*("[^"]*"|\'[^\']*\'|`[^`]*`|[^\s>]*))?',
            match):
        if attr.start(1) <= reflection_index < attr.end():
            details['name'] = attr.group(1)
            raw_value = attr.group(2)
            if raw_value is None:
                details['type'] = 'flag'
                return details
            if reflection_index < attr.start(1) + len(attr.group(1)):
                details['type'] = 'name'
                return details
            details['type'] = 'value'
            if raw_value and raw_value[0] in ('"', "'", '`'):
                details['quote'] = raw_value[0]
                details['value'] = raw_value[1:-1] if len(raw_value) > 1 else ''
            else:
                details['value'] = raw_value
            return details
    details['type'] = 'name'
    return details


def htmlParser(response, encoding):
    raw_response = response
    response = response.text
    if encoding:
        response = response.replace(encoding(xsschecker), xsschecker)

    reflections = response.count(xsschecker)
    position_and_context = {}
    environment_details = {}

    # 1. Reflections inside <script> blocks are script context regardless of
    #    whether the marker sits at the end of a line.
    for block in re.finditer(r'(?is)<script[^>]*>(.*?)</script>', response):
        for marker in re.finditer(re.escape(xsschecker), block.group(1)):
            position = block.start(1) + marker.start()
            snippet = block.group(1)[:marker.start()]
            quote = ''
            for index, char in enumerate(snippet):
                if char in ('/', "'", '`', '"') and not _escaped(index, snippet):
                    quote = char
                elif char in (')', ']', '}') and not _escaped(index, snippet):
                    break
            position_and_context[position] = 'script'
            environment_details[position] = {'quote': quote}

    # 2. Reflections inside comments, including unterminated comments which the
    #    legacy parser silently misclassified as html/attribute context.
    for comment in re.finditer(r'<!--([\s\S]*?)(?:-->|$)', response):
        for marker in re.finditer(re.escape(xsschecker), comment.group(1)):
            position = comment.start(1) + marker.start()
            if position in position_and_context:
                continue
            closed = comment.group(0).endswith('-->')
            position_and_context[position] = 'comment'
            environment_details[position] = {'closed': closed}

    # 3. Reflections inside a tag (attribute name, value or bare flag). The
    #    tag may be unterminated (end of response); a fully parseable
    #    attribute is still attribute context, while a bare marker in the tag
    #    cannot be classified and is left for the unknown safety net below.
    for tag_match in re.finditer(r'<[a-zA-Z][^<>]*(?:>|$)', response):
        tag_text = tag_match.group(0)
        for marker in re.finditer(re.escape(xsschecker), tag_text):
            position = tag_match.start() + marker.start()
            if position in position_and_context:
                continue
            details = _attribute_details(tag_text, marker.start())
            if not details['type']:
                position_and_context[position] = 'unknown'
                environment_details[position] = {
                    'reason': 'unparseable-attribute'}
            else:
                position_and_context[position] = 'attribute'
                environment_details[position] = details

    # 4. Everything else is either plain html text or unclassifiable.
    for marker in re.finditer(re.escape(xsschecker), response):
        position = marker.start()
        if position in position_and_context:
            continue
        preceding = response[:position]
        last_close = preceding.rfind('>')
        last_open = preceding.rfind('<')
        if last_open > last_close:
            position_and_context[position] = 'unknown'
            environment_details[position] = {
                'reason': 'unterminated-or-malformed-tag'}
        else:
            position_and_context[position] = 'html'
            environment_details[position] = {}

    database = {}
    for position in sorted(position_and_context):
        database[position] = {
            'position': position,
            'context': position_and_context[position],
            'details': environment_details[position],
        }

    bad_contexts = re.finditer(
        r'(?s)(?i)<(style|template|textarea|title|noembed|noscript)>'
        r'[\s\S]*?(%s)[\s\S]*?</\1>' % re.escape(xsschecker), response)
    non_executable_contexts = []
    for each in bad_contexts:
        non_executable_contexts.append([each.start(), each.end(), each.group(1)])

    if non_executable_contexts:
        for key in database:
            position = database[key]['position']
            bad_tag = isBadContext(position, non_executable_contexts)
            database[key]['details']['badTag'] = bad_tag or ''

    if len(database) < reflections:
        # Safety net: a marker we could not assign must never be assumed html.
        for marker in re.finditer(re.escape(xsschecker), response):
            position = marker.start()
            if position not in database:
                database[position] = {
                    'position': position,
                    'context': 'unknown',
                    'details': {'reason': 'context-classification-failed'},
                }

    return {position: database[position] for position in sorted(database)}


def _escaped(position, string):
    """True when the character at ``position`` is backslash-escaped."""
    usable = string[:position][::-1]
    match = re.search(r'^\\*', usable)
    if not match:
        return False
    return len(match.group()) % 2 == 1
