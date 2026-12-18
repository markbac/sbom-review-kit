"""
sbom_tools.yaml_roundtrip - load components.yaml as plain JSON-able data, and write
edits back to it without losing comments, key order or quoting.

Used by sbom_tools.ui. The browser edits a plain JSON copy of the document;
on save, merge_into() walks the original ruamel.yaml document and changes
only the values that differ, so everything the user didn't touch - the
comment banners, blank lines, quoting style - is left as it was.
"""

import datetime as dt
import hashlib
import io
import re
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.scalarstring import (
    DoubleQuotedScalarString,
    FoldedScalarString,
    LiteralScalarString,
    SingleQuotedScalarString,
)

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Strings that YAML would read back as something other than a string
# (a number, bool, null or date) if written plain - these get quoted.
NEEDS_QUOTES_RE = re.compile(
    r"^(?:[-+]?[\d._]+(?:[eE][-+]?\d+)?|0x[\da-fA-F]+|true|false|yes|no|on|off"
    r"|null|~|)$",
    re.IGNORECASE,
)


def make_yaml() -> YAML:
    """A round-trip YAML instance set up to match components.yaml's style."""
    y = YAML()
    y.preserve_quotes = True
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 4096          # don't re-wrap long lines
    return y


def file_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def load(path: Path):
    """Returns (ruamel_document, text) for path."""
    text = path.read_text(encoding="utf-8")
    return make_yaml().load(text), text


def dump(doc) -> str:
    buf = io.StringIO()
    make_yaml().dump(doc, buf)
    return buf.getvalue()


def to_plain(node):
    """ruamel document -> plain dict/list/str/number, dates as YYYY-MM-DD."""
    if isinstance(node, dict):
        return {str(k): to_plain(v) for k, v in node.items()}
    if isinstance(node, list):
        return [to_plain(v) for v in node]
    if isinstance(node, dt.datetime):
        return node.isoformat()
    if isinstance(node, dt.date):
        return node.isoformat()
    if isinstance(node, str):
        return str(node)
    return node


def _new_scalar(value, old=None):
    """Plain JSON scalar -> value to store, keeping the old quoting style."""
    if not isinstance(value, str):
        return value
    if ISO_DATE_RE.match(value):
        try:
            return dt.date.fromisoformat(value)
        except ValueError:
            pass
    for style in (DoubleQuotedScalarString, SingleQuotedScalarString,
                  FoldedScalarString, LiteralScalarString):
        if isinstance(old, style):
            if style is FoldedScalarString and not value.endswith("\n"):
                value += "\n"
            return style(value)
    if "\n" in value.rstrip("\n"):
        return LiteralScalarString(value if value.endswith("\n") else value + "\n")
    if NEEDS_QUOTES_RE.match(value) or value != value.strip():
        return DoubleQuotedScalarString(value)
    return value


def _new_node(value):
    """Plain JSON value -> ruamel node, for values that didn't exist before."""
    if isinstance(value, dict):
        m = CommentedMap()
        for k, v in value.items():
            m[k] = _new_node(v)
        return m
    if isinstance(value, list):
        return CommentedSeq(_new_node(v) for v in value)
    return _new_scalar(value)


def _last_slot(node):
    """(container, key_or_index, comment_position) of the deepest last
    scalar under node - where ruamel keeps the comment lines that follow
    a block, such as the banner above the next component."""
    while True:
        if isinstance(node, CommentedMap) and len(node):
            key = list(node.keys())[-1]
            if isinstance(node[key], (CommentedMap, CommentedSeq)) and len(node[key]):
                node = node[key]
                continue
            return node, key, 2
        if isinstance(node, CommentedSeq) and len(node):
            index = len(node) - 1
            if isinstance(node[index], (CommentedMap, CommentedSeq)) and len(node[index]):
                node = node[index]
                continue
            return node, index, 0
        return None


def _pop_trailing(node):
    slot = _last_slot(node)
    if not slot:
        return None
    container, key, pos = slot
    entry = container.ca.items.get(key)
    if not entry or len(entry) <= pos or entry[pos] is None:
        return None
    token, entry[pos] = entry[pos], None
    return token


def _put_trailing(node, token):
    slot = _last_slot(node) if token is not None else None
    if not slot:
        return
    container, key, pos = slot
    entry = container.ca.items.setdefault(key, [None, None, None, None])
    while len(entry) <= pos:
        entry.append(None)
    entry[pos] = token


def merge_into(old, new):
    """Return old updated in place to equal new, keeping comments/style.

    Values that are unchanged are left as the same objects, so their
    comments and formatting survive. Containers are updated key by key
    (maps) or index by index (lists). Comment lines that trail a block
    (e.g. the banner introducing the next component) stay at the end of
    the block even when keys or items are added or removed at its end.
    """
    if isinstance(old, (CommentedMap, CommentedSeq)) and isinstance(new, (dict, list)) \
            and isinstance(old, dict) == isinstance(new, dict):
        token = _pop_trailing(old)
        result = _merge_container(old, new)
        _put_trailing(result, token)
        return result
    return _merge_container(old, new)


def _merge_container(old, new):
    if isinstance(old, dict) and isinstance(new, dict):
        for key in [k for k in old if str(k) not in new]:
            del old[key]
        for key, value in new.items():
            if key in old:
                merged = merge_into(old[key], value)
                if merged is not old[key]:
                    old[key] = merged
            else:
                old[key] = _new_node(value)
        return old
    if isinstance(old, list) and isinstance(new, list):
        for i, value in enumerate(new):
            if i < len(old):
                merged = merge_into(old[i], value)
                if merged is not old[i]:
                    old[i] = merged
            else:
                old.append(_new_node(value))
        del old[len(new):]
        return old
    if to_plain(old) == new:
        return old
    if isinstance(new, (dict, list)):
        return _new_node(new)
    return _new_scalar(new, old)
