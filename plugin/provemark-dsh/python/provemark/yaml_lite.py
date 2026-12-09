from __future__ import annotations

import copy
import json
import re
from typing import Any


class YamlParseError(ValueError):
    pass


ALIAS_EXPANSION_LIMIT = 100_000


class _Anchors(dict[str, Any]):
    def __init__(self) -> None:
        super().__init__()
        self.sizes: dict[str, int] = {}
        self.expanded_nodes = 0


def _node_count(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + sum(_node_count(key) + _node_count(item) for key, item in value.items())
    if isinstance(value, list):
        return 1 + sum(_node_count(item) for item in value)
    return 1


def _store_anchor(anchors: dict[str, Any], name: str, value: Any) -> None:
    anchors[name] = value
    if isinstance(anchors, _Anchors):
        anchors.sizes[name] = _node_count(value)


def load(text: str, *, strict: bool = False) -> Any:
    lines = _tokenize(text)
    anchors: dict[str, Any] = _Anchors()
    value, index = _parse(lines, 0, 0, anchors)
    if strict and index < len(lines):
        raise YamlParseError(f"unsupported YAML near line {index + 1}")
    if value is None:
        return {}
    return value


def _strip_comment(line: str) -> str:
    quote = ""
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "#" and (index == 0 or line[index - 1] in (" ", "\t")):
            return line[:index]
    return line


def _tokenize(text: str) -> list[tuple[int, str]]:
    tokens: list[tuple[int, str]] = []
    for raw in text.replace("\t", "  ").splitlines():
        line = _strip_comment(raw).rstrip()
        if not line.strip():
            continue
        stripped = line.strip()
        if stripped in ("---", "...") or stripped.startswith("%YAML"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        tokens.append((indent, stripped))
    return tokens


def _split_entry(text: str, *, compact: bool = False) -> tuple[str, str] | None:
    if not text or text.startswith("-"):
        return None
    quote = ""
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == ":" and (compact or index + 1 == len(text) or text[index + 1] == " "):
            key = text[:index].strip().strip("'\"")
            return key, text[index + 1 :].strip()
    return None


def _split_flow(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    quote = ""
    escaped = False
    depth = 0
    pairs = {"[": "]", "{": "}", "(": ")"}
    closing = set(pairs.values())
    for index, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
        elif char in pairs:
            depth += 1
        elif char in closing and depth > 0:
            depth -= 1
        elif char == "," and depth == 0:
            part = text[start:index].strip()
            if part:
                parts.append(part)
            start = index + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _parse(
    lines: list[tuple[int, str]],
    index: int,
    depth: int,
    anchors: dict[str, Any],
) -> tuple[Any, int]:
    if depth > 40:
        raise YamlParseError("YAML nesting exceeds 40 levels")
    if index >= len(lines):
        return None, index
    indent, text = lines[index]
    if text.startswith("-"):
        return _parse_seq(lines, index, indent, depth, anchors)
    return _parse_map(lines, index, indent, depth, anchors)


def _parse_seq(
    lines: list[tuple[int, str]],
    index: int,
    indent: int,
    depth: int,
    anchors: dict[str, Any],
) -> tuple[Any, int]:
    items: list[Any] = []
    while index < len(lines) and lines[index][0] == indent and lines[index][1].startswith("-"):
        rest = lines[index][1][1:].strip()
        index += 1
        if not rest:
            child, index = _parse(lines, index, depth + 1, anchors)
            items.append(child)
            continue
        if (rest.startswith("{") and rest.endswith("}")) or (rest.startswith("[") and rest.endswith("]")):
            items.append(_scalar(rest, anchors))
            continue
        entry = _split_entry(rest)
        if entry is None:
            items.append(_scalar(rest, anchors))
            continue
        key, value = entry
        item: dict[str, Any] = {}
        if value:
            item[key] = _scalar(value, anchors)
        elif index < len(lines) and lines[index][0] > indent:
            child, index = _parse(lines, index, depth + 1, anchors)
            item[key] = child
        else:
            item[key] = None
        while index < len(lines) and lines[index][0] > indent:
            sub_indent = lines[index][0]
            entry = _split_entry(lines[index][1])
            if entry is None:
                break
            before = index
            sub, index = _parse_map(lines, index, sub_indent, depth + 1, anchors)
            if isinstance(sub, dict):
                item.update(sub)
            if index == before:
                break
        items.append(item)
    return items, index


def _parse_map(
    lines: list[tuple[int, str]],
    index: int,
    indent: int,
    depth: int,
    anchors: dict[str, Any],
) -> tuple[Any, int]:
    result: dict[str, Any] = {}
    while index < len(lines) and lines[index][0] == indent:
        text = lines[index][1]
        entry = _split_entry(text)
        if entry is None:
            break
        key, value = entry
        index += 1
        anchor_name, inline_value = _split_anchor(value)
        if anchor_name and not inline_value:
            if index < len(lines) and lines[index][0] > indent:
                child, index = _parse(lines, index, depth + 1, anchors)
            else:
                child = None
            result[key] = child
            _store_anchor(anchors, anchor_name, child)
            continue
        if value in ("|", ">", "|-", ">-", "|+", ">+"):
            block: list[str] = []
            while index < len(lines) and lines[index][0] > indent:
                block.append(lines[index][1])
                index += 1
            result[key] = ("\n" if value.startswith("|") else " ").join(block)
            continue
        if value:
            parsed = _scalar(value, anchors)
            if anchor_name:
                anchors[anchor_name] = parsed
            if key == "<<" and isinstance(parsed, dict):
                for merged_key, merged_value in parsed.items():
                    result.setdefault(merged_key, merged_value)
            else:
                result[key] = parsed
            continue
        if index < len(lines) and lines[index][0] > indent:
            child, index = _parse(lines, index, depth + 1, anchors)
            result[key] = child
        else:
            result[key] = None
    return result, index


_INLINE = re.compile(r"^\[(.*)\]$|^\{(.*)\}$")
_ANCHOR = re.compile(r"^&([A-Za-z0-9_-]+)(?:\s+(.*))?$", re.S)
_ALIAS = re.compile(r"^\*([A-Za-z0-9_-]+)$")


def _split_anchor(text: str) -> tuple[str, str]:
    match = _ANCHOR.match(text.strip())
    if not match:
        return "", text
    return match.group(1), (match.group(2) or "").strip()


def _scalar(text: str, anchors: dict[str, Any] | None = None) -> Any:
    text = text.strip()
    anchors = anchors if anchors is not None else {}
    anchor_name, inline_value = _split_anchor(text)
    if anchor_name:
        value = _scalar(inline_value, anchors) if inline_value else None
        _store_anchor(anchors, anchor_name, value)
        return value
    alias = _ALIAS.match(text)
    if alias:
        name = alias.group(1)
        if name not in anchors:
            raise YamlParseError(f"unknown YAML alias: {name}")
        if isinstance(anchors, _Anchors):
            anchors.expanded_nodes += anchors.sizes.get(name, _node_count(anchors[name]))
            if anchors.expanded_nodes > ALIAS_EXPANSION_LIMIT:
                raise YamlParseError("YAML alias expansion exceeds safety limit")
        return copy.deepcopy(anchors[name])
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    match = _INLINE.match(text)
    if match:
        inner = match.group(1) if match.group(1) is not None else match.group(2)
        parts = _split_flow(inner)
        if match.group(1) is not None:
            return [_scalar(part, anchors) for part in parts]
        mapping: dict[str, Any] = {}
        for part in parts:
            entry = _split_entry(part, compact=True)
            if entry:
                mapping[entry[0]] = _scalar(entry[1], anchors) if entry[1] else None
        return mapping
    lowered = text.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if lowered in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def dump_value(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)
