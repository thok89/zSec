from __future__ import annotations
import json
import math
import re
from dataclasses import dataclass
from uuid import UUID
from typing import TypeVar
from pydantic import BaseModel, ConfigDict, ValidationError
from .errors import InvalidInput, TooLarge

@dataclass(frozen=True)
class Limits:
    max_bytes: int = 128 * 1024
    max_depth: int = 24
    max_nodes: int = 20_000
    max_string: int = 65_536
    def __post_init__(self):
        if any(type(x) is not int or x < 1 for x in (self.max_bytes,self.max_depth,self.max_nodes,self.max_string)):
            raise ValueError('limits must be positive integers')
        if self.max_depth > 128:
            raise ValueError('maximum supported depth is 128')

class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, allow_inf_nan=False, hide_input_in_errors=True)

T = TypeVar('T', bound=BaseModel)

def uuid_text(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
        raise InvalidInput()
    try:
        return str(UUID(value))
    except (ValueError, AttributeError):
        raise InvalidInput() from None

def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise InvalidInput()
        result[key] = value
    return result

def _reject_constant(_):
    raise InvalidInput()

def check_json_tree(value: object, limits: Limits = Limits()) -> None:
    """Validate already-decoded JSON, including WebSocket payloads. Byte limits belong at transport."""
    stack = [(value, 0)]
    count = 0
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > limits.max_nodes or depth > limits.max_depth:
            raise TooLarge()
        if type(node) is dict:
            if len(node) > limits.max_nodes - count:
                raise TooLarge()
            for key, item in node.items():
                if type(key) is not str:
                    raise InvalidInput()
                stack.append((key, depth + 1))
                stack.append((item, depth + 1))
        elif type(node) is list:
            if len(node) > limits.max_nodes - count:
                raise TooLarge()
            stack.extend((item, depth + 1) for item in node)
        elif type(node) is str:
            if len(node) > limits.max_string:
                raise TooLarge()
            if '\x00' in node or any(0xD800 <= ord(c) <= 0xDFFF for c in node):
                raise InvalidInput()
        elif type(node) is float:
            if not math.isfinite(node):
                raise InvalidInput()
        elif type(node) is int:
            if node.bit_length() > 4096:
                raise InvalidInput()
        elif node is not None and type(node) is not bool:
            raise InvalidInput()

def parse_json(raw: bytes, limits: Limits = Limits()) -> object:
    if not isinstance(raw, bytes):
        raise InvalidInput()
    if len(raw) > limits.max_bytes:
        raise TooLarge()
    try:
        result = json.loads(raw.decode('utf-8', errors='strict'), object_pairs_hook=_pairs, parse_constant=_reject_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise InvalidInput() from None
    check_json_tree(result, limits)
    return result

def validate(schema: type[T], value: object, limits: Limits = Limits()) -> T:
    check_json_tree(value, limits)
    try:
        return schema.model_validate(value, strict=True)
    except ValidationError:
        raise InvalidInput() from None
