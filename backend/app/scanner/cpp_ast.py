"""
Static scanner for quantum-vulnerable OpenSSL calls in C and C++.

The source is parsed into a syntax tree with tree-sitter.  It is never
compiled or run, and it does not have to be complete: headers may be missing.

How it works:

1. Code under `#if 0` is blanked out, because the compiler never sees it.
2. The syntax tree is walked once, writing down real calls, constants and
   strings.  Comments, strings and declarations are different kinds of tree
   node, so text that only mentions a function is not mistaken for a call.
3. Each called function is looked up in the tables below.  OpenSSL's newer
   EVP functions do not name an algorithm, so those are reported only when the
   same function shows which algorithm the variable holds.

The walk uses its own stack instead of recursion, so deeply nested input
cannot exhaust Python's recursion limit.
"""

import re
from bisect import bisect_left, bisect_right
from functools import lru_cache
from typing import NamedTuple, Optional

import tree_sitter_c
import tree_sitter_cpp
from tree_sitter import Language, Parser

from app.scanner.pem import find_private_key
from app.scanner.python_ast import (
    ENC, GEN, KEM, KEX, LOAD, MAX_KEY_SIZE, SIG, SIGN, UNKNOWN, UNKNOWN_ALGORITHM,
    CryptoFinding,
)


# ----------------------------------------------------------------------
# OpenSSL knowledge
# ----------------------------------------------------------------------

class Rule(NamedTuple):
    primitive: str
    usage: str
    purpose: str = UNKNOWN
    size_arg: Optional[int] = None
    curve_arg: Optional[int] = None


class Algorithm(NamedTuple):
    primitive: str
    curve: Optional[str]
    purpose: str
    size: Optional[int] = None


RULES: dict[str, Rule] = {
    # ------------------------------------------------ key generation
    "RSA_generate_key_ex": Rule("RSA", GEN, size_arg=1),
    "RSA_generate_multi_prime_key": Rule("RSA", GEN, size_arg=1),
    "RSA_generate_key": Rule("RSA", GEN, size_arg=0),
    "EVP_RSA_gen": Rule("RSA", GEN, size_arg=0),
    "EVP_EC_gen": Rule("ECC", GEN, curve_arg=0),
    "DH_generate_parameters_ex": Rule("DH", GEN, KEM, size_arg=1),
    "DH_generate_parameters": Rule("DH", GEN, KEM, size_arg=0),
    "DH_generate_key": Rule("DH", GEN, KEM),
    "DSA_generate_parameters_ex": Rule("DSA", GEN, SIG, size_arg=1),
    "DSA_generate_parameters": Rule("DSA", GEN, SIG, size_arg=0),
    "DSA_generate_key": Rule("DSA", GEN, SIG),
    # ------------------------------------------------ key loading
    "RSA_set0_key": Rule("RSA", LOAD),
    "DSA_set0_key": Rule("DSA", LOAD, SIG),
    "DH_set0_key": Rule("DH", LOAD, KEM),
    "o2i_ECPublicKey": Rule("ECC", LOAD),
    # ------------------------------------------------ signing
    **{name: Rule("RSA", SIGN, SIG) for name in (
        "RSA_sign", "RSA_verify", "RSA_private_encrypt", "RSA_public_decrypt",
        "RSA_padding_add_PKCS1_PSS", "RSA_padding_add_PKCS1_PSS_mgf1",
        "RSA_verify_PKCS1_PSS", "RSA_verify_PKCS1_PSS_mgf1")},
    **{name: Rule("ECC", SIGN, SIG) for name in (
        "ECDSA_sign", "ECDSA_sign_ex", "ECDSA_do_sign", "ECDSA_do_sign_ex",
        "ECDSA_verify", "ECDSA_do_verify")},
    **{name: Rule("DSA", SIGN, SIG) for name in (
        "DSA_sign", "DSA_do_sign", "DSA_verify", "DSA_do_verify")},
    # ------------------------------------------------ key exchange, encryption
    "ECDH_compute_key": Rule("ECC", KEX, KEM),
    "DH_compute_key": Rule("DH", KEX, KEM),
    "DH_compute_key_padded": Rule("DH", KEX, KEM),
    **{name: Rule("RSA", ENC, KEM) for name in (
        "RSA_public_encrypt", "RSA_private_decrypt",
        "EVP_SealInit", "EVP_OpenInit")},       # envelopes are RSA only
}

# PEM_read_bio_RSAPrivateKey, d2i_ECPrivateKey_bio and their many relatives.
for _type, _primitive, _purpose in (
    ("RSAPrivateKey", "RSA", UNKNOWN), ("RSAPublicKey", "RSA", UNKNOWN),
    ("RSA_PUBKEY", "RSA", UNKNOWN), ("ECPrivateKey", "ECC", UNKNOWN),
    ("EC_PUBKEY", "ECC", UNKNOWN), ("DSAPrivateKey", "DSA", SIG),
    ("DSA_PUBKEY", "DSA", SIG), ("DHparams", "DH", KEM),
):
    for _name in ("PEM_read_", "PEM_read_bio_"):
        RULES[_name + _type] = Rule(_primitive, LOAD, _purpose)
    for _suffix in ("", "_bio", "_fp"):
        RULES["d2i_" + _type + _suffix] = Rule(_primitive, LOAD, _purpose)

# These load a key of any algorithm: which one depends on the key file, so the
# finding asks a person to check it.  A key given to TLS signs the handshake.
for _name in (
    *(f"PEM_read_{b}{k}" for b in ("", "bio_") for k in (
        "PrivateKey", "PrivateKey_ex", "PUBKEY", "PUBKEY_ex")),
    *(f"d2i_{k}{s}" for s in ("", "_bio", "_fp") for k in ("PrivateKey", "PUBKEY")),
    "d2i_PrivateKey_ex", "d2i_PrivateKey_ex_bio", "d2i_PublicKey", "d2i_PUBKEY_ex",
    "d2i_AutoPrivateKey", "d2i_AutoPrivateKey_ex",
    "d2i_PKCS8PrivateKey_bio", "d2i_PKCS8PrivateKey_fp",
    "EVP_PKCS82PKEY", "EVP_PKCS82PKEY_ex",
    "ENGINE_load_private_key", "ENGINE_load_public_key",
):
    RULES[_name] = Rule(UNKNOWN_ALGORITHM, LOAD)
for _owner in ("SSL_CTX", "SSL"):
    for _suffix in ("", "_file", "_ASN1"):
        RULES[f"{_owner}_use_PrivateKey{_suffix}"] = Rule(UNKNOWN_ALGORITHM, LOAD, SIG)
        RULES[f"{_owner}_use_RSAPrivateKey{_suffix}"] = Rule("RSA", LOAD, SIG)

# Algorithm names as they appear in EVP_PKEY_<name> and in "<name>" strings.
ALGORITHMS = {
    "RSA": Algorithm("RSA", None, UNKNOWN),
    "RSA_PSS": Algorithm("RSA", None, SIG),
    "RSA-PSS": Algorithm("RSA", None, SIG),
    "EC": Algorithm("ECC", None, UNKNOWN),
    "X25519": Algorithm("ECC", "X25519", KEM),
    "X448": Algorithm("ECC", "X448", KEM),
    "ED25519": Algorithm("ECC", "Ed25519", SIG),
    "ED448": Algorithm("ECC", "Ed448", SIG),
    "DH": Algorithm("DH", None, KEM),
    "DHX": Algorithm("DH", None, KEM),
    "DSA": Algorithm("DSA", None, SIG),
}

# Functions that create something for an algorithm given as an argument.
CTX_CREATORS = {"EVP_PKEY_CTX_new_id": 0, "EVP_PKEY_CTX_new_from_name": 1}
RAW_KEY_LOADERS = {
    "EVP_PKEY_new_raw_private_key": 0, "EVP_PKEY_new_raw_public_key": 0,
    "EVP_PKEY_new_raw_private_key_ex": 1, "EVP_PKEY_new_raw_public_key_ex": 1,
}
CTX_FROM_KEY = {"EVP_PKEY_CTX_new": 0, "EVP_PKEY_CTX_new_from_pkey": 1}

# What a context is for, in order of preference.
CTX_USAGE = (
    (GEN, {"EVP_PKEY_keygen_init", "EVP_PKEY_keygen", "EVP_PKEY_paramgen_init",
           "EVP_PKEY_paramgen", "EVP_PKEY_generate"}),
    (LOAD, {"EVP_PKEY_fromdata_init", "EVP_PKEY_fromdata"}),
)
SIZE_SETTERS = {
    "EVP_PKEY_CTX_set_rsa_keygen_bits": "RSA",
    "EVP_PKEY_CTX_set_dsa_paramgen_bits": "DSA",
    "EVP_PKEY_CTX_set_dh_paramgen_prime_len": "DH",
}
CURVE_SETTERS = {
    "EVP_PKEY_CTX_set_ec_paramgen_curve_nid", "EVP_PKEY_CTX_set_group_name",
}

CURVE_CREATORS = {"EC_KEY_new_by_curve_name": 0, "EC_KEY_new_by_curve_name_ex": 2}
EC_KEY_SETTERS = {
    "EC_KEY_set_private_key", "EC_KEY_set_public_key", "EC_KEY_oct2key",
    "EC_KEY_oct2priv", "EC_KEY_set_public_key_affine_coordinates",
}

# These put a key of a known type inside a general EVP_PKEY.
KEY_WRAPPERS = {
    f"EVP_PKEY_{verb}_{kind}": ALGORITHMS[name]
    for verb in ("assign", "set1")
    for kind, name in (("RSA", "RSA"), ("EC_KEY", "EC"), ("DSA", "DSA"), ("DH", "DH"))
}

# Operations on a context, and on the key passed at a given position.
CTX_OPERATIONS = {
    "EVP_PKEY_sign_init": SIGN, "EVP_PKEY_verify_init": SIGN,
    "EVP_PKEY_verify_recover_init": SIGN, "EVP_PKEY_encrypt_init": ENC,
    "EVP_PKEY_decrypt_init": ENC, "EVP_PKEY_derive_init": KEX,
}
KEY_OPERATIONS = {
    "EVP_DigestSignInit": 4, "EVP_DigestVerifyInit": 4,
    "EVP_DigestSignInit_ex": 5, "EVP_DigestVerifyInit_ex": 5,
    "EVP_SignFinal": 3, "EVP_VerifyFinal": 3,
}
RSA_ONLY_SETTINGS = {
    "EVP_PKEY_CTX_set_rsa_padding", "EVP_PKEY_CTX_set_rsa_pss_saltlen",
    "EVP_PKEY_CTX_set_rsa_mgf1_md", "EVP_PKEY_CTX_set_rsa_oaep_md",
}
POSSIBLE_USAGES = {
    "RSA": {SIGN, ENC}, "DSA": {SIGN}, "DH": {KEX}, "ECC": {SIGN, KEX},
}
PURPOSE_OF_USAGE = {SIGN: SIG, KEX: KEM, ENC: KEM}

# Every OpenSSL function this scanner knows by name.
KNOWN_FUNCTIONS = (
    set(RULES) | set(CTX_CREATORS) | set(RAW_KEY_LOADERS) | set(CTX_FROM_KEY)
    | set(CURVE_CREATORS) | EC_KEY_SETTERS | set(KEY_WRAPPERS)
    | {"EC_KEY_generate_key", "EVP_PKEY_Q_keygen"}
)

NID_FROM_STRING = {
    "OBJ_sn2nid", "OBJ_ln2nid", "OBJ_txt2nid", "EC_curve_nist2nid",
}

# A file without any of these cannot contain a finding: skip parsing it.
WORTH_PARSING = re.compile(r"RSA|EVP_|EC_KEY|ECDSA|ECDH|ECP|DH_|DHparams|DSA|PRIVATE KEY|PrivateKey|PUBKEY|PublicKey|_load_p")

MAX_DEPTH = 8           # how far a constant is followed
MAX_NAME_BYTES = 200    # longer expressions are not treated as variables


# ----------------------------------------------------------------------
# Step 1: blank out code under "#if 0"
# ----------------------------------------------------------------------

TOKEN_START = re.compile(r'//|/\*|R"|"|\'')
RAW_OPEN = re.compile(r'R"([^()\\\s"]{0,16})\(')
DIRECTIVE = re.compile(r"[ \t]*#[ \t]*(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b(.*)")


def _covered_lines(text: str) -> set[int]:
    """Line starts that lie inside a multi-line comment or raw string."""

    covered = set()

    def cover(start: int, end: int):
        newline = text.find("\n", start, end)
        while newline != -1:
            covered.add(newline + 1)
            newline = text.find("\n", newline + 1, end)

    position = 0
    while True:
        match = TOKEN_START.search(text, position)
        if not match:
            return covered
        start, token = match.start(), match.group()
        line_end = text.find("\n", start)
        line_end = len(text) if line_end == -1 else line_end

        if token == "//":
            position = line_end
        elif token == "/*":
            end = text.find("*/", start + 2)
            position = len(text) if end == -1 else end + 2
            cover(start, position)
        elif token == 'R"' and (raw := RAW_OPEN.match(text, start)):
            closing = f"){raw.group(1)}\""
            end = text.find(closing, raw.end())
            position = len(text) if end == -1 else end + len(closing)
            cover(start, position)
        else:
            # An ordinary string or character ends on its own line.  A quote
            # after a letter or digit is an apostrophe or 1'000, not a string.
            position = start + len(token)
            if token == "'" and start and text[start - 1].isalnum():
                continue
            quote = token[-1]
            while position < line_end:
                if text[position] == "\\":
                    position += 2
                elif text[position] == quote:
                    position += 1
                    break
                else:
                    position += 1


def _condition(text: str) -> Optional[bool]:
    """True or False for a constant #if condition, None if it depends."""
    value = re.split(r"//|/\*", text, maxsplit=1)[0].strip().strip("()").strip()
    return {"0": False, "false": False, "1": True, "true": True}.get(value)


def blank_disabled_code(text: str) -> str:
    """Replace code the preprocessor always drops with spaces."""

    if not re.search(r"^[ \t]*#[ \t]*(?:if|elif)[ \t]*\(?[ \t]*(?:0|1|true|false)\b",
                     text, re.MULTILINE):
        return text

    covered = _covered_lines(text)
    lines = text.split("\n")
    stack: list[list[bool]] = []        # [branch is dead, a branch surely ran]
    offset = 0

    for index, line in enumerate(lines):
        start, offset = offset, offset + len(line) + 1
        outer_dead = any(dead for dead, _ in stack[:-1])
        directive = None if start in covered else DIRECTIVE.match(line)

        if directive:
            word, rest = directive.groups()
            if word.startswith("if"):
                known = _condition(rest) if word == "if" else None
                if not (stack and stack[-1][0]) and not outer_dead:
                    stack.append([known is False, known is True])
                    continue
                stack.append([True, True])          # nested inside dead code
            elif stack and word == "endif":
                stack.pop()
                continue
            elif stack:
                known = _condition(rest) if word == "elif" else (
                    True if word == "else" else None)
                stack[-1][0] = stack[-1][1] or known is False
                stack[-1][1] = stack[-1][1] or known is True
                continue

        if any(dead for dead, _ in stack):
            lines[index] = " " * len(line)

    return "\n".join(lines)


# ----------------------------------------------------------------------
# Step 2: walk the syntax tree once
# ----------------------------------------------------------------------

class _Scope:
    """Names given a value in one function, or at file level."""

    def __init__(self):
        self.names: dict[str, list] = {}        # None = unknown value


class _Call(NamedTuple):
    name: str
    start: int
    node: object
    arguments: list
    scope: _Scope
    target: Optional[str]       # variable that receives the result
    receiver: Optional[str]     # variable passed as the first argument


@lru_cache(maxsize=None)
def _language(name: str) -> Language:
    module = tree_sitter_c if name == "c" else tree_sitter_cpp
    return Language(module.language())


def _text(node) -> str:
    return node.text.decode("utf-8", "replace")


def _unwrap(node):
    """Remove parentheses, casts, & and * around an expression."""
    while node is not None:
        if node.type == "parenthesized_expression" and node.named_child_count == 1:
            node = node.named_children[0]
        elif node.type == "cast_expression":
            node = node.child_by_field_name("value")
        elif node.type == "pointer_expression":
            node = node.child_by_field_name("argument")
        elif node.type == "parameter_declaration":      # see _misread_call
            node = node.child_by_field_name("type")
        else:
            break
    return node


def _variable(node) -> Optional[str]:
    """A name for the variable in an expression: ctx, &ctx, s->ctx, ctx.get()."""
    node = _unwrap(node)
    if node is not None and node.type == "call_expression":
        function = node.child_by_field_name("function")
        if (function is None or function.type != "field_expression"
                or _text(function.child_by_field_name("field")) != "get"):
            return None
        node = function.child_by_field_name("argument")
    if node is None or node.type not in (
            "identifier", "type_identifier", "field_expression"):
        return None
    if node.end_byte - node.start_byte > MAX_NAME_BYTES:
        return None
    return "".join(_text(node).split())


def _is_null(node) -> bool:
    return _text(node) in ("NULL", "nullptr", "0")


def _declared_name(node) -> Optional[str]:
    """The identifier inside a declarator such as `*const key`."""
    while node is not None and node.type != "identifier":
        inner = node.child_by_field_name("declarator")
        if inner is None and node.type == "reference_declarator" and node.named_children:
            inner = node.named_children[0]
        node = inner
    return _text(node) if node is not None else None


class _Collector:

    def __init__(self, root):
        self.file_scope = _Scope()
        self.macros: dict[str, set[str]] = {}
        self.calls: list[_Call] = []
        self.strings: list[tuple[object, str]] = []
        self._walk(root)

    def _walk(self, root):
        # (node, function it is in, variable that receives its value)
        stack = [(root, self.file_scope, None)]

        while stack:
            node, scope, target = stack.pop()
            kind = node.type
            targets: dict[int, str] = {}

            if kind == "function_definition":
                scope = _Scope()

            elif kind == "call_expression":
                self._call(node, scope, target)

            elif kind in ("init_declarator", "assignment_expression"):
                targets = self._assignment(node, kind, scope)

            elif kind in ("parenthesized_expression", "cast_expression") and target:
                targets = {child.id: target for child in node.named_children}

            elif kind in ("argument_list", "initializer_list") and target:
                if node.named_children:
                    targets = {node.named_children[0].id: target}

            elif kind == "update_expression":
                self._forget(node.child_by_field_name("argument"), scope)

            elif kind == "pointer_expression":
                if node.children and node.children[0].type == "&":
                    self._forget(node.child_by_field_name("argument"), scope)

            elif kind == "function_declarator":
                # `Ptr key(EVP_RSA_gen(bits));` - see _misread_call.
                name = _declared_name(node.child_by_field_name("declarator"))
                parameters = node.child_by_field_name("parameters")
                if name and parameters is not None and parameters.named_children:
                    targets = {parameters.id: name}

            elif kind == "parameter_list" and target:
                targets = {node.named_children[0].id: target}

            elif kind == "parameter_declaration" and self._misread_call(
                    node, scope, target):
                pass

            elif kind in ("parameter_declaration", "optional_parameter_declaration",
                          "for_range_loop"):
                name = _declared_name(node.child_by_field_name("declarator"))
                if name:
                    scope.names.setdefault(name, []).append(None)

            elif kind == "enumerator":
                name = _text(node.child_by_field_name("name"))
                scope.names.setdefault(name, []).append(
                    node.child_by_field_name("value"))

            elif kind == "preproc_def":
                value = node.child_by_field_name("value")
                if value is not None:
                    name = _text(node.child_by_field_name("name"))
                    text = _text(value)
                    self.macros.setdefault(name, set()).add(text.strip())
                    if "PRIVATE KEY" in text:
                        self.strings.append((node, _macro_string(text)))
                continue

            elif kind in ("string_literal", "raw_string_literal", "concatenated_string"):
                if b"PRIVATE KEY" in node.text:
                    self.strings.append((node, _string(node)))
                continue

            for child in node.named_children:
                stack.append((child, scope, targets.get(child.id)))

    def _call(self, node, scope: _Scope, target: Optional[str]):
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if function is None or arguments is None:
            return
        if function.type not in ("identifier", "qualified_identifier"):
            return
        if function.end_byte - function.start_byte > MAX_NAME_BYTES:
            return
        name = _text(function)
        if name.startswith("::"):                   # ::EVP_RSA_gen is OpenSSL's
            name = name[2:]
        items = [a for a in arguments.named_children if a.type != "comment"]
        self.calls.append(_Call(
            name, node.start_byte, node, items, scope, target, _variable(items[0]) if items else None))

    def _misread_call(self, node, scope: _Scope, target: Optional[str]) -> bool:
        """
        `Ptr key(EVP_RSA_gen(bits));` creates a variable, but its grammar also
        allows "a function called key", and the parser picks that.  OpenSSL's
        functions are never types, so their names settle which one is meant.
        """
        function = node.child_by_field_name("type")
        declarator = node.child_by_field_name("declarator")
        if (function is None or function.type != "type_identifier"
                or declarator is None
                or declarator.type != "abstract_function_declarator"
                or function.end_byte - function.start_byte > MAX_NAME_BYTES
                or _text(function) not in KNOWN_FUNCTIONS):
            return False
        parameters = declarator.child_by_field_name("parameters")
        items = [p for p in parameters.named_children if p.type != "comment"]
        self.calls.append(_Call(
            _text(function), node.start_byte, node, items, scope, target,
            _variable(items[0]) if items else None))
        return True

    @staticmethod
    def _assignment(node, kind: str, scope: _Scope) -> dict[int, str]:
        """Record the new value; say which child is assigned to which name."""
        if kind == "init_declarator":
            name = _declared_name(node.child_by_field_name("declarator"))
            value = node.child_by_field_name("value")
            wrapper = value
            # `T x(value, ...)` and `T x{value}` also start with the value.
            if value is not None and value.type in ("argument_list", "initializer_list"):
                value = value.named_children[0] if value.named_children else None
            if name is None:
                return {}
            scope.names.setdefault(name, []).append(value)
            return {wrapper.id: name} if wrapper is not None else {}

        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        operator = node.child_by_field_name("operator")
        name = _variable(left)
        if name is None or right is None:
            return {}
        plain = operator is None or operator.type == "="
        scope.names.setdefault(name, []).append(right if plain else None)
        return {right.id: name}

    @staticmethod
    def _forget(node, scope: _Scope):
        """The variable may change in a way the scanner cannot follow."""
        name = _variable(node)
        if name:
            scope.names.setdefault(name, []).append(None)


def _unescape(text: str) -> str:
    """Enough of C's string escapes to read PEM text."""
    return text.replace("\\\n", "").replace("\\r", "").replace("\\n", "\n")


def _string(node) -> str:
    """The contents of a string literal, joining "adjacent" "pieces"."""
    parts = []
    for piece in node.named_children:
        if piece.type in ("string_literal", "raw_string_literal"):
            parts.append(_string(piece))
        elif piece.type in ("string_content", "escape_sequence", "raw_string_content"):
            parts.append(_unescape(_text(piece)))
    return "".join(parts)


def _macro_string(text: str) -> str:
    """The string pieces in the body of a #define."""
    return _unescape("".join(re.findall(r'"((?:\\.|[^"\\])*)"', text, re.DOTALL)))


# ----------------------------------------------------------------------
# Step 3: decide which calls are quantum-vulnerable cryptography
# ----------------------------------------------------------------------

INTEGER = re.compile(r"(0[xX][0-9a-fA-F']+|0[bB][01']+|[0-9][0-9']*)[uUlLzZ]*")


def _parse_integer(text: str) -> Optional[int]:
    match = INTEGER.fullmatch(text)
    if not match or len(text) > 20:
        return None
    digits = match.group(1).replace("'", "").lower()
    try:
        if digits[:2] in ("0x", "0b"):
            return int(digits, 0)
        return int(digits, 8 if digits.startswith("0") and digits != "0" else 10)
    except ValueError:
        return None


def _start(call: _Call) -> int:
    return call.start


class _Analyser:

    def __init__(self, collected: _Collector, filename: str, source: bytes):
        self.file = collected
        self.filename = filename
        self.source = source
        self.ascii = source.isascii()
        self.findings: list[CryptoFinding] = []
        self.calls = sorted(collected.calls, key=lambda c: c.start)

        self.resolved: dict[tuple, object] = {}
        self.key_algorithms: dict[tuple, Optional[Algorithm]] = {}
        self.context_algorithms: dict[tuple, Optional[Algorithm]] = {}

        # Calls grouped by function, and by function and first argument.
        self.by_receiver: dict[tuple, list[_Call]] = {}
        self.by_target: dict[tuple, list[_Call]] = {}
        self.contexts: dict[int, list[_Call]] = {}
        for call in self.calls:
            scope = id(call.scope)
            if call.receiver:
                self.by_receiver.setdefault((scope, call.receiver), []).append(call)
            if call.target:
                self.by_target.setdefault((scope, call.target), []).append(call)
            if call.name in CTX_CREATORS:
                self.contexts.setdefault(scope, []).append(call)

    def run(self) -> list[CryptoFinding]:
        for call in self.calls:
            name = call.name
            if name in RULES:
                self._named(call, RULES[name])
            elif name in CTX_CREATORS:
                self._context(call)
            elif name in CURVE_CREATORS:
                self._curve_key(call)
            elif name == "EC_KEY_generate_key" or name in EC_KEY_SETTERS:
                self._curve_key_step(call)
            elif name == "EVP_PKEY_Q_keygen":
                self._quick_keygen(call)
            elif name in RAW_KEY_LOADERS:
                found = self._algorithm(call, RAW_KEY_LOADERS[name])
                if found:
                    self._report(call, found, LOAD)
            elif name in CTX_OPERATIONS:
                self._context_operation(call)
            elif name in KEY_OPERATIONS:
                self._key_operation(call)

        for node, text in self.file.strings:
            key = find_private_key(text)
            if key:
                self._add(node, key.primitive, "PEM", None, key.curve,
                          f"{key.primitive} private key in a string",
                          "hardcoded_key", key.purpose)

        self.findings.sort(key=lambda f: (f.line, f.column))
        return self.findings

    # ---- constants

    def _resolve(self, node, scope: _Scope, depth: int = 0):
        """An int, ('name', X), ('string', X), or None if it is not constant."""
        node = _unwrap(node)
        if node is None or depth > MAX_DEPTH:
            return None

        if node.type == "number_literal":
            return _parse_integer(_text(node))
        if node.type in ("string_literal", "concatenated_string"):
            return ("string", _string(node))
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            if (function is not None and arguments is not None
                    and arguments.named_children
                    and function.end_byte - function.start_byte < MAX_NAME_BYTES
                    and _text(function) in NID_FROM_STRING):
                return self._resolve(arguments.named_children[0], scope, depth + 1)
            return None
        if node.type in ("identifier", "type_identifier"):
            return self._resolve_name(_text(node), scope, depth)
        return None

    def _resolve_name(self, name: str, scope: _Scope, depth: int):
        for holder in (scope, self.file.file_scope):
            if name in holder.names:
                # Remember each answer.  The first entry also stops names that
                # refer to each other (a = b; b = a) from looping.
                key = (id(holder), name)
                if key not in self.resolved:
                    self.resolved[key] = None
                    # Every assignment must agree, or the value is unknown.
                    found = {self._resolve(value, holder, depth + 1)
                             for value in holder.names[name]}
                    self.resolved[key] = found.pop() if len(found) == 1 else None
                return self.resolved[key]
        if name in self.file.macros:
            # The depth is part of the key because it limits the answer.
            key = ("macro", name, depth)
            if key not in self.resolved:
                found = {self._resolve_macro(text, depth + 1)
                         for text in self.file.macros[name]}
                self.resolved[key] = found.pop() if len(found) == 1 else None
            return self.resolved[key]
        return ("name", name)

    def _resolve_macro(self, text: str, depth: int):
        text = re.split(r"//|/\*", text, maxsplit=1)[0].strip()
        while text.startswith("(") and text.endswith(")"):
            text = text[1:-1].strip()
        if text[:1].isdigit():
            return _parse_integer(text)
        if re.fullmatch(r'"[^"\\]*"', text):
            return ("string", text[1:-1])
        if re.fullmatch(r"[A-Za-z_]\w*", text) and depth <= MAX_DEPTH:
            return self._resolve_name(text, self.file.file_scope, depth)
        return None

    def _integer(self, call: _Call, position: Optional[int]) -> Optional[int]:
        if position is None or position >= len(call.arguments):
            return None
        value = self._resolve(call.arguments[position], call.scope)
        return value if isinstance(value, int) and 0 <= value <= MAX_KEY_SIZE else None

    def _curve(self, call: _Call, position: Optional[int]) -> Optional[str]:
        if position is None or position >= len(call.arguments):
            return None
        value = self._resolve(call.arguments[position], call.scope)
        if isinstance(value, tuple):
            kind, text = value
            # An unknown name is a variable, not a curve; NID_* is OpenSSL's.
            if kind == "string" or text.startswith("NID_"):
                return text
        return None

    def _algorithm(self, call: _Call, position: int) -> Optional[Algorithm]:
        """The algorithm in EVP_PKEY_RSA, NID_X25519 or "RSA"."""
        if position >= len(call.arguments):
            return None
        value = self._resolve(call.arguments[position], call.scope)
        if not isinstance(value, tuple):
            return None
        kind, text = value
        if kind == "name":
            prefix = next((p for p in ("EVP_PKEY_", "NID_") if text.startswith(p)), None)
            if prefix is None:
                return None
            text = text[len(prefix):]
        return ALGORITHMS.get(text.upper())

    # ---- calls whose name says the algorithm

    def _named(self, call: _Call, rule: Rule):
        if call.name.startswith("d2i_PrivateKey"):      # the type may be given
            found = self._algorithm(call, 0)
            if found:
                self._report(call, found, LOAD)
                return
        self._add(call.node, rule.primitive, "OpenSSL",
                  self._integer(call, rule.size_arg),
                  self._curve(call, rule.curve_arg),
                  f"{call.name}(...)", rule.usage, rule.purpose)

    def _curve_key(self, call: _Call):
        """EC_KEY_new_by_curve_name: a new key, or room for a loaded one?"""
        later = {c.name for c in self._later_calls(call, CURVE_CREATORS)}
        loads = later & EC_KEY_SETTERS and "EC_KEY_generate_key" not in later
        self._add(call.node, "ECC", "OpenSSL", None,
                  self._curve(call, CURVE_CREATORS[call.name]),
                  f"{call.name}(...)", LOAD if loads else GEN, UNKNOWN)

    def _curve_key_step(self, call: _Call):
        """Report a step only if the key's creation is not already reported."""
        created = self.by_target.get((id(call.scope), call.receiver), ())
        if any(c.name in CURVE_CREATORS for c in created):
            return
        first = next(
            (c for c in self.by_receiver.get((id(call.scope), call.receiver), ())
             if c.name == "EC_KEY_generate_key" or c.name in EC_KEY_SETTERS), call)
        if first is not call:
            return
        self._add(call.node, "ECC", "OpenSSL", None, None, f"{call.name}(...)",
                  GEN if call.name == "EC_KEY_generate_key" else LOAD, UNKNOWN)

    def _quick_keygen(self, call: _Call):
        found = self._algorithm(call, 2)
        if found:
            size = self._integer(call, 3) if found.primitive == "RSA" else None
            curve = self._curve(call, 3) if found.primitive == "ECC" else None
            self._report(call, found, GEN, size, curve)

    # ---- EVP contexts: the algorithm is named once, when they are created

    def _later_calls(self, call: _Call, creators) -> list[_Call]:
        """Uses of the variable `call` fills, until it is filled again."""
        key = (id(call.scope), call.target)
        if call.target:
            uses = self.by_receiver.get(key, ())
            refills = [c for c in self.by_target.get(key, ()) if c.name in creators]
        else:
            # The result went somewhere unnamed.  Only guess when this is the
            # single context in the function.
            refills = self.contexts.get(id(call.scope), [])
            if creators is not CTX_CREATORS or len(refills) != 1:
                return []
            uses = [c for c in self.calls if c.scope is call.scope]

        # Both lists are in source order, so jump to the part after `call`.
        at = bisect_right(refills, call.start, key=_start)
        end = refills[at].start if at < len(refills) else float("inf")
        return uses[bisect_right(uses, call.start, key=_start):
                    bisect_left(uses, end, key=_start)]

    def _context(self, call: _Call):
        found = self._algorithm(call, CTX_CREATORS[call.name])
        if not found:
            return
        later = self._later_calls(call, CTX_CREATORS)
        names = {c.name for c in later}
        usage = next((u for u, steps in CTX_USAGE if names & steps), GEN)

        sizes = {self._integer(c, 1) for c in later
                 if SIZE_SETTERS.get(c.name) == found.primitive}
        curves = {self._curve(c, 1) for c in later
                  if found.primitive == "ECC" and c.name in CURVE_SETTERS}
        self._report(call, found, usage,
                     sizes.pop() if len(sizes) == 1 else None,
                     curves.pop() if len(curves) == 1 else None)

    # ---- operations: reported only when the key's algorithm is known

    def _key_algorithm(self, scope: _Scope,
                       variable: Optional[str]) -> Optional[Algorithm]:
        """The algorithm of an EVP_PKEY variable, from what was put in it."""
        if variable is None:
            return None
        key = (id(scope), variable)
        if key not in self.key_algorithms:
            self.key_algorithms[key] = self._find_key_algorithm(scope, variable)
        return self.key_algorithms[key]

    def _find_key_algorithm(self, scope: _Scope, variable: str) -> Optional[Algorithm]:
        found = set()
        for call in self.by_target.get((id(scope), variable), ()):
            rule = RULES.get(call.name)
            if call.name in ("EVP_RSA_gen", "EVP_EC_gen"):
                found.add(Algorithm(rule.primitive, self._curve(call, rule.curve_arg),
                                    UNKNOWN, self._integer(call, rule.size_arg)))
            elif call.name == "EVP_PKEY_Q_keygen":
                made = self._algorithm(call, 2)
                if made and made.primitive == "RSA":
                    made = made._replace(size=self._integer(call, 3))
                found.add(made)
            elif call.name in RAW_KEY_LOADERS:
                found.add(self._algorithm(call, RAW_KEY_LOADERS[call.name]))
            elif call.name != "EVP_PKEY_new":
                found.add(None)                     # could be anything
        for call in self.by_receiver.get((id(scope), variable), ()):
            if call.name in KEY_WRAPPERS:
                found.add(KEY_WRAPPERS[call.name])
        return self._agree(found, scope, variable)

    def _agree(self, found: set, scope: _Scope, variable: str) -> Optional[Algorithm]:
        """
        The one algorithm in `found`.  Its size is kept only if the variable
        never holds anything else: a wrong size could hide a weak key.
        """
        calls = {call.node.id for call in self.by_target.get((id(scope), variable), ())}
        sure = len(found) == 1 and variable.isidentifier() and all(
            value is not None and (value.id in calls or _is_null(value))
            for value in map(_unwrap, scope.names.get(variable, ())))
        if not sure:
            found = {made and made._replace(size=None) for made in found}
        return found.pop() if len(found) == 1 else None

    def _context_operation(self, call: _Call):
        key = (id(call.scope), call.receiver)
        if key not in self.context_algorithms:
            self.context_algorithms[key] = self._find_context_algorithm(call.scope, key)
        self._operation(call, self.context_algorithms[key], CTX_OPERATIONS[call.name])

    def _find_context_algorithm(self, scope: _Scope, key: tuple) -> Optional[Algorithm]:
        found = set()
        for creator in self.by_target.get(key, ()):
            if creator.name in CTX_FROM_KEY:
                position = CTX_FROM_KEY[creator.name]
                if position < len(creator.arguments):
                    found.add(self._key_algorithm(
                        scope, _variable(creator.arguments[position])))
            else:
                return None     # created by name (already reported) or unknown
        algorithm = self._agree(found, scope, key[1])
        if algorithm is None and any(
                c.name in RSA_ONLY_SETTINGS for c in self.by_receiver.get(key, ())):
            algorithm = ALGORITHMS["RSA"]
        return algorithm

    def _key_operation(self, call: _Call):
        position = KEY_OPERATIONS[call.name]
        if position < len(call.arguments):
            self._operation(call, self._key_algorithm(
                call.scope, _variable(call.arguments[position])), SIGN)

    def _operation(self, call: _Call, algorithm: Optional[Algorithm], usage: str):
        if algorithm and usage in POSSIBLE_USAGES[algorithm.primitive]:
            self._report(call, algorithm._replace(purpose=PURPOSE_OF_USAGE[usage]), usage)

    # ---- reporting

    def _report(self, call: _Call, algorithm: Algorithm, usage: str,
                key_size: Optional[int] = None, curve: Optional[str] = None):
        detail = "..."
        if call.name in CTX_CREATORS or call.name in RAW_KEY_LOADERS:
            names = {"ECC": "EC"}
            detail = "EVP_PKEY_" + (algorithm.curve or names.get(
                algorithm.primitive, algorithm.primitive)).upper()
        self._add(call.node, algorithm.primitive, "OpenSSL", key_size or algorithm.size,
                  curve or algorithm.curve, f"{call.name}({detail})", usage,
                  algorithm.purpose)

    def _add(self, node, primitive, library, key_size, curve, evidence, usage, purpose):
        row, column = node.start_point
        if not self.ascii:
            # tree-sitter counts bytes; findings count characters.
            line_start = node.start_byte - column
            column = len(self.source[line_start:node.start_byte].decode("utf-8", "replace"))
        self.findings.append(CryptoFinding(
            file=self.filename, line=row + 1, column=column, primitive=primitive,
            library=library, key_size=key_size, curve=curve, quantum_vulnerable=True,
            evidence=evidence, usage=usage, purpose=purpose,
        ))


# ----------------------------------------------------------------------
# Entry point
# ----------------------------------------------------------------------

def scan_cpp_ast(source_code: str, filename: str = "submitted.cpp") -> list[CryptoFinding]:
    """Scan C or C++ text.  Files named *.c use the C grammar."""

    if not WORTH_PARSING.search(source_code):
        return []

    text = blank_disabled_code(source_code)
    source = text.encode("utf-8", "replace")
    parser = Parser(_language("c" if filename.lower().endswith(".c") else "cpp"))
    tree = parser.parse(source)
    return _Analyser(_Collector(tree.root_node), filename, source).run()
