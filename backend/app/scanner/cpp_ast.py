"""
Static scanner for quantum-vulnerable cryptography calls in C and C++.

The source is parsed into a syntax tree with tree-sitter.  It is never
compiled or run, and it does not have to be complete: headers may be missing.

How it works:

1. Code under `#if 0` is blanked out, because the compiler never sees it.
2. The syntax tree is walked once, writing down real calls, constants and
   strings.  Comments, strings and declarations are different kinds of tree
   node, so text that only mentions a function is not mistaken for a call.
3. Each called function is looked up in the tables below, which cover OpenSSL,
   and in `cpp_libraries.py`, which covers other libraries.
4. OpenSSL's newer EVP functions do not name an algorithm.  If the same
   function shows which one the variable holds, that is reported.  If the key
   comes from elsewhere it is reported as UNKNOWN, so that a person checks it,
   unless the code shows that it is for something else, such as HMAC.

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

from app.scanner.cpp_libraries import (
    GCRYPT_ANY, GCRYPT_KEY, LIBRARY_RULES, NOT_VULNERABLE, RSA_PADDING_SHOWS_RSA, SETUP,
    Algorithm, Rule, algorithm_in,
)
from app.scanner.pem import find_private_key
from app.scanner.python_ast import (
    ENC, GEN, KEM, KEX, LOAD, MAX_KEY_SIZE, SIG, SIGN, UNKNOWN, UNKNOWN_ALGORITHM,
    CryptoFinding,
)


# ----------------------------------------------------------------------
# OpenSSL knowledge
# ----------------------------------------------------------------------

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
    # ------------------------------------------------ settings for TLS
    **{name: Rule("DH", KEX, KEM, key_arg=1) for name in (
        "SSL_CTX_set_tmp_dh", "SSL_set_tmp_dh",
        "SSL_CTX_set0_tmp_dh_pkey", "SSL_set0_tmp_dh_pkey",
        "SSL_CTX_set_tmp_dh_callback", "SSL_set_tmp_dh_callback",
        "SSL_CTX_set_dh_auto", "SSL_set_dh_auto")},
    **{name: Rule("ECC", KEX, KEM, key_arg=1) for name in (
        "SSL_CTX_set_tmp_ecdh", "SSL_set_tmp_ecdh",
        "SSL_CTX_set_ecdh_auto", "SSL_set_ecdh_auto")},
    # ------------------------------------------------ Diffie-Hellman parameters
    "DH_set0_pqg": Rule("DH", LOAD, KEM),
    "DH_new_by_nid": Rule("DH", LOAD, KEM),
    # ------------------------------------------------ signing certificates
    **{name: Rule(UNKNOWN_ALGORITHM, SIGN, SIG, key_arg=1) for name in (
        "X509_sign", "X509_REQ_sign", "X509_CRL_sign", "X509_verify",
        "X509_REQ_verify", "X509_CRL_verify", "PKCS7_sign", "CMS_sign")},
    **{name: Rule(UNKNOWN_ALGORITHM, SIGN, SIG) for name in (
        "X509_sign_ctx", "X509_REQ_sign_ctx", "X509_CRL_sign_ctx")},
    **{name: Rule(UNKNOWN_ALGORITHM, SIGN, SIG, key_arg=2) for name in (
        "OCSP_basic_sign", "CMS_add1_signer")},
    # ------------------------------------------------ keys from containers
    "PKCS12_parse": Rule(UNKNOWN_ALGORITHM, LOAD, key_arg=2),
    "SSL_CTX_use_cert_and_key": Rule(UNKNOWN_ALGORITHM, LOAD, SIG, key_arg=2),
    "SSL_use_cert_and_key": Rule(UNKNOWN_ALGORITHM, LOAD, SIG, key_arg=2),
    **{name: Rule(UNKNOWN_ALGORITHM, LOAD) for name in (
        "OSSL_STORE_INFO_get0_PKEY", "OSSL_STORE_INFO_get1_PKEY",
        "OSSL_STORE_INFO_get0_PUBKEY", "OSSL_STORE_INFO_get1_PUBKEY",
        "OSSL_STORE_INFO_get0_PARAMS", "OSSL_STORE_INFO_get1_PARAMS",
        "OSSL_DECODER_from_bio", "OSSL_DECODER_from_fp", "OSSL_DECODER_from_data",
        "PEM_read_bio_Parameters", "PEM_read_bio_Parameters_ex")},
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
    "d2i_PrivateKey_ex_bio", "d2i_PUBKEY_ex", "d2i_PUBKEY_ex_bio", "d2i_PUBKEY_ex_fp",
    "d2i_AutoPrivateKey", "d2i_AutoPrivateKey_ex",
    "d2i_PKCS8PrivateKey_bio", "d2i_PKCS8PrivateKey_fp",
    "EVP_PKCS82PKEY", "EVP_PKCS82PKEY_ex",
    "ENGINE_load_private_key", "ENGINE_load_public_key",
):
    RULES[_name] = Rule(UNKNOWN_ALGORITHM, LOAD)
for _name in ("d2i_PrivateKey", "d2i_PrivateKey_ex", "d2i_PublicKey", "d2i_KeyParams"):
    RULES[_name] = Rule(UNKNOWN_ALGORITHM, LOAD, algorithm_arg=0)
for _owner in ("SSL_CTX", "SSL"):
    for _suffix, _where in (("", {"key_arg": 1}), ("_file", {}), ("_ASN1", {"algorithm_arg": 0})):
        RULES[f"{_owner}_use_PrivateKey{_suffix}"] = Rule(UNKNOWN_ALGORITHM, LOAD, SIG, **_where)
        RULES[f"{_owner}_use_RSAPrivateKey{_suffix}"] = Rule("RSA", LOAD, SIG)

RULES.update(LIBRARY_RULES)

# TLS key exchange groups, such as "X25519:P-256" or "X25519MLKEM768".
GROUP_SETTERS = {
    f"{_owner}_set1_{_what}" for _owner in ("SSL_CTX", "SSL")
    for _what in ("groups_list", "curves_list", "groups", "curves")
}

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
    f"EVP_PKEY_{verb}_init{suffix}": usage
    for verb, usage in (("sign", SIGN), ("verify", SIGN), ("verify_recover", SIGN),
                        ("encrypt", ENC), ("decrypt", ENC), ("derive", KEX))
    for suffix in ("", "_ex", "_ex2")
}
KEY_OPERATIONS = {
    "EVP_DigestSignInit": 4, "EVP_DigestVerifyInit": 4,
    "EVP_DigestSignInit_ex": 5, "EVP_DigestVerifyInit_ex": 5,
    "EVP_SignFinal": 3, "EVP_VerifyFinal": 3,
    "EVP_SignFinal_ex": 3, "EVP_VerifyFinal_ex": 3,
}
# The step that does the work.  One finding per operation is enough, so it is
# reported only when the starting step is not in the same function.
WORK_STEPS = {
    "EVP_PKEY_sign": SIGN, "EVP_PKEY_verify": SIGN, "EVP_PKEY_verify_recover": SIGN,
    "EVP_PKEY_encrypt": ENC, "EVP_PKEY_decrypt": ENC, "EVP_PKEY_derive": KEX,
    "EVP_DigestSign": SIGN, "EVP_DigestVerify": SIGN,
    "EVP_DigestSignFinal": SIGN, "EVP_DigestVerifyFinal": SIGN,
}
STARTS_WORK = {
    **CTX_OPERATIONS, **{name: SIGN for name in KEY_OPERATIONS if "Init" in name}}

# These fill the key given as the second argument from the context.
KEY_MAKERS = {"EVP_PKEY_keygen", "EVP_PKEY_paramgen", "EVP_PKEY_generate", "EVP_PKEY_fromdata"}
MAC_KEYS = {"EVP_PKEY_new_mac_key", "EVP_PKEY_new_CMAC_key"}

# Names that show an operation is not for a quantum-vulnerable key.
OTHER_PURPOSE = re.compile(
    r"hmac|cmac|(?:^|_)mac(?:_|$)|hkdf|poly1305|siphash|(?:^|_)prf(?:_|$)|scrypt|"
    r"ml_?kem|ml_?dsa|slh_?dsa|kyber|dilithium", re.IGNORECASE)

POST_QUANTUM = re.compile(r"PQDSA|MLKEM|ML_KEM|MLDSA|ML_DSA|SLHDSA|SLH_DSA", re.IGNORECASE)

# Building a key again inside such a function only copies one.
COPIES = re.compile(r"(?:^|_)(?:dup|copy|clone|duplicate)(?:_|$)|Dup(?:licate)?(?![a-z])|Copy(?![a-z])|Clone")

# A project function with such a name fills an empty EC key with a stored one.
READS_KEY = re.compile(r"get|read|load|parse|import|decode|deserial|unmarshal|from", re.IGNORECASE)
RSA_ONLY_SETTINGS = {
    "EVP_PKEY_CTX_set_rsa_padding", "EVP_PKEY_CTX_set_rsa_pss_saltlen",
    "EVP_PKEY_CTX_set_rsa_mgf1_md", "EVP_PKEY_CTX_set_rsa_oaep_md",
}
POSSIBLE_USAGES = {
    "RSA": {SIGN, ENC}, "DSA": {SIGN}, "DH": {KEX}, "ECC": {SIGN, KEX},
    UNKNOWN_ALGORITHM: {SIGN, KEX},
}
PURPOSE_OF_USAGE = {SIGN: SIG, KEX: KEM, ENC: KEM}

# Every function this scanner knows by name.
KNOWN_FUNCTIONS = (
    set(RULES) | set(CTX_CREATORS) | set(RAW_KEY_LOADERS) | set(CTX_FROM_KEY)
    | set(CURVE_CREATORS) | EC_KEY_SETTERS | set(KEY_WRAPPERS)
    | {"EC_KEY_generate_key", "EVP_PKEY_Q_keygen"}
)

NID_FROM_STRING = {
    "OBJ_sn2nid", "OBJ_ln2nid", "OBJ_txt2nid", "EC_curve_nist2nid",
}

# A finding always starts from one of these names or from a pasted key, so a
# file or function without them is passed over.
STEPS_WITHOUT_CREATOR = {step: usage for usage, steps in CTX_USAGE for step in steps}
TABLE_CALLS = {name[2:] for name in RULES if name.startswith("->")}
STARTING_POINTS = (
    {name.removeprefix("->") for name in KNOWN_FUNCTIONS}
    | set(STARTS_WORK) | set(KEY_OPERATIONS) | set(WORK_STEPS) | set(STEPS_WITHOUT_CREATOR)
    | GROUP_SETTERS | set(RSA_PADDING_SHOWS_RSA)
)
# Every starting point contains one of these.  Searching for a few plain texts
# is several times faster than one pattern with every name in it.
KEYWORDS = (
    "CMS_", "DH_", "DSA_", "EC_", "ENGINE_", "EVP_", "OCSP_", "OSSL_", "PEM_", "PK11_",
    "PKCS12_", "PKCS7_", "RSA_", "SECKEY_", "SGN_", "SSL_", "VFY_", "X509_", "crypto_",
    "d2i_", "ed25519_", "fido_", "gcry_", "gnutls_", "mbedtls_", "o2i_", "psa_", "wc_",
    "Crypt", "PFXImport", "C_D", "C_E", "C_G", "C_S", "C_V",
)
WORD = re.compile(r"\w+")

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

    def __init__(self, title: str = ""):
        self.title = title                      # name of the function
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

    def __init__(self, root, starts: list[int]):
        self.starts = starts            # where something of interest is, in bytes
        self.file_scope = _Scope()
        self.defined: set[str] = set()          # functions written in this file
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
                title = _declared_name(node.child_by_field_name("declarator")) or ""
                self.defined.add(title)
                at = bisect_left(self.starts, node.start_byte)
                if at == len(self.starts) or self.starts[at] >= node.end_byte:
                    continue
                scope = _Scope(title)

            elif kind == "call_expression":
                self._call(node, scope, target)

            elif kind in ("init_declarator", "assignment_expression"):
                targets = self._assignment(node, kind, scope)

            elif kind in ("parenthesized_expression", "cast_expression") and target:
                targets = {child.id: target for child in node.named_children}

            elif kind == "initializer_list" and self._lines_of_key(node):
                continue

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
        table_call = function.type == "field_expression"        # p11->C_Sign(...)
        if table_call:
            function = function.child_by_field_name("field")
            if function is None or _text(function) not in TABLE_CALLS:
                return
        elif function.type not in ("identifier", "qualified_identifier"):
            return
        if function.end_byte - function.start_byte > MAX_NAME_BYTES:
            return
        name = _text(function)
        if name.startswith("::"):                   # ::EVP_RSA_gen is OpenSSL's
            name = name[2:]
        if table_call:
            name = "->" + name
        items = [a for a in arguments.named_children if a.type != "comment"]
        self.calls.append(_Call(
            name, node.start_byte, node, items, scope, target, _variable(items[0]) if items else None))

    def _lines_of_key(self, node) -> bool:
        """A pasted key written as a list with one string for each line."""
        pieces = [n for n in node.named_children if n.type != "comment"]
        if (len(pieces) < 3 or pieces[0].type != "string_literal"
                or b"PRIVATE KEY" not in pieces[0].text
                or any(n.type not in ("string_literal", "null", "identifier", "number_literal")
                       for n in pieces)):
            return False
        self.strings.append((pieces[0], "\n".join(
            _string(n) for n in pieces if n.type == "string_literal")))
        return True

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


def _same_primitive(found: set) -> Optional[Algorithm]:
    """One algorithm for several that differ only in curve, purpose or size."""
    if len({a.primitive for a in found}) != 1:
        return None
    first = next(iter(found))
    if len(found) == 1:
        return first
    purposes = {a.purpose for a in found}
    return Algorithm(first.primitive, None, purposes.pop() if len(purposes) == 1 else UNKNOWN)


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


def _without_prefix(call: _Call) -> _Call:
    """wolfSSL has its own copy of many OpenSSL functions: wolfSSL_RSA_sign."""
    if call.name.startswith("wolfSSL_") and call.name not in RULES:
        name = call.name[len("wolfSSL_"):]
        if name in STARTING_POINTS or name in CTX_FROM_KEY or name in SIZE_SETTERS:
            return call._replace(name=name)
    return call


def _inside_branch(inner, outer) -> bool:
    """`inner` runs only in some cases in which `outer` also runs."""
    node = inner
    while node.parent is not None and node.parent.type != "function_definition":
        parent = node.parent
        if ((parent.type == "if_statement" and node == parent.child_by_field_name("consequence"))
                or parent.type == "case_statement"):
            if not node.start_byte <= outer.start_byte < node.end_byte:
                return True
        node = parent
    return False


class _Analyser:

    def __init__(self, collected: _Collector, filename: str, source: bytes):
        self.file = collected
        self.filename = filename
        self.source = source
        self.ascii = source.isascii()
        self.findings: list[CryptoFinding] = []
        self.calls = sorted(map(_without_prefix, collected.calls), key=_start)

        self.resolved: dict[tuple, object] = {}
        self.key_algorithms: dict[tuple, Optional[Algorithm]] = {}
        self.context_algorithms: dict[tuple, Optional[Algorithm]] = {}

        # Calls grouped by function, and by function and first argument.
        self.by_scope: dict[int, list[_Call]] = {}
        self.by_receiver: dict[tuple, list[_Call]] = {}
        self.by_target: dict[tuple, list[_Call]] = {}
        self.made_keys: dict[tuple, list[_Call]] = {}
        self.contexts: dict[int, list[_Call]] = {}
        self.by_name: dict[tuple, list[_Call]] = {}         # function, called name
        self.for_other_things: set[int] = set()             # functions with HMAC, HKDF
        self.readers: dict[tuple, list[_Call]] = {}         # EC keys filled by a reader
        self.started: set[tuple] = set()
        self.first_work: dict[tuple, _Call] = {}
        self.described: dict[int, Optional[Algorithm]] = {}
        for call in self.calls:
            scope = id(call.scope)
            self.by_scope.setdefault(scope, []).append(call)
            self.by_name.setdefault((scope, call.name), []).append(call)
            if call.name in MAC_KEYS or re.search(r"hkdf|tls1_prf|scrypt", call.name):
                self.for_other_things.add(scope)
            if (READS_KEY.search(call.name)
                    and not call.name.startswith(("EC_", "EVP_", "SSL_", "BN_"))):
                for name in set(map(_variable, call.arguments)) - {None}:
                    self.readers.setdefault((scope, name), []).append(call)
            if call.name in STARTS_WORK:
                self.started |= {(scope, STARTS_WORK[call.name], r) for r in (call.receiver, None)}
            if call.name in WORK_STEPS:
                self.first_work.setdefault((scope, WORK_STEPS[call.name], call.receiver), call)
            if call.receiver:
                self.by_receiver.setdefault((scope, call.receiver), []).append(call)
            if call.target:
                self.by_target.setdefault((scope, call.target), []).append(call)
            if call.name in CTX_CREATORS:
                self.contexts.setdefault(scope, []).append(call)
            if call.name in KEY_MAKERS and len(call.arguments) > 1:
                made = _variable(call.arguments[-1 if call.name == "EVP_PKEY_generate" else 1])
                self.made_keys.setdefault((scope, made), []).append(call)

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
                self._raw_key(call)
            elif name in STEPS_WITHOUT_CREATOR:
                self._loose_step(call)
            elif name in CTX_OPERATIONS:
                self._context_operation(call, CTX_OPERATIONS[name])
            elif name in KEY_OPERATIONS:
                self._key_operation(call)
            elif name in WORK_STEPS:
                self._work_step(call)
            elif name in GROUP_SETTERS:
                self._groups(call)
            elif name in RSA_PADDING_SHOWS_RSA:
                self._padded(call)

        for node, text in self.file.strings:
            key = find_private_key(text)
            if key:
                kind = "encrypted " if key.primitive == UNKNOWN_ALGORITHM else key.primitive + " "
                self._add(node, key.primitive, "PEM", None, key.curve,
                          f"{kind}private key in a string",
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
        """
        The algorithm in EVP_PKEY_RSA, NID_X25519, GNUTLS_PK_RSA or "RSA".
        NOT_VULNERABLE for something else, None if the code does not show it.
        """
        if position >= len(call.arguments):
            return None
        return self._algorithm_of(call.arguments[position], call.scope,
                                  RULES.get(call.name, Rule("", "")).library)

    def _algorithm_of(self, node, scope: _Scope, library: str = "OpenSSL",
                      depth: int = 0) -> Optional[Algorithm]:
        value = self._resolve(node, scope)
        if isinstance(value, tuple):
            kind, text = value
            if library != "OpenSSL":
                # A lower-case name is a variable that comes from elsewhere.
                return algorithm_in(text) if text == text.upper() or kind == "string" else None
            if kind == "name":
                prefix = next((p for p in ("EVP_PKEY_", "NID_") if text.startswith(p)), None)
                if prefix is None:
                    return None
                text = text[len(prefix):]
            return ALGORITHMS.get(text.upper(), NOT_VULNERABLE)

        # Not one value.  All the possible ones may still be the same algorithm.
        node = _unwrap(node)
        if node is None or depth > 2:
            return None
        if node.type == "conditional_expression":
            options = [node.child_by_field_name("consequence"),
                       node.child_by_field_name("alternative")]
        elif node.type == "identifier":
            options = scope.names.get(_text(node), ())
        else:
            return None
        found = {option and self._algorithm_of(option, scope, library, depth + 1)
                 for option in options}
        if not found or None in found or NOT_VULNERABLE in found:
            return None
        return _same_primitive(found)

    # ---- calls whose name says what they do

    def _named(self, call: _Call, rule: Rule):
        if rule.library != "OpenSSL" and call.name in self.file.defined:
            return          # the project's own function with the same name
        size, curve = self._integer(call, rule.size_arg), self._curve(call, rule.curve_arg)
        primitive, purpose = rule.primitive, rule.purpose
        curve = curve or rule.curve

        if rule.key_arg is not None and (
                rule.key_arg >= len(call.arguments) or _is_null(call.arguments[rule.key_arg])):
            return          # SSL_CTX_set_tmp_dh(ctx, NULL) removes a key

        if primitive == UNKNOWN_ALGORITHM or rule.only_if_known:
            found = self._algorithm_for(call, rule)
            if found == NOT_VULNERABLE or (found is None and rule.only_if_known):
                return
            if found is None and (
                    rule.library == "PKCS#11" and self._other_purpose(call)
                    or any(POST_QUANTUM.search(_text(a)[:MAX_NAME_BYTES]) for a in call.arguments)):
                return
            if found:
                primitive, curve = found.primitive, curve or found.curve
                size = size or found.size
                if purpose == UNKNOWN:
                    purpose = found.purpose
            elif "Parameters" in call.name and self._called(
                    call, "SSL_CTX_set_tmp_dh", "SSL_CTX_set0_tmp_dh_pkey", "SSL_set0_tmp_dh_pkey"):
                primitive, purpose = "DH", KEM
        if call.name in ("->C_Sign", "->C_Verify") and self._called(call, call.name + "Init"):
            return          # reported where the operation starts
        if rule.usage == LOAD and COPIES.search(call.scope.title):
            return
        usage = rule.usage
        if usage == ENC and primitive in ("ECC", "DH"):
            usage = KEX     # gcry_pk_encrypt(point, scalar, key) is how ECDH is done there
        if call.name == "DH_new_by_nid":
            size = self._group_size(call)
        self._add(call.node, primitive, rule.library, size, curve,
                  f"{call.name.removeprefix('->')}(...)", usage, purpose)

    def _called(self, call: _Call, *names: str) -> list[_Call]:
        """Calls to these functions in the same function as `call`."""
        return [c for name in names for c in self.by_name.get((id(call.scope), name), ())]

    def _algorithm_for(self, call: _Call, rule: Rule) -> Optional[Algorithm]:
        """Look for the algorithm of a call that can work with several."""
        if rule.algorithm_arg is not None:
            found = self._algorithm(call, rule.algorithm_arg)
            if found:
                return found
        if rule.key_arg is not None:
            return self._key_algorithm(call.scope, _variable(call.arguments[rule.key_arg]))
        if call.name in SETUP:
            shared, earlier, position = SETUP[call.name]
            if shared < len(call.arguments):
                variable = _variable(call.arguments[shared])
                found = {self._algorithm_of(c.arguments[position], c.scope, "any")
                         for c in self._called(call, earlier)
                         if position < len(c.arguments)
                         and variable and variable in (c.receiver, c.target)}
                return _same_primitive(found) if found and None not in found else None
        if rule.library == "libgcrypt":
            return self._gcrypt_key(call)
        if rule.library == "PKCS#11":
            return self._mechanism(call)
        return None

    def _gcrypt_key(self, call: _Call) -> Optional[Algorithm]:
        def described(c: _Call, pattern):
            for argument in c.arguments[1:4]:
                value = self._resolve(argument, c.scope)
                if isinstance(value, tuple) and value[0] == "string":
                    match = pattern.search(value[1])
                    if match:
                        return algorithm_in(match.group(1))
            return None

        if call.name.startswith("gcry_sexp"):
            return described(call, GCRYPT_KEY)
        scope = id(call.scope)
        if scope not in self.described:
            found = {described(c, GCRYPT_ANY) for c in self._called(
                call, "gcry_sexp_build", "gcry_sexp_sscan", "gcry_sexp_new")} - {None}
            self.described[scope] = _same_primitive(found) if found else None
        return self.described[scope]

    def _mechanism(self, call: _Call) -> Optional[Algorithm]:
        """PKCS#11: CK_MECHANISM m = {CKM_RSA_PKCS, ...} or m.mechanism = CKM_..."""
        name = _variable(call.arguments[1]) if len(call.arguments) > 1 else None
        if name is None:
            return None
        # `= {CKM_RSA_PKCS, NULL, 0}` is recorded as its first value.  An empty
        # start such as {0} says nothing: the field is filled later.
        names = call.scope.names
        values = [v for v in names.get(name, ()) if v is not None and not _is_null(v)]
        for field in (f"{name}.mechanism", f"{name}->mechanism"):
            values += names.get(field, ())
        found = {value and self._algorithm_of(value, call.scope, "PKCS#11") for value in values}
        return _same_primitive(found) if found and None not in found else None

    def _group_size(self, call: _Call) -> Optional[int]:
        """The size in NID_ffdhe2048 or NID_modp_2048."""
        value = self._resolve(call.arguments[0], call.scope) if call.arguments else None
        size = re.search(r"(?:ffdhe|modp_)(\d+)$", value[1]) if isinstance(value, tuple) else None
        return int(size.group(1)) if size else None

    def _groups(self, call: _Call):
        """TLS key exchange groups.  Groups with ML-KEM are already safe."""
        value = self._resolve(call.arguments[1], call.scope) if len(call.arguments) > 1 else None
        if not (isinstance(value, tuple) and value[0] == "string"):
            self._add(call.node, UNKNOWN_ALGORITHM, "OpenSSL", None, None,
                      f"{call.name}(...)", KEX, KEM)
            return
        groups = [g.strip("*?- ") for g in re.split(r"[:/]", value[1]) if g.strip("*?- ")]
        classical = [g for g in groups if "MLKEM" not in g.upper()]
        if classical:
            finite = all(g.lower().startswith("ffdhe") for g in classical)
            self._add(call.node, "DH" if finite else "ECC", "OpenSSL", None,
                      None if finite else ":".join(classical)[:80], f"{call.name}(...)", KEX, KEM)

    def _padded(self, call: _Call):
        """BCryptEncrypt and its relatives, when asked for RSA padding."""
        position = RSA_PADDING_SHOWS_RSA[call.name]
        if position < len(call.arguments) and re.search(
                r"PAD_(?:PKCS1|OAEP)|PADDING_OAEP", _text(call.arguments[position])[:200]):
            self._add(call.node, "RSA", "Windows", None, None, f"{call.name}(...)", ENC, KEM)

    def _curve_key(self, call: _Call):
        """EC_KEY_new_by_curve_name: a new key, or room for a loaded one?"""
        later = {c.name for c in self._later_calls(call, CURVE_CREATORS)}
        # The key may also be filled by the project's own reading function.
        readers = self.readers.get((id(call.scope), call.target), ()) if call.target else ()
        later |= {c.name for c in readers[-1:] if c.start > call.start}
        loads = "EC_KEY_generate_key" not in later and any(
            name in EC_KEY_SETTERS or READS_KEY.search(name)
            and not name.startswith(("EC_", "EVP_", "SSL_", "BN_")) for name in later)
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
        found = self._algorithm(call, 2) or Algorithm(UNKNOWN_ALGORITHM, None, UNKNOWN)
        if found != NOT_VULNERABLE:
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
        if found == NOT_VULNERABLE:
            return
        later = self._later_calls(call, CTX_CREATORS)
        names = {c.name for c in later}
        usage = next((u for u, steps in CTX_USAGE if names & steps), None)
        if found is None:
            found = self._from_settings(later)
            if found is None:
                if usage is None or self._other_purpose(call):
                    return      # an operation on it is reported by itself
                found = Algorithm(UNKNOWN_ALGORITHM, None, UNKNOWN)
        if usage != LOAD and not names & {"EVP_PKEY_keygen_init", "EVP_PKEY_keygen"} and (
                self._called(call, "EVP_PKEY_set1_encoded_public_key",
                             "EVP_PKEY_set1_tls_encodedpoint")):
            usage = LOAD        # an empty key on this curve, filled with a received one

        sizes = {self._integer(c, 1) for c in later
                 if SIZE_SETTERS.get(c.name) == found.primitive}
        curves = {self._curve(c, 1) for c in later
                  if found.primitive == "ECC" and c.name in CURVE_SETTERS}
        self._report(call, found, usage or GEN,
                     sizes.pop() if len(sizes) == 1 else None,
                     curves.pop() if len(curves) == 1 else None)

    @staticmethod
    def _from_settings(calls) -> Optional[Algorithm]:
        """Asking for an RSA key size shows that the context is for RSA."""
        found = {SIZE_SETTERS.get(c.name) or ("ECC" if c.name in CURVE_SETTERS else None)
                 for c in calls} - {None}
        if len(found) != 1:
            return None
        primitive = found.pop()
        return ALGORITHMS["EC" if primitive == "ECC" else primitive]

    def _loose_step(self, call: _Call):
        """
        Generating or filling a key with a context that was not created by
        name in this function.  Several steps on one context are one finding.
        """
        key = (id(call.scope), call.receiver)
        usage = STEPS_WITHOUT_CREATOR[call.name]
        creators = self.by_target.get(key, ())
        steps = [c for c in self.by_receiver.get(key, ())
                 if STEPS_WITHOUT_CREATOR.get(c.name) == usage]
        if (any(c.name in CTX_CREATORS for c in creators) or (steps and steps[0] is not call)
                or (not call.receiver and self.contexts.get(id(call.scope)))):
            return
        settings = self.by_receiver.get(key, ())
        found = self._from_settings(settings) or self._context_algorithm(call)
        if found == NOT_VULNERABLE or (found is None and self._other_purpose(call)):
            return
        found = found or Algorithm(UNKNOWN_ALGORITHM, None, UNKNOWN)
        sizes = {self._integer(c, 1) for c in settings
                 if SIZE_SETTERS.get(c.name) == found.primitive}
        curves = {self._curve(c, 1) for c in settings
                  if found.primitive == "ECC" and c.name in CURVE_SETTERS}
        self._report(call, found, usage, sizes.pop() if len(sizes) == 1 else None,
                     curves.pop() if len(curves) == 1 else None)

    def _raw_key(self, call: _Call):
        found = self._algorithm(call, RAW_KEY_LOADERS[call.name])
        if found is None and not self._other_purpose(call):
            found = Algorithm(UNKNOWN_ALGORITHM, None, UNKNOWN)
        if found and found != NOT_VULNERABLE:
            self._report(call, found, LOAD)

    def _other_purpose(self, call: _Call, key: Optional[str] = None) -> bool:
        """The names around a call show that it is for HMAC, HKDF or ML-KEM."""
        names = (call.scope.title, key or "", call.receiver or "", call.target or "")
        return id(call.scope) in self.for_other_things or any(map(OTHER_PURPOSE.search, names))

    # ---- operations on a key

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
            elif call.name in MAC_KEYS:
                found.add(NOT_VULNERABLE)
            elif rule and rule.usage == LOAD and rule.algorithm_arg is not None:
                found.add(self._algorithm(call, rule.algorithm_arg))
            elif call.name != "EVP_PKEY_new":
                found.add(None)                     # could be anything
        for call in self.made_keys.get((id(scope), variable), ()):
            found.add(self._made_by(call))
        for call in self.by_receiver.get((id(scope), variable), ()):
            if call.name in KEY_WRAPPERS:
                found.add(KEY_WRAPPERS[call.name])
        return self._agree(found, scope, variable)

    def _made_by(self, call: _Call) -> Optional[Algorithm]:
        """The algorithm of the context that EVP_PKEY_keygen(ctx, &key) uses."""
        found = {self._algorithm(c, CTX_CREATORS[c.name])
                 for c in self.by_target.get((id(call.scope), call.receiver), ())
                 if c.name in CTX_CREATORS}
        return found.pop() if len(found) == 1 else None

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

    def _context_operation(self, call: _Call, usage: str):
        self._operation(call, self._context_algorithm(call), usage)

    def _context_algorithm(self, call: _Call) -> Optional[Algorithm]:
        key = (id(call.scope), call.receiver)
        if key not in self.context_algorithms:
            self.context_algorithms[key] = self._find_context_algorithm(call, key)
        return self.context_algorithms[key]

    def _find_context_algorithm(self, call: _Call, key: tuple) -> Optional[Algorithm]:
        found = set()
        for creator in self.by_target.get(key, ()):
            if creator.name in CTX_FROM_KEY:
                position = CTX_FROM_KEY[creator.name]
                if position < len(creator.arguments):
                    found.add(self._key_algorithm(
                        call.scope, _variable(creator.arguments[position])))
            elif creator.name in CTX_CREATORS:
                if self._algorithm(creator, CTX_CREATORS[creator.name]):
                    return NOT_VULNERABLE       # or already reported at its creation
                found.add(None)
            else:
                found.add(None)
        algorithm = self._agree(found, call.scope, key[1]) if key[1] else None
        if algorithm is None and any(
                c.name in RSA_ONLY_SETTINGS and not _inside_branch(c.node, call.node)
                for c in self.by_receiver.get(key, ())):
            algorithm = ALGORITHMS["RSA"]
        return algorithm

    def _key_operation(self, call: _Call):
        position = KEY_OPERATIONS[call.name]
        if position >= len(call.arguments) or _is_null(call.arguments[position]):
            return
        key = _variable(call.arguments[position])
        self._operation(call, self._key_algorithm(call.scope, key), SIGN, key)

    def _work_step(self, call: _Call):
        """EVP_PKEY_sign(ctx, ...) where another function started the operation."""
        usage = WORK_STEPS[call.name]
        key = (id(call.scope), usage, call.receiver)
        # Asking for the length comes first; only one of the two calls counts.
        if key not in self.started and self.first_work[key] is call:
            digest = call.name.startswith("EVP_Digest")
            self._operation(call, None if digest else self._context_algorithm(call), usage)

    def _operation(self, call: _Call, algorithm: Optional[Algorithm], usage: str,
                   key: Optional[str] = None):
        if algorithm is None:
            if self._other_purpose(call, key):
                return
            # Only RSA keys can encrypt.
            algorithm = Algorithm("RSA" if usage == ENC else UNKNOWN_ALGORITHM, None, UNKNOWN)
        if algorithm != NOT_VULNERABLE and usage in POSSIBLE_USAGES[algorithm.primitive]:
            self._report(call, algorithm._replace(purpose=PURPOSE_OF_USAGE[usage]), usage)

    # ---- reporting

    def _report(self, call: _Call, algorithm: Algorithm, usage: str,
                key_size: Optional[int] = None, curve: Optional[str] = None):
        detail = "..."
        if (algorithm.primitive != UNKNOWN_ALGORITHM
                and (call.name in CTX_CREATORS or call.name in RAW_KEY_LOADERS)):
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

def _starting_points(text: str) -> list[int]:
    """Where the names in STARTING_POINTS and pasted keys are."""
    found = []
    for keyword in KEYWORDS:
        at = text.find(keyword)
        while at != -1:
            while at and (text[at - 1].isalnum() or text[at - 1] == "_"):
                at -= 1                         # back to the start of the word
            word = WORD.match(text, at)
            name = word.group()
            if name in STARTING_POINTS or name.removeprefix("wolfSSL_") in STARTING_POINTS:
                found.append(at)
            at = text.find(keyword, word.end())
    at = text.find("PRIVATE KEY")
    while at != -1:
        found.append(at)
        at = text.find("PRIVATE KEY", at + 1)
    return found


def _starts(text: str, source: bytes) -> list[int]:
    """
    Byte positions of the starting points.  A #define counts as well: it can
    hold a key size, and one inside a function is valid for the whole file.
    """
    found = _starting_points(text)
    found += [m.start() for m in re.finditer(r"#[ \t]*define\b", text)]
    if not source.isascii():        # characters before a position, in bytes
        last = size = 0
        for i, at in enumerate(sorted(found)):
            size += len(text[last:at].encode("utf-8", "replace"))
            found[i], last = size, at
    return sorted(found)


def scan_cpp_ast(source_code: str, filename: str = "submitted.cpp") -> list[CryptoFinding]:
    """Scan C or C++ text.  Files named *.c use the C grammar."""

    if not _starting_points(source_code):
        return []

    text = blank_disabled_code(source_code)
    source = text.encode("utf-8", "replace")
    parser = Parser(_language("c" if filename.lower().endswith(".c") else "cpp"))
    tree = parser.parse(source)
    collected = _Collector(tree.root_node, _starts(text, source))
    return _Analyser(collected, filename, source).run()
