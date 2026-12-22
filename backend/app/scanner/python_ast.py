"""
Static scanner for quantum-vulnerable public-key cryptography in Python.

The source is parsed into a syntax tree with the standard `ast` module and is
never executed.  Two libraries are understood: `cryptography` and PyCryptodome.

How it works:

1. `_Collector` walks the tree once and writes down every import, assignment,
   call and string, and which function each belongs to.
2. `CryptoScanner` turns each called name into its full library path using the
   imports, and looks that path up in the tables below.
3. Calls such as `key.sign(...)` do not name an algorithm.  They are reported
   only when the file shows that `key` is an RSA, EC, DSA or DH key.
"""

import ast
import json
import sys
from dataclasses import asdict, dataclass
from typing import NamedTuple, Optional

from app.scanner.pem import find_private_key


@dataclass
class CryptoFinding:
    file: str
    line: int
    column: int

    # "RSA", "ECC", "DH", "DSA", or "UNKNOWN" when a public-key key is loaded
    # but the code does not show which algorithm the key file holds.
    primitive: str
    library: str
    key_size: Optional[int]
    curve: Optional[str]
    quantum_vulnerable: bool
    evidence: str

    # What the code does with the algorithm: "key_generation", "key_loading",
    # "signing", "key_exchange", "encryption" or "hardcoded_key".
    usage: str = "key_generation"

    # What the key is for, which decides its replacement:
    # "key_establishment" (ML-KEM), "signature" (ML-DSA) or "unknown".
    purpose: str = "unknown"


# ----------------------------------------------------------------------
# Library knowledge
# ----------------------------------------------------------------------

ASYM = "cryptography.hazmat.primitives.asymmetric."
SERIAL = "cryptography.hazmat.primitives.serialization."
PYCA, PYCRYPTO = "cryptography", "PyCryptodome"

KEM, SIG, UNKNOWN = "key_establishment", "signature", "unknown"
GEN, LOAD, SIGN, KEX, ENC = (
    "key_generation", "key_loading", "signing", "key_exchange", "encryption"
)
PURPOSE_OF_USAGE = {SIGN: SIG, KEX: KEM, ENC: KEM}


class Rule(NamedTuple):
    primitive: str
    usage: str
    purpose: str = UNKNOWN
    size: Optional[tuple] = None        # (position, keyword name)
    curve: Optional[tuple] = None       # (position, keyword name)
    fixed_curve: Optional[str] = None


RULES: dict[str, Rule] = {
    # -------------------------------------------------- cryptography
    ASYM + "rsa.generate_private_key": Rule("RSA", GEN, size=(1, "key_size")),
    ASYM + "ec.generate_private_key": Rule("ECC", GEN, curve=(0, "curve")),
    ASYM + "dsa.generate_private_key": Rule("DSA", GEN, SIG, size=(0, "key_size")),
    ASYM + "dsa.generate_parameters": Rule("DSA", GEN, SIG, size=(0, "key_size")),
    ASYM + "dh.generate_parameters": Rule("DH", GEN, KEM, size=(1, "key_size")),
    ASYM + "rsa.RSAPrivateNumbers": Rule("RSA", LOAD),
    ASYM + "rsa.RSAPublicNumbers": Rule("RSA", LOAD),
    ASYM + "ec.derive_private_key": Rule("ECC", LOAD, curve=(1, "curve")),
    ASYM + "ec.EllipticCurvePrivateNumbers": Rule("ECC", LOAD),
    ASYM + "ec.EllipticCurvePublicNumbers": Rule("ECC", LOAD, curve=(2, "curve")),
    ASYM + "ec.EllipticCurvePublicKey.from_encoded_point":
        Rule("ECC", LOAD, curve=(0, "curve")),
    ASYM + "dsa.DSAPrivateNumbers": Rule("DSA", LOAD, SIG),
    ASYM + "dsa.DSAPublicNumbers": Rule("DSA", LOAD, SIG),
    ASYM + "dh.DHPrivateNumbers": Rule("DH", LOAD, KEM),
    ASYM + "dh.DHPublicNumbers": Rule("DH", LOAD, KEM),
    ASYM + "dh.DHParameterNumbers": Rule("DH", LOAD, KEM),
    SERIAL + "load_pem_parameters": Rule("DH", LOAD, KEM),
    SERIAL + "load_der_parameters": Rule("DH", LOAD, KEM),
    # -------------------------------------------------- PyCryptodome
    "Crypto.PublicKey.RSA.generate": Rule("RSA", GEN, size=(0, "bits")),
    "Crypto.PublicKey.DSA.generate": Rule("DSA", GEN, SIG, size=(0, "bits")),
    "Crypto.PublicKey.ECC.generate": Rule("ECC", GEN, curve=(None, "curve")),
    "Crypto.PublicKey.RSA.import_key": Rule("RSA", LOAD),
    "Crypto.PublicKey.RSA.importKey": Rule("RSA", LOAD),
    "Crypto.PublicKey.RSA.construct": Rule("RSA", LOAD),
    "Crypto.PublicKey.DSA.import_key": Rule("DSA", LOAD, SIG),
    "Crypto.PublicKey.DSA.importKey": Rule("DSA", LOAD, SIG),
    "Crypto.PublicKey.DSA.construct": Rule("DSA", LOAD, SIG),
    "Crypto.PublicKey.ECC.import_key": Rule("ECC", LOAD, curve=(None, "curve_name")),
    "Crypto.PublicKey.ECC.construct": Rule("ECC", LOAD, curve=(None, "curve")),
    "Crypto.Signature.pkcs1_15.new": Rule("RSA", SIGN, SIG),
    "Crypto.Signature.pss.new": Rule("RSA", SIGN, SIG),
    "Crypto.Signature.PKCS1_v1_5.new": Rule("RSA", SIGN, SIG),
    "Crypto.Signature.PKCS1_PSS.new": Rule("RSA", SIGN, SIG),
    "Crypto.Signature.eddsa.new": Rule("ECC", SIGN, SIG),
    "Crypto.Cipher.PKCS1_OAEP.new": Rule("RSA", ENC, KEM),
    "Crypto.Cipher.PKCS1_v1_5.new": Rule("RSA", ENC, KEM),
    "Crypto.Protocol.DH.key_agreement": Rule("ECC", KEX, KEM),
}

# Modern curves have one class per key, and the class name is the curve.
for _module, _curve, _purpose in (
    ("x25519", "X25519", KEM), ("x448", "X448", KEM),
    ("ed25519", "Ed25519", SIG), ("ed448", "Ed448", SIG),
):
    _path = f"{ASYM}{_module}.{_curve}"
    _load = Rule("ECC", LOAD, _purpose, fixed_curve=_curve)
    RULES[_path + "PrivateKey.generate"] = _load._replace(usage=GEN)
    RULES[_path + "PrivateKey.from_private_bytes"] = _load
    RULES[_path + "PublicKey.from_public_bytes"] = _load

# These load any algorithm.  The file may show which one it is; otherwise the
# finding is reported with this primitive, so that a person checks the key.
UNKNOWN_ALGORITHM = "UNKNOWN"
GENERIC_LOADERS = {
    SERIAL + name for name in (
        "load_pem_private_key", "load_der_private_key", "load_ssh_private_key",
        "load_pem_public_key", "load_der_public_key", "load_ssh_public_key",
    )
}

# The algorithm of a key class, from the module that defines the class.
MODULE_KEYS = {
    ASYM + "rsa": ("RSA", None), ASYM + "ec": ("ECC", None),
    ASYM + "dsa": ("DSA", None), ASYM + "dh": ("DH", None),
    ASYM + "x25519": ("ECC", "X25519"), ASYM + "x448": ("ECC", "X448"),
    ASYM + "ed25519": ("ECC", "Ed25519"), ASYM + "ed448": ("ECC", "Ed448"),
    "Crypto.PublicKey.RSA": ("RSA", None), "Crypto.PublicKey.DSA": ("DSA", None),
    "Crypto.PublicKey.ECC": ("ECC", None),
}

# Pasted snippets often leave the imports out, so these three names keep their
# usual meaning unless the file gives them another one.
DEFAULT_NAMES = {
    "RSA": "Crypto.PublicKey.RSA",
    "ec": ASYM + "ec",
    "rsa": ASYM + "rsa",
}

# Methods whose result belongs to the same key as the object they are called on.
SAME_KEY_METHODS = {
    "public_key", "publickey", "private_key", "generate_private_key", "parameters",
}

METHOD_USAGE = {
    "sign": SIGN, "verify": SIGN, "encrypt": ENC, "decrypt": ENC, "exchange": KEX,
}

CURVE_PURPOSE = {
    "x25519": KEM, "curve25519": KEM, "x448": KEM, "curve448": KEM,
    "ed25519": SIG, "ed448": SIG,
}

SCHEMES = {
    "ec.ECDSA", "ec.ECDH", "padding.PSS", "padding.PKCS1v15", "padding.OAEP",
}

MAX_DEPTH = 8       # how far a name is followed through assignments
MAX_KEY_SIZE = 1_000_000    # a larger number is not a real key size


class KeyType(NamedTuple):
    primitive: str
    curve: Optional[str]
    library: str
    size: Optional[int] = None


# ----------------------------------------------------------------------
# Step 1: write down what the file contains
# ----------------------------------------------------------------------

class _Scope:
    """Names bound in one module, class or function."""

    def __init__(self, parent: Optional["_Scope"], kind: str):
        self.parent = parent
        self.kind = kind                                  # module/class/function
        self.names: dict[str, list] = {}                  # None = unknown value
        self.annotations: dict[str, list[ast.expr]] = {}
        self.instance_checks: dict[str, list[tuple]] = {}   # (class, scope)
        self.uses: dict[str, set[tuple[str, str]]] = {}   # (primitive, usage)
        self.global_names: set[str] = set()
        self.rebound: set[str] = set()      # changed by a function inside this one
        self.returns: Optional[ast.expr] = None
        self.subclasses: list["_Scope"] = []

    def values(self, name: str) -> list[tuple]:
        """
        Every (value, scope) assigned to a name.  For a class this includes
        subclasses in the same file, because `self.curve` may mean theirs.
        """
        found, waiting, seen = [], [self], set()
        while waiting:
            scope = waiting.pop()
            if id(scope) not in seen:
                seen.add(id(scope))
                found += [(value, scope) for value in scope.names.get(name, ())]
                waiting += scope.subclasses
        return found

    def bind(self, name: str, value: Optional[ast.expr]):
        scope = self
        if name in self.global_names:
            while scope.parent:
                scope = scope.parent
        scope.names.setdefault(name, []).append(value)

    def find(self, name: str) -> Optional["_Scope"]:
        """The scope that binds `name`, following Python's lookup rules."""
        scope: Optional[_Scope] = self
        while scope:
            if name in scope.names and (scope is self or scope.kind != "class"):
                return scope
            scope = scope.parent
        return None

    def enclosing_class(self) -> Optional["_Scope"]:
        scope: Optional[_Scope] = self
        while scope and scope.kind != "class":
            scope = scope.parent
        return scope


class _Collector(ast.NodeVisitor):

    def __init__(self):
        self.scope = _Scope(None, "module")
        self.imports: dict[str, str] = {}
        self.calls: list[tuple[ast.Call, _Scope]] = []
        self.written_in: dict[int, _Scope] = {}           # id(value) -> scope
        self.strings: list[tuple[ast.Constant, str]] = []
        self.assigned_to: dict[int, ast.expr] = {}        # id(value) -> target
        self.returned: set[int] = set()
        self.classes: dict[str, _Scope] = {}

    # ---- imports

    def visit_Import(self, node):
        for alias in node.names:
            if alias.asname:
                self.imports[alias.asname] = alias.name
            else:
                first = alias.name.split(".")[0]
                self.imports[first] = first

    def visit_ImportFrom(self, node):
        # "from . import x" is the project's own code, not the library.
        module = "." if node.level else node.module
        for alias in node.names:
            self.imports[alias.asname or alias.name] = f"{module}.{alias.name}"

    # ---- scopes

    def _function(self, node):
        arguments = node.args
        for item in (*getattr(node, "decorator_list", ()), *arguments.defaults,
                     *(d for d in arguments.kw_defaults if d)):
            self.visit(item)

        outer, self.scope = self.scope, _Scope(self.scope, "function")
        self.scope.returns = getattr(node, "returns", None)

        for argument in (*arguments.posonlyargs, *arguments.args,
                         *arguments.kwonlyargs, arguments.vararg, arguments.kwarg):
            if argument is not None:
                self.scope.bind(argument.arg, None)
                if argument.annotation:
                    self.scope.annotations[argument.arg] = [argument.annotation]

        if isinstance(node, ast.Lambda):
            self.visit(node.body)
        else:
            self._body(node.body)
        self.scope = outer

    def visit_FunctionDef(self, node):
        self.scope.bind(node.name, None)
        self._function(node)

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = _function

    def visit_ClassDef(self, node):
        self.scope.bind(node.name, None)
        for item in (*node.decorator_list, *node.bases, *node.keywords):
            self.visit(item)
        outer, self.scope = self.scope, _Scope(self.scope, "class")
        for base in node.bases:
            # A base class is always defined earlier, so this cannot loop.
            if isinstance(base, ast.Name) and base.id in self.classes:
                self.classes[base.id].subclasses.append(self.scope)
        self.classes[node.name] = self.scope
        self._body(node.body)
        self.scope = outer

    def visit_Module(self, node):
        self._body(node.body)

    def _body(self, statements):
        for statement in statements:
            # A bare string is documentation, not data.
            if (isinstance(statement, ast.Expr)
                    and isinstance(statement.value, ast.Constant)):
                continue
            self.visit(statement)

    # ---- assignments

    def _bind_target(self, target, value):
        # self.key = key: the class holds self.key, but `key` belongs to the
        # method where this is written.
        if value is not None:
            self.written_in[id(value)] = self.scope
        if isinstance(target, ast.Name):
            self.scope.bind(target.id, value)
        elif _is_self_attribute(target):
            owner = self.scope.enclosing_class()
            if owner:
                owner.bind(target.attr, value)
        elif isinstance(target, ast.Starred):
            self._bind_target(target.value, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            values = [None] * len(target.elts)
            if (isinstance(value, (ast.Tuple, ast.List))
                    and len(value.elts) == len(values)
                    and not any(isinstance(item, ast.Starred)
                                for item in (*value.elts, *target.elts))):
                values = value.elts
            for item, item_value in zip(target.elts, values):
                self._bind_target(item, item_value)

    def visit_Assign(self, node):
        for target in node.targets:
            self._bind_target(target, node.value)
            self.assigned_to[id(node.value)] = target
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if isinstance(node.target, ast.Name):
            self.scope.names.setdefault(node.target.id, [])
            self.scope.annotations.setdefault(
                node.target.id, []).append(node.annotation)
        if node.value is not None:
            self._bind_target(node.target, node.value)
            self.assigned_to[id(node.value)] = node.target
        self.generic_visit(node)

    def visit_NamedExpr(self, node):
        self._bind_target(node.target, node.value)
        self.assigned_to[id(node.value)] = node.target
        self.generic_visit(node)

    def _unknown_target(self, node):
        self._bind_target(node.target, None)
        self.generic_visit(node)

    visit_AugAssign = _unknown_target
    visit_For = _unknown_target
    visit_AsyncFor = _unknown_target
    visit_comprehension = _unknown_target

    def visit_withitem(self, node):
        if node.optional_vars:
            self._bind_target(node.optional_vars, None)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.name:
            self.scope.bind(node.name, None)
        self.generic_visit(node)

    def visit_Global(self, node):
        self.scope.global_names.update(node.names)

    def visit_Nonlocal(self, node):
        scope: Optional[_Scope] = self.scope
        while scope:
            scope.rebound.update(node.names)
            scope = scope.parent

    def visit_Return(self, node):
        if node.value is not None:
            self.returned.add(id(node.value))
        self.generic_visit(node)

    # ---- calls and strings

    def visit_Call(self, node):
        self.calls.append((node, self.scope))
        if (isinstance(node.func, ast.Name) and node.func.id == "isinstance"
                and len(node.args) == 2):
            name, owner = _variable(node.args[0], self.scope)
            if owner:
                classes = node.args[1]
                owner.instance_checks.setdefault(name, []).extend(
                    (item, self.scope) for item in (
                        classes.elts if isinstance(classes, ast.Tuple) else [classes]))
        self.generic_visit(node)

    def visit_Constant(self, node):
        text = node.value
        if isinstance(text, bytes):
            text = text.decode("latin-1")
        if isinstance(text, str) and "PRIVATE KEY" in text:
            self.strings.append((node, text))


def _is_self_attribute(node) -> bool:
    return (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id in ("self", "cls"))


def _variable(node, scope: _Scope) -> tuple[Optional[str], Optional[_Scope]]:
    """The name behind `key` or `self.key`, and the scope that holds it."""
    if isinstance(node, ast.Name):
        return node.id, scope.find(node.id)
    if _is_self_attribute(node):
        return node.attr, scope.enclosing_class()
    return None, None


# ----------------------------------------------------------------------
# Steps 2 and 3: decide which calls are quantum-vulnerable cryptography
# ----------------------------------------------------------------------

class CryptoScanner:
    """Usage: scanner.visit(tree), then read scanner.findings."""

    def __init__(self, filename: str):
        self.filename = filename
        self.findings: list[CryptoFinding] = []
        self.file = _Collector()
        self._known: dict[tuple, object] = {}       # answers already worked out

    def visit(self, tree: ast.AST):
        self.file.visit(tree)

        self._scan_operations()
        self._scan_named_calls()

        for node, text in self.file.strings:
            key = find_private_key(text)
            if key:
                self._report(node, key.primitive, "PEM", None, key.curve,
                             f"{key.primitive} private key in a string",
                             "hardcoded_key", key.purpose)

        self.findings.sort(key=lambda f: (f.line, f.column))

    # ---- following names and values

    def _path(self, node, scope: _Scope, depth: int = 0) -> Optional[str]:
        """Full library path of a name, for example 'Crypto.PublicKey.RSA'."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name) or depth > MAX_DEPTH:
            return None

        owner = scope.find(node.id)
        base = self.file.imports.get(node.id)
        if base is None or (owner and owner.kind != "module"):
            if owner:
                # An alias such as `gen = RSA.generate`.
                values = owner.names[node.id]
                if len(values) != 1 or not isinstance(
                        values[0], (ast.Name, ast.Attribute)):
                    return None
                base = self._path(values[0], owner, depth + 1)
            else:
                base = DEFAULT_NAMES.get(node.id)
        if base is None:
            return None

        if base.split(".")[0] == "Cryptodome":      # PyCryptodome's other name
            base = "Crypto" + base[len("Cryptodome"):]
        return ".".join([base, *reversed(parts)])

    def _follow(self, node, scope: _Scope, depth: int, resolve):
        """
        Apply `resolve` to every value assigned to a variable.  The answer is
        used only if all assignments agree; otherwise it is unknown.
        """
        name, owner = _variable(node, scope)
        if owner is None or depth > MAX_DEPTH:
            return None
        # The depth is part of the key because it limits the answer.  It also
        # stops names that refer to each other (a = b; b = a) from looping.
        key = (resolve.__name__, id(owner), name, depth)
        if key not in self._known:
            found = {
                None if value is None else resolve(
                    value, self.file.written_in.get(id(value), holder), depth + 1)
                for value, holder in owner.values(name)
            }
            self._known[key] = found.pop() if len(found) == 1 else None
        return self._known[key]

    def _integer(self, node, scope: _Scope, depth: int = 0) -> Optional[int]:
        if isinstance(node, ast.Constant):
            size = node.value
            return size if type(size) is int and 0 <= size <= MAX_KEY_SIZE else None
        name, owner = _variable(node, scope)
        if owner and name in owner.rebound:
            return None
        return self._follow(node, scope, depth, self._integer)

    def _curve(self, node, scope: _Scope, depth: int = 0) -> Optional[str]:
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        target = node.func if isinstance(node, ast.Call) else node
        path = self._path(target, scope)
        if path and path.startswith(ASYM + "ec."):
            return path.rsplit(".", 1)[1]
        return self._follow(node, scope, depth, self._curve)

    def _scheme(self, node, scope: _Scope, depth: int = 0) -> Optional[str]:
        """'ec.ECDSA', 'padding.PSS', ... if that is what `node` creates."""
        if isinstance(node, ast.Call):
            path = self._path(node.func, scope) or ""
            scheme = path[len(ASYM):] if path.startswith(ASYM) else None
            return scheme if scheme in SCHEMES else None
        return self._follow(node, scope, depth, self._scheme)

    @staticmethod
    def _argument(node: ast.Call, where: Optional[tuple]) -> Optional[ast.expr]:
        if where is None:
            return None
        position, name = where
        for keyword in node.keywords:
            if keyword.arg == name:
                return keyword.value
        if position is not None and position < len(node.args):
            before = node.args[:position + 1]
            if not any(isinstance(item, ast.Starred) for item in before):
                return node.args[position]
        return None

    # ---- which kind of key does an expression hold?

    def _class_type(self, node, scope: _Scope) -> Optional[KeyType]:
        """The key type named by an annotation or an isinstance() check."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except (SyntaxError, ValueError, MemoryError):
                return None
        if (isinstance(node, ast.BinOp) and isinstance(node.right, ast.Constant)
                and node.right.value is None):
            node = node.left                                # X | None
        if (isinstance(node, ast.Subscript)
                and getattr(node.value, "id", getattr(node.value, "attr", ""))
                == "Optional"):
            node = node.slice                               # Optional[X]
        path = self._path(node, scope)
        if path is None:
            return None
        known = MODULE_KEYS.get(path.rpartition(".")[0])
        return KeyType(*known, _library(path)) if known else None

    def _stated_types(self, name: str, owner: _Scope) -> frozenset[KeyType]:
        """Types the file states for a variable, rather than ones we infer."""
        key = ("stated", id(owner), name)
        if key not in self._known:
            stated = {self._class_type(a, owner)
                      for a in owner.annotations.get(name, ())}
            stated |= {self._class_type(c, where)
                       for c, where in owner.instance_checks.get(name, ())}
            self._known[key] = frozenset(stated - {None})
        return self._known[key]

    def _key_type(self, node, scope: _Scope, depth: int = 0) -> Optional[KeyType]:
        if depth > MAX_DEPTH:
            return None

        if isinstance(node, ast.Call):
            path = self._path(node.func, scope)
            rule = RULES.get(path) if path else None
            if rule and rule.usage in (GEN, LOAD):
                return KeyType(rule.primitive, self._rule_curve(node, scope, rule),
                               _library(path),
                               self._integer(self._argument(node, rule.size), scope))
            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr in SAME_KEY_METHODS):
                return self._key_type(node.func.value, scope, depth + 1)
            return None

        name, owner = _variable(node, scope)
        if owner is None:
            return None

        key = ("type", id(owner), name, depth)
        if key not in self._known:
            self._known[key] = self._variable_type(name, owner, depth)
        return self._known[key]

    def _variable_type(self, name, owner, depth) -> Optional[KeyType]:
        types = set(self._stated_types(name, owner))
        if not types:
            for value, holder in owner.values(name):
                if isinstance(value, ast.Constant) and value.value is None:
                    continue                                # key = None, set later
                found = value and self._key_type(
                    value, self.file.written_in.get(id(value), holder), depth + 1)
                if not found:
                    return None                             # could be anything
                types.add(found)
        agreed = _agree(types)
        if agreed and name in owner.rebound:
            return agreed._replace(size=None)
        return agreed

    # ---- key.sign(...), key.exchange(...) and similar

    def _scan_operations(self):
        pending = [
            (node, scope, METHOD_USAGE[node.func.attr])
            for node, scope in self.file.calls
            if getattr(node.func, "attr", None) in METHOD_USAGE
        ]

        # Calls that name a scheme come first.  They also show what a key
        # variable is, which later decides generic loaders and purposes.
        for identify in (self._operation_from_arguments, self._operation_from_key):
            unidentified = []
            for node, scope, usage in pending:
                found = identify(node, scope, usage)
                if found is None:
                    unidentified.append((node, scope, usage))
                    continue
                key, evidence = found
                self._note_use(node.func.value, scope, key.primitive, usage)
                self._report(node, key.primitive, key.library, key.size, key.curve,
                             evidence, usage, PURPOSE_OF_USAGE[usage])
            pending = unidentified

    def _operation_from_arguments(self, node, scope, usage):
        method = node.func.attr
        for argument in (*node.args, *(k.value for k in node.keywords)):
            scheme = self._scheme(argument, scope)
            if scheme is None:
                continue
            if (scheme, usage) in (("ec.ECDSA", SIGN), ("ec.ECDH", KEX)):
                key = self._key_type(node.func.value, scope)
                curve = key.curve if key and key.primitive == "ECC" else None
                return KeyType("ECC", curve, PYCA), f".{method}({scheme}(...))"
            if scheme.startswith("padding.") and usage != KEX:
                key = self._key_type(node.func.value, scope)
                size = key.size if key and key.primitive == "RSA" else None
                return KeyType("RSA", None, PYCA, size), f".{method}({scheme}(...))"
        return None

    def _operation_from_key(self, node, scope, usage):
        key = self._key_type(node.func.value, scope)
        if key is None or key.library != PYCA:
            return None         # PyCryptodome keys have no such methods
        curve = key.curve or ""
        if key.primitive == "ECC":
            possible = ((KEX,) if curve.startswith("X")
                        else (SIGN,) if curve.startswith("Ed") else (SIGN, KEX))
        else:
            possible = {"RSA": (SIGN, ENC), "DSA": (SIGN,), "DH": (KEX,)}[key.primitive]
        if usage not in possible:
            return None
        return key, f"{key.curve or key.primitive} key .{node.func.attr}(...)"

    def _note_use(self, receiver, scope: _Scope, primitive: str, usage: str):
        if (isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Attribute)
                and receiver.func.attr in SAME_KEY_METHODS):
            receiver = receiver.func.value
        name, owner = _variable(receiver, scope)
        if owner:
            owner.uses.setdefault(name, set()).add((primitive, usage))

    def _purpose_from_uses(self, node: ast.Call, scope: _Scope) -> str:
        """What the variable that receives this key is later used for."""
        name, owner = _variable(self.file.assigned_to.get(id(node)), scope)
        uses = owner.uses.get(name, ()) if owner else ()
        purposes = {PURPOSE_OF_USAGE[usage] for _, usage in uses}
        return purposes.pop() if len(purposes) == 1 else UNKNOWN

    # ---- calls that name the algorithm themselves

    def _scan_named_calls(self):
        named = [(node, scope, self._path(node.func, scope))
                 for node, scope in self.file.calls]

        # Public numbers written inside private numbers are one key.
        inner = {
            id(argument)
            for node, _, path in named if (path or "").endswith("PrivateNumbers")
            for argument in (*node.args, *(k.value for k in node.keywords))
        }

        for node, scope, path in named:
            if path in RULES and id(node) not in inner:
                rule = RULES[path]
                size = self._integer(self._argument(node, rule.size), scope)
                curve = self._rule_curve(node, scope, rule)
                if rule.usage in (SIGN, ENC):       # pss.new(key)
                    given = (self._argument(node, (0, "rsa_key"))
                             or self._argument(node, (None, "key")))
                    key = self._key_type(given, scope)
                    if key and key.primitive == rule.primitive:
                        size, curve = key.size, key.curve
                purpose = rule.purpose
                if purpose == UNKNOWN:
                    purpose = CURVE_PURPOSE.get((curve or "").lower(), UNKNOWN)
                if purpose == UNKNOWN:
                    purpose = self._purpose_from_uses(node, scope)
                self._report(
                    node, rule.primitive, _library(path), size, curve,
                    ".".join(path.split(".")[-2:]) + "(...)", rule.usage, purpose)

            elif path in GENERIC_LOADERS:
                key = self._loaded_type(node, scope) or KeyType(
                    UNKNOWN_ALGORITHM, None, PYCA)
                purpose = {"DH": KEM, "DSA": SIG}.get(key.primitive)
                self._report(
                    node, key.primitive, PYCA, None, key.curve,
                    path.rsplit(".", 1)[1] + "(...)", LOAD,
                    purpose or self._purpose_from_uses(node, scope))

            elif path == "Crypto.Signature.DSS.new" and node.args:
                key = self._key_type(node.args[0], scope)     # DSA or ECDSA
                if key:
                    self._report(node, key.primitive, PYCRYPTO, key.size, key.curve,
                                 "DSS.new(...)", SIGN, SIG)

    def _rule_curve(self, node, scope, rule: Rule) -> Optional[str]:
        return rule.fixed_curve or self._curve(self._argument(node, rule.curve), scope)

    def _loaded_type(self, node, scope: _Scope) -> Optional[KeyType]:
        """The algorithm of load_pem_private_key(...) if the file shows it."""
        name, owner = _variable(self.file.assigned_to.get(id(node)), scope)
        if owner:
            types = self._stated_types(name, owner)
            used = {primitive for primitive, _ in owner.uses.get(name, ())}
            if len({t.primitive for t in types} | used) != 1:
                return None
            return _agree(types) or KeyType(used.pop(), None, PYCA)
        if id(node) in self.file.returned:
            return self._class_type(scope.returns, scope)
        return None

    # ---- reporting

    def _report(self, node, primitive, library, key_size, curve, evidence,
                usage, purpose):
        self.findings.append(CryptoFinding(
            file=self.filename, line=node.lineno, column=node.col_offset,
            primitive=primitive, library=library, key_size=key_size, curve=curve,
            quantum_vulnerable=True, evidence=evidence, usage=usage, purpose=purpose,
        ))


def _library(path: str) -> str:
    return PYCRYPTO if path.startswith("Crypto.") else PYCA


def _agree(types: set[KeyType]) -> Optional[KeyType]:
    """One key type if every piece of evidence names the same algorithm."""
    if len({t.primitive for t in types}) != 1:
        return None
    curves = {t.curve for t in types}
    sizes = {t.size for t in types}
    first = min(types, key=lambda t: t.library != PYCA)     # never at random
    return first._replace(curve=curves.pop() if len(curves) == 1 else None,
                          size=sizes.pop() if len(sizes) == 1 else None)


# ----------------------------------------------------------------------
# File scanning
# ----------------------------------------------------------------------

def scan_file(filename: str) -> list[CryptoFinding]:
    """Read a Python file, parse it into an AST and return all findings."""

    with open(filename, "r", encoding="utf-8") as source_file:
        source = source_file.read()

    scanner = CryptoScanner(filename)
    scanner.visit(ast.parse(source, filename=filename))
    return scanner.findings


# ----------------------------------------------------------------------
# Command-line interface
# ----------------------------------------------------------------------

def main():
    """Usage: python -m app.scanner.python_ast ../examples/vulnerable_app.py"""

    if len(sys.argv) != 2:
        print("Usage: python -m app.scanner.python_ast <python_file>")
        sys.exit(1)

    filename = sys.argv[1]

    try:
        findings = scan_file(filename)

    except FileNotFoundError:
        print(f"Error: file not found: {filename}")
        sys.exit(1)

    except SyntaxError as error:
        print(
            f"Error: could not parse {filename} "
            f"at line {error.lineno}: {error.msg}"
        )
        sys.exit(1)

    print(json.dumps([asdict(finding) for finding in findings], indent=2))


if __name__ == "__main__":
    main()
