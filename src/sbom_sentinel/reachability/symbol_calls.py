"""Find direct module-level calls through imported bindings."""
import ast
from collections import defaultdict

from tree_sitter import Language, Parser

from ..context import NPM_SPECIFIER, javascript_language, source_files


def python_name(expression, bindings):
    parts = []
    while isinstance(expression, ast.Attribute):
        parts.append(expression.attr)
        expression = expression.value
    if isinstance(expression, ast.Name) and expression.id in bindings:
        return ".".join((bindings[expression.id], *reversed(parts)))
    return None


def python_calls(directory, wanted):
    results = defaultdict(list)
    if not wanted:
        return results
    for path, source in source_files(directory, {".py"}):
        try:
            module = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            continue
        bindings = defaultdict(list)
        wildcard = False
        for node in module.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    bindings[alias.asname or root].append(alias.name if alias.asname else root)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                for alias in node.names:
                    wildcard |= alias.name == "*"
                    bindings[alias.asname or alias.name].append(f"{node.module}.{alias.name}")
        if wildcard:
            continue
        rebound = {node.id for node in ast.walk(module)
                   if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))}
        rebound.update(node.name for node in ast.walk(module)
                       if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)))
        # Only module-level imports and unambiguous bindings count.
        other_imports = set(module.body)
        for node in ast.walk(module):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and (
                node not in other_imports or isinstance(node, ast.ImportFrom) and node.level
            ):
                rebound.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
        imported = {name: refs[0] for name, refs in bindings.items() if len(set(refs)) == 1 and name not in rebound}
        for node in module.body:
            if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
                continue
            symbol = python_name(node.value.func, imported)
            if symbol in wanted and len(results[symbol]) < 10:
                results[symbol].append({"file": path, "line": node.lineno, "symbol": symbol, "language": "Python"})
    return results


def js_bindings(root):
    bindings = {}
    for node in root.named_children:
        if node.type != "import_statement":
            continue
        source = node.child_by_field_name("source")
        if source is None:
            continue
        specifier = source.text[1:-1].decode("utf-8", errors="replace")
        if not NPM_SPECIFIER.fullmatch(specifier):
            continue
        clause = next((child for child in node.named_children if child.type == "import_clause"), None)
        if clause is None:
            continue
        for child in clause.named_children:
            if child.type == "identifier":
                bindings[child.text] = f"{specifier}#default"
            elif child.type == "namespace_import":
                local = next((part for part in child.named_children if part.type == "identifier"), None)
                if local:
                    bindings[local.text] = f"{specifier}#"
            elif child.type == "named_imports":
                for binding in child.named_children:
                    name = binding.child_by_field_name("name")
                    alias = binding.child_by_field_name("alias") or name
                    if name and alias and name.type == "identifier":
                        bindings[alias.text] = f"{specifier}#{name.text.decode('utf-8')}"
    return bindings


def js_name(expression, bindings):
    if expression.type == "identifier":
        return bindings.get(expression.text)
    if expression.type == "member_expression":
        owner = expression.child_by_field_name("object")
        property_ = expression.child_by_field_name("property")
        if owner and property_ and owner.type == "identifier" and property_.type == "property_identifier":
            base = bindings.get(owner.text)
            if base:
                delimiter = "" if base.endswith("#") else "."
                return f"{base}{delimiter}{property_.text.decode('utf-8')}"
    return None


def javascript_calls(directory, wanted):
    results = defaultdict(list)
    if not wanted:
        return results
    parser = Parser(Language(javascript_language()))
    for path, source in source_files(directory, {".js", ".jsx", ".mjs", ".cjs"}):
        root = parser.parse(source).root_node
        if root.has_error:
            continue
        bindings = js_bindings(root)
        for node in root.named_children:
            if node.type != "expression_statement":
                continue
            call = node.named_children[0]
            if call.type != "call_expression":
                continue
            function = call.child_by_field_name("function")
            symbol = js_name(function, bindings) if function else None
            if symbol in wanted and len(results[symbol]) < 10:
                results[symbol].append({"file": path, "line": node.start_point.row + 1,
                                        "symbol": symbol, "language": "JavaScript"})
    return results
