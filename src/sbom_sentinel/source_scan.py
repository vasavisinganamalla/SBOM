"""Reviewable static security checks for uploaded source. Source is never executed."""
import ast

from tree_sitter import Language, Parser

from .context import javascript_language

SOURCE_EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".jsx"}
RULES = {
    "PY-SHELL": ("Shell-enabled subprocess", "A subprocess call explicitly enables shell interpretation. Review how the command is constructed and prefer an argument list with shell=False.", "HIGH", 70),
    "PY-PICKLE": ("Unsafe deserialization review", "Pickle deserialization can execute code when input is untrusted. Verify where the bytes come from or use a data-only format.", "HIGH", 70),
    "PY-EVAL": ("Dynamic Python evaluation", "This call evaluates text as Python code. Check whether the text can come from an untrusted source.", "HIGH", 70),
    "JS-EVAL": ("Dynamic JavaScript evaluation", "This call evaluates text as JavaScript code. Check whether the text is trusted and use a data parser where possible.", "HIGH", 70),
}


def python_hits(data):
    tree = ast.parse(data)
    module_aliases = {}
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for name in statement.names:
                module_aliases[name.asname or name.name] = name.name
        elif isinstance(statement, ast.ImportFrom) and statement.level == 0:
            for name in statement.names:
                module_aliases[name.asname or name.name] = f"{statement.module}.{name.name}"
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        function = call.func
        name = ""
        if isinstance(function, ast.Name):
            name = module_aliases.get(function.id, function.id)
        elif isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name):
            module = module_aliases.get(function.value.id)
            if module:
                name = f"{module}.{function.attr}"
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            yield "PY-EVAL", call.lineno, call.col_offset + 1
        if name in {"pickle.load", "pickle.loads"}:
            yield "PY-PICKLE", call.lineno, call.col_offset + 1
        if name in {"subprocess.run", "subprocess.Popen", "subprocess.call",
                    "subprocess.check_call", "subprocess.check_output"} and any(
            option.arg == "shell" and isinstance(option.value, ast.Constant) and option.value.value is True
            for option in call.keywords
        ):
            yield "PY-SHELL", call.lineno, call.col_offset + 1


def javascript_hits(data):
    root = Parser(Language(javascript_language())).parse(data).root_node
    if root.has_error:
        raise SyntaxError("JavaScript parse error")
    pending = [root]
    while pending:
        item = pending.pop()
        pending.extend(reversed(item.named_children))
        if item.type == "call_expression":
            function = item.child_by_field_name("function")
            if function and function.type == "identifier" and function.text == b"eval":
                yield "JS-EVAL", item.start_point.row + 1, item.start_point.column + 1


def inspect_source(path, data):
    method = python_hits if path.lower().endswith(".py") else javascript_hits
    issues = [{"rule": rule, "file": path, "line": line, "column": column}
              for rule, line, column in method(data)]
    return sorted(issues, key=lambda issue: (issue["line"], issue["column"], issue["rule"]))
