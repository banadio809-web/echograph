"""Optional Tree-sitter PHP syntax fallback feeding the bounded Python graph normalizer."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from typing import Any

from .php_parser_fallback import parse_php_file_fallback

MAX_SOURCE_BYTES = 12 * 1024 * 1024
MAX_TREE_NODES = 500_000


def tree_sitter_php_version() -> str:
    try:
        parser_version = version("tree-sitter")
        grammar_version = version("tree-sitter-php")
    except PackageNotFoundError:
        return "not_installed"
    return f"tree-sitter/{parser_version};tree-sitter-php/{grammar_version}"


def parse_tree_sitter_fallback(relative_path: str, source: bytes) -> tuple[dict[str, Any] | None, str, str | None]:
    """Use Tree-sitter to validate syntax, then normalize supported graph facts with the Python parser."""
    if len(source) > MAX_SOURCE_BYTES:
        return None, "source_limit", "Tree-sitter fallback source limit exceeded."
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_php
    except ImportError:
        return None, "not_installed", "Optional Tree-sitter PHP packages are not installed."
    try:
        parser = Parser(Language(tree_sitter_php.language_php()))
        tree = parser.parse(source)
    except Exception as exc:
        return None, "parser_error", str(exc)[:500]

    stack = [tree.root_node]
    node_count = 0
    has_error = bool(tree.root_node.has_error)
    while stack:
        node = stack.pop()
        node_count += 1
        if node_count > MAX_TREE_NODES:
            return None, "node_limit", "Tree-sitter PHP AST node limit exceeded."
        if node.type == "ERROR" or node.is_missing:
            has_error = True
        children = node.children
        if node_count + len(stack) + len(children) > MAX_TREE_NODES:
            return None, "node_limit", "Tree-sitter PHP AST node limit exceeded."
        stack.extend(children)

    try:
        source_text = source.decode("utf-8", errors="replace")
        normalized = parse_php_file_fallback(relative_path, source_text)
    except Exception as exc:
        return None, "normalizer_error", str(exc)[:500]
    normalized["tree_sitter_status"] = "syntax_error" if has_error else "syntax_valid"
    normalized["tree_sitter_nodes"] = node_count
    normalized["tree_sitter_version"] = tree_sitter_php_version()
    normalized["engine"] = "tree-sitter-php+python-fallback-ast"
    return normalized, str(normalized["tree_sitter_status"]), None


__all__ = ["MAX_SOURCE_BYTES", "MAX_TREE_NODES", "parse_tree_sitter_fallback", "tree_sitter_php_version"]