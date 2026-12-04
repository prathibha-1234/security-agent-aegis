"""Tool package: importing this registers every built-in tool."""
from . import checks, network, recon, shell, web  # noqa: F401 — side effect: register
from .registry import (REGISTRY, Tool, ToolContext, describe_tools, dispatch,  # noqa: F401
                       openai_schemas, tool)

__all__ = ["REGISTRY", "Tool", "ToolContext", "describe_tools", "dispatch",
           "openai_schemas", "tool"]
