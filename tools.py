import subprocess
from pydantic_ai import RunContext
from schemas import Deps, NmapArgs


def run_nmap(ctx: RunContext[Deps], args:NmapArgs) ->str:
    if args.target not in ctx.deps.scope:
        return "Error: target not in scope"
    cmd = ["nmap", "-p", args.ports, args.target]
    out = subprocess.run(
        cmd, capture_output=True, text=True, timeout=600
    )
    return out.stdout[-4000:]


def add_scope(ctx: RunContext[Deps]) -> str:
    return f"Targets in scope: {', '.join(ctx.deps.scope)}"