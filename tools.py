import asyncio
from pydantic_ai import RunContext
from schemas import Deps, NmapArgs


async def run_nmap(ctx: RunContext[Deps], args:NmapArgs) ->str:
    """Run an nmap scan against the in-scope target and return its text output.

    The target is fixed, so do not supply one. Use -sT first to find open
    ports, then -sCV on only the open ports to get versions and script output.
    If the result starts with "error:", retry with a smaller port range.
    If all hosts are down, retry with -Pn
    """

    if args.target not in ctx.deps.scope:
        return f"Error: target not in scope"
    flags=["-T4"]
    # build command
    cmd = ["nmap", *flags, args.scan, "-p", args.ports, args.target]
    print(f"executing: {cmd}")

    #execute and await
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    try:
        stdout, stderr=await asyncio.wait_for(proc.communicate(),timeout=1800)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return "error: nmap timeout"
    if proc.returncode!=0:
        return stderr.decode()[-1000:]
    return stdout.decode()[-8000:]


def add_scope(ctx: RunContext[Deps]) -> str:
    return f"Targets in scope: {', '.join(ctx.deps.scope)}"


async def http_client(ctx: RunContext[Deps]):
    pass