import asyncio
from pydantic_ai import RunContext
from schemas import Deps, NmapArgs


async def run_nmap(ctx: RunContext[Deps], args:NmapArgs) ->str:
    flags=["-p 80", "-sCV", "-T4"]
    if args.target not in ctx.deps.scope:
        return "Error: target not in scope"
    cmd = ["nmap", *flags, args.ports, args.target]
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    try:
        stdout, stderr=await asyncio.wait_for(proc.communicate(),timeout=500)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return "error: nmap timeout"
    if proc.returncode!=0:
        return stderr.decode()[-1000:]
    return stdout.decode()[-4000:]


def add_scope(ctx: RunContext[Deps]) -> str:
    return f"Targets in scope: {', '.join(ctx.deps.scope)}"