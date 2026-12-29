import asyncio
from pydantic_ai import RunContext
from schemas import Deps, NmapArgs, HttpArgs
import httpx2


MAX_BODY=6000

async def run_nmap(ctx: RunContext[Deps], args:NmapArgs) ->str:
    """Run an nmap scan against an in-scope target and return its text output.

    Pass a target from the scope list. Use -sT first to find open ports, then -sCV
    on only the open ports to get versions and script output.
    If the result starts with "error:", retry with a smaller port range.
    """

    if args.target not in ctx.deps.scope:
        return f"Error: target not in scope"
    flags=["-T4", "-Pn"]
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


async def http_client(ctx: RunContext[Deps], args: HttpArgs)->str:
    """Send one HTTP request to an in-scope target and return status, headers and body.

    Use it on every open web port, starting with path "/". Redirects are not
    followed: read the Location header and request that path yourself. If it
    points to a hostname such as box.htb, keep the same target and set vhost.
    A body ending in "[truncated]" was cut. "error:" means the request failed.
    """
    if args.target not in ctx.deps.scope:
        return "Error: target not in scope"

    url=f"{args.scheme}://{args.target}:{args.port}{args.path}"
    headers = {"Host": args.vhost} if args.vhost else {}
    extensions = {"sni_hostname": args.vhost} if args.vhost else {}

    try:
        async with httpx2.AsyncClient(
            verify=False,
            follow_redirects=False,
            timeout=10,
            trust_env=False
        ) as client:
            # hands response before body is downloaded
            async with client.stream(
                args.method, url, headers=headers, extensions=extensions
            )as r:
                # download response piece by piece stop at 6kB
                body = b""
                async for chunk in r.aiter_bytes():
                    body+=chunk
                    if len(body) > MAX_BODY:
                        break
    except (httpx2.HTTPError, httpx2.InvalidURL) as e:
        return f"error: {type(e).__name__}: {e}"

    # parse
    head = "\n".join(f"{k}: {v}" for k, v in r.headers.multi_items())
    text = body[:MAX_BODY].decode(r.encoding or "utf-8", errors="replace")
    if len(body) > MAX_BODY:
        text += "\n[truncated]"
    return f"{r.status_code} {r.reason_phrase}\n{head}\n\n{text}"

