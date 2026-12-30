import asyncio
from pydantic_ai import RunContext
from schemas import Deps, NmapArgs, HttpArgs, DnsArgs
import httpx2


MAX_BODY=6000
MAX_DNS=8000

async def run_nmap(ctx: RunContext[Deps], args:NmapArgs) ->str:
    """Run an nmap scan against an in-scope target and return its text output.

    Pass a target from the scope list. Use -sT first to find open ports, then -sCV
    on only the open ports to get versions and script output.
    If the result starts with "error:", retry with a smaller port range.
    """

    if args.target not in ctx.deps.scope:
        return "error: target not in scope"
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
        return f"error: nmap exited with code {proc.returncode}: {stderr.decode()[-1000:]}"
    return stdout.decode()[-8000:]


async def dns_lookup(ctx: RunContext[Deps], args: DnsArgs) -> str:
    """Send one DNS query to an in-scope target's own DNS server and return dig's output.

    Use PTR with the target's IP to learn its domain, then query that domain.
    AXFR asks for the whole zone; "zone transfer failed" means it was not allowed,
    so don't retry it. "status: NXDOMAIN" means the name doesn't exist.
    Output ending in "[truncated]" was cut. "error:" means the query failed,
    usually because the target runs no DNS server.
    """
    if args.target not in ctx.deps.scope:
        return "error: target not in scope"

    # -r ignores ~/.digrc, -x builds the reverse name for PTR
    query = ["-x", args.name] if args.type == "PTR" else ["-q", args.name, "-t", args.type]
    cmd = ["dig", "-r", f"@{args.target}", *query, "+time=3", "+tries=2"]
    print(f"executing: {cmd}")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
    except FileNotFoundError:
        return "error: dig is not installed"
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return "error: dig timeout"

    out = stdout.decode(errors="replace")
    if proc.returncode != 0:
        # dig prints most failures to stdout
        detail = (out + stderr.decode(errors="replace")).strip()[-1000:]
        return f"error: dig exited with code {proc.returncode}: {detail}"
    # dig can exit 0 on a refused transfer
    if args.type == "AXFR" and "Transfer failed" in out:
        return f"zone transfer failed\n{out[-1000:]}"
    if len(out) > MAX_DNS:
        out = out[:MAX_DNS] + "\n[truncated]"
    return out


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
        return "error: target not in scope"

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

