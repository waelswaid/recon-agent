from agent import agent
import asyncio
from schemas import Deps
from vars import target

async def main():
    result = await agent.run("scan the target",
                         deps=Deps(scope=[target]))

    print(result.output)
    for m in result.all_messages():
        print(m, "\n")
    
if __name__=="__main__":
    print(f"target in scope: {target}\n")
    asyncio.run(main())
