from agent import agent
import asyncio
from pathlib import Path
from pydantic_ai import capture_run_messages
from schemas import Deps
from vars import target

MESSAGES_FILE = Path(__file__).parent / "messages.txt"


def save_messages(messages):
    # "w" mode replaces the previous run's file
    with open(MESSAGES_FILE, "w", encoding="utf-8") as f:
        for i, m in enumerate(messages, 1):
            f.write(f"##### message {i}: {m.kind} #####\n")
            if i == 1 and m.instructions:
                f.write(f"--- instructions ---\n{m.instructions}\n\n")
            for part in m.parts:
                name = getattr(part, "tool_name", None) or ""
                text = part.args if hasattr(part, "args") else getattr(part, "content", part)
                f.write(f"--- {part.part_kind} {name} ---\n{text}\n\n")


async def main():
    # captures the messages even if the run fails halfway
    with capture_run_messages() as messages:
        try:
            result = await agent.run("scan the target",
                                 deps=Deps(scope=[target]))
        finally:
            save_messages(messages)

    print(result.output.model_dump_json(indent=2))
    print(f"\nmessages saved to {MESSAGES_FILE}")
    


if __name__=="__main__":
    print(f"target in scope: {target}\n")
    asyncio.run(main())
