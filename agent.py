from pathlib import Path
from pydantic_ai import Agent
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.ollama import OllamaProvider
from tools import run_nmap, add_scope, http_client, dns_lookup, enum_dir
from schemas import Deps, ReconReport
from vars import llm,base_url,api_key

INSTRUCTIONS = (Path(__file__).parent / "instructions.txt").read_text(encoding="utf-8")

# ollama speaks the same API format as OpenAI
model = OpenAIChatModel(
    llm,
    provider=OllamaProvider(
        base_url,
        api_key,
    ),
)

agent = Agent(model, deps_type=Deps, 
            instructions=[
                INSTRUCTIONS,
                add_scope],
            tools=[run_nmap,http_client,dns_lookup,enum_dir],
            output_type=ReconReport)
