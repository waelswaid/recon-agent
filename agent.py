from pydantic_ai import Agent
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.ollama import OllamaProvider
from tools import run_nmap, add_scope
from schemas import Deps, NmapReport
from vars import llm,base_url,api_key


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
                "You're a recon AI assistant. First find open ports with -sT, "
                "then run -sCV on only the open ports. "
                "Don't return the report until every open port has been investigated.",
                add_scope],
            tools=[run_nmap],
            output_type=NmapReport)


