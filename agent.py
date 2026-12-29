import os
from dotenv import load_dotenv
from pydantic_ai import Agent
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.ollama import OllamaProvider
from tools import run_nmap, add_scope
from schemas import Deps, NmapReport

load_dotenv()
target = os.getenv("TARGET")
llm=os.getenv("MODEL")
api_key=os.getenv("OLLAMA_API_KEY")
base_url=os.getenv("PROVIDER_BASE_URL")

# ollama speaks the same API format as OpenAI
model = OpenAIChatModel(
    llm,
    provider=OllamaProvider(
        base_url,
        api_key,
    ),
)

agent = Agent(model, deps_type=Deps, 
              instructions=["you're a recon AI assistant, use your tools", add_scope],
              tools=[run_nmap], output_type=NmapReport)

result = agent.run_sync("scan the target",
                         deps=Deps(scope=[target]))

print(result.output)
