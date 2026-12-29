import os
from dotenv import load_dotenv

load_dotenv()
target = os.environ["TARGET"]
llm=os.environ["MODEL"]
api_key=os.environ["OLLAMA_API_KEY"]
base_url=os.environ["PROVIDER_BASE_URL"]