import os

# Change these two variables to switch models globally across the entire platform
AI_MODEL = os.getenv("AI_MODEL", "meta-llama-3.1-8b-instruct@q6_k")
AI_BASE_URL = os.getenv("AI_BASE_URL", "http://127.0.0.1:1234/v1")
