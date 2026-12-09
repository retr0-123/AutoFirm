import time


class DefaultCallback:
    """Default callback implementation for LLMClient that tracks LLM interactions without logging"""

    def __init__(self):
        self.start_time = None
        self.total_tokens = 0

    def on_llm_start(self, serialized, messages):
        self.start_time = time.time()

    def on_llm_new_token(self, token):
        pass

    def on_llm_end(self, response):
        if self.start_time:
            token_usage = response.get("llm_output", {}).get("token_usage", {})
            total_tokens = token_usage.get("total_tokens", 0)
            self.total_tokens += total_tokens

    def on_llm_error(self, error):
        pass

    def reset_stats(self):
        self.total_tokens = 0
