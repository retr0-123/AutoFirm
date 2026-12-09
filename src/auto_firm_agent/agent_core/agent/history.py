from typing import List, Optional

from auto_firm_agent.agent_core.common import Message
from auto_firm_agent.agent_core.historystrategy import HistoryStrategy


def prepare_llm_request_messages(
    messages: List[Message],
    history_strategy: Optional[HistoryStrategy] = None,
) -> List[Message]:
    if not messages or messages[0].role != "system":
        print("Error: Message history is empty or the first message is not a system message!")
        return messages[:]

    system_message = messages[0]
    history_to_manage = messages[1:]

    if history_strategy is not None:
        try:
            managed_history = history_strategy.apply(history_to_manage)
        except Exception as e:
            print(
                f"Error: Applying history strategy ({type(history_strategy).__name__}) failed: {e}. "
                "Falling back to keeping all."
            )
            managed_history = history_to_manage[:]
    else:
        managed_history = history_to_manage[:]

    return [system_message] + managed_history
