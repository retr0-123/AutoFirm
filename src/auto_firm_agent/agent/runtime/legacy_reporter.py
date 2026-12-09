import json
import os
from typing import Any, Callable, Dict


class FirmHiveLegacyReporter:
    def __init__(self, *, output_dir: str, knowledge_mode: str, llm_overrides: Dict[str, Any]) -> None:
        self.output_dir = output_dir
        self.knowledge_mode = knowledge_mode
        self.llm_overrides = llm_overrides

    def generate_report(self):
        print("\nStarting analysis report generation")
        if self.knowledge_mode == "none":
            print("No-memory mode uses agent finish logs for final scan reports; skipping KB Markdown report generation.")
            return None, None
        kb_path = os.path.join(self.output_dir, "knowledge_base.jsonl")
        if not os.path.exists(kb_path):
            print(f"Knowledge base file '{kb_path}' does not exist, cannot generate report.")
            return None, "Knowledge base file does not exist"
        try:
            from auto_firm_agent.agent_core.firmware.utils.convert2md import convert_kb_to_markdown

            success, message_or_path = convert_kb_to_markdown(kb_path)
            if success:
                print(f"Successfully generated Markdown report: {message_or_path}")
                return message_or_path, None
            print(f"Failed to generate report: {message_or_path}")
            return None, message_or_path
        except ImportError:
            error = "Could not import report generation tools, skipping Markdown report generation."
            print(error)
            return None, error
        except Exception as error:
            message = f"An unknown error occurred during report generation: {error}"
            print(message)
            return None, message

    def generate_verification_report(self):
        print("\nStarting verification report generation")
        try:
            from auto_firm_agent.agent_core.firmware.utils.convert2md import generate_verification_report_md

            success, message_or_path = generate_verification_report_md(self.output_dir)
            if success:
                print(f"Successfully generated Markdown verification report: {message_or_path}")
                return [message_or_path], None
            if "No verification results file found" in message_or_path:
                print(f"No 'verification_results.jsonl' file found in '{self.output_dir}', skipping verification report generation.")
            else:
                print(f"Failed to generate verification report: {message_or_path}")
            return None, message_or_path
        except ImportError:
            error = "Could not import report generation tools, skipping Markdown verification report generation."
            print(error)
            return None, error
        except Exception as error:
            message = f"An unknown error occurred during report generation: {error}"
            print(message)
            return None, message

    def calculate_token_usage(self) -> int:
        token_path = self.llm_overrides.get("token_usage_path") or os.path.join(self.output_dir, "token_usage.jsonl")
        run_id = self.llm_overrides.get("token_run_id", "")
        if not os.path.exists(token_path):
            return 0
        total = 0
        try:
            with open(token_path, "r", encoding="utf-8") as handle:
                for line in handle:
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if run_id and data.get("run_id") != run_id:
                        continue
                    total += data.get("total_tokens", 0)
        except Exception as error:
            print(f"Error calculating token usage: {error}")
        return total

    def write_summary(
        self,
        *,
        analysis_duration: float,
        verification_duration: float,
        generate_report: Callable[[], Any],
        generate_verification_report: Callable[[], Any],
        token_usage: Callable[[], int],
    ) -> None:
        generate_report()
        generate_verification_report()
        total_tokens = token_usage()
        summary_path = os.path.join(self.output_dir, "summary.txt")
        summary = (
            "Analysis and Verification Summary\n"
            f"Analysis Phase Duration: {analysis_duration:.2f} seconds\n"
            f"Verification Phase Duration: {verification_duration:.2f} seconds\n"
            f"Total Duration: {analysis_duration + verification_duration:.2f} seconds\n"
            f"Total Model Token Usage: {total_tokens}\n"
        )
        try:
            with open(summary_path, "w", encoding="utf-8") as handle:
                handle.write(summary)
            print(f"\nSummary information updated: {summary_path}")
            print(summary)
        except IOError as error:
            print(f"Could not write summary file {summary_path}: {error}")
