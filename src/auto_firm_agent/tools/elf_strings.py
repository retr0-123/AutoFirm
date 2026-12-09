from auto_firm_agent.inventory.models import Asset
from auto_firm_agent.tools.base import StaticAnalysisResult, StaticEvidence

_ELF_STRING_MARKERS: list[tuple[str, tuple[str, ...]]] = [
    ("command_execution", ("system", "popen", "execve")),
    ("memory_misuse", ("strcpy", "strcat", "sprintf", "memcpy", "gets", "scanf")),
    ("external_input", ("QUERY_STRING", "REQUEST_METHOD", "CONTENT_LENGTH", "HTTP_COOKIE")),
    ("config_change", ("nvram set", "uci set", "uci commit", "iptables")),
]


class ElfStringsAnalyzer:
    name = "elf-strings"
    capabilities = {"elf_static"}

    def supports(self, asset: Asset) -> bool:
        return asset.kind == "elf"

    def analyze(self, asset: Asset) -> StaticAnalysisResult:
        data = asset.path.read_bytes()
        text = data.decode("latin-1", errors="ignore")
        evidence: list[StaticEvidence] = []
        for kind, markers in _ELF_STRING_MARKERS:
            for marker in markers:
                if marker in text:
                    evidence.append(StaticEvidence(
                        kind=kind,
                        file=asset.path,
                        symbol=marker,
                        evidence=marker,
                    ))
        return StaticAnalysisResult(tool=self.name, target=asset.path, evidence=evidence)
