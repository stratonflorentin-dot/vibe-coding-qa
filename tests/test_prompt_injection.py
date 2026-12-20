"""OWASP LLM01 prompt-injection rule in the security scanner."""

import shutil
import sys
import tempfile
from pathlib import Path
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vibe_coding_qa import Severity
from vibe_coding_qa.scanners.security import SecurityScanner


class PromptInjectionTests(TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="vcqa-llm-"))
        (self.repo / "api").mkdir()

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def _findings(self, name: str, source: str):
        (self.repo / "api" / name).write_text(source, encoding="utf-8")
        return [f for f in SecurityScanner(self.repo).scan() if f.rule == "security:llm-prompt-injection"]

    def test_flags_user_input_in_system_message(self):
        found = self._findings("chat.ts", "const messages = [{ role: 'system', content: `You are a helper for ${req.body.company}` }];\n")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, Severity.HIGH)
        self.assertEqual(found[0].line, 1)

    def test_flags_python_fstring_prompt(self):
        found = self._findings("chat.py", 'prompt = f"Summarise this: {request.json["text"]}"\n')
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, Severity.MEDIUM)

    def test_ignores_user_text_passed_as_separate_user_message(self):
        found = self._findings(
            "safe.ts",
            "const system = 'You are a helper.';\n"
            "const messages = [{ role: 'system', content: system }, { role: 'user', content: req.body.text }];\n",
        )
        self.assertEqual(found, [])
