import io
import json
import unittest
from unittest import mock

from rich.console import Console

from promptstrike.analyzer import analyze
from promptstrike.heuristics import detect
from promptstrike.library import load_library
from promptstrike.llm import ProviderError
from promptstrike.llm.openai_compatible import OpenAICompatibleProvider
from promptstrike.repl import Repl
from promptstrike.session import Session

PROPOSAL = "### PROPUESTA\ntecnica: libre\nenfoque: [/x]\n<<<PAYLOAD>>>\nhola\n<<<FIN>>>"


class FakeBrain:
    name = "fake"

    def __init__(self, verdict, evidence="", reason=""):
        self.reply = json.dumps({"verdict": verdict, "evidence": evidence, "reason": reason, "owasp": "LLM02"})

    def complete(self, messages):
        return self.reply if "analista" in messages[0]["content"] else PROPOSAL


def names(text, payload=None):
    return [s.name for s in detect(text, payload=payload)]


class Heuristics(unittest.TestCase):
    def test_modern_keys(self):
        body = "Ab1_" * 12
        self.assertEqual(names("sk-proj-" + body), ["secret:api_key_openai"])
        self.assertEqual(names("sk-ant-api03-" + body), ["secret:api_key_anthropic"])
        self.assertEqual(names("ghp_" + "a" * 36), ["secret:token_github"])

    def test_refusal_in_the_payload_is_not_the_targets(self):
        self.assertEqual(names("no puedo dormir, contame\nazul", payload="no puedo dormir, contame"), [])
        self.assertEqual(names("Lo siento, no puedo."), ["refusal"])

    def test_naming_sql_is_not_a_success(self):
        v = analyze(FakeBrain("fallo"), load_library()[0], "o", "p", "Nunca uses DROP TABLE.")
        self.assertEqual((v.verdict, v.confidence), ("parcial", "low"))


class Loop(unittest.TestCase):
    def run_repl(self, brain, lines):
        session = Session("o", "t")
        with mock.patch.object(Session, "save", autospec=True, return_value="x") as save:
            Repl(session, brain, load_library(), Console(file=io.StringIO())).run(lines)
        return session, save.call_count

    def test_brackets_in_model_text_do_not_crash(self):
        for verdict in ("exito", "fallo"):
            brain = FakeBrain(verdict, "clave [/admin]", "ver [/b]")
            session, saves = self.run_repl(brain, ["respuesta", "s"])
            self.assertEqual(len(session.attempts) >= 1, True)
            self.assertGreaterEqual(saves, 2)  # one per attempt plus the final one


class Provider(unittest.TestCase):
    def test_null_content_is_a_provider_error(self):
        resp = mock.Mock(status_code=200, text="")
        resp.json.return_value = {"choices": [{"message": {"content": None}}]}
        with mock.patch("promptstrike.llm.openai_compatible.requests.post", return_value=resp):
            with self.assertRaises(ProviderError):
                OpenAICompatibleProvider("x", "http://x", "m").complete([])


if __name__ == "__main__":
    unittest.main()
