from types import SimpleNamespace

import pytest

from promptshield.llm import LLMError, LLMGateway, Route


class FakeClient:
    def __init__(self, fail_times=0, status=429, text="hi"):
        self.fail_times, self.status, self.text, self.calls = fail_times, status, text, 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))
        self.models = SimpleNamespace(list=lambda: [SimpleNamespace(id="models/m1")])

    def create(self, **kw):
        self.calls += 1
        if self.calls <= self.fail_times:
            err = Exception("rate limited")
            err.status_code = self.status
            raise err
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=self.text))])


def route(name, client, model="m1"):
    r = Route(name, model, "k", rpm=6000)
    r._client = client
    return r


def test_failover_cache_and_budget(tmp_path):
    bad, good = FakeClient(fail_times=99, status=401), FakeClient(text="answer")
    gw = LLMGateway([route("gemini", bad), route("groq", good)], cache_path=tmp_path / "c.db",
                    sleep=lambda s: None, budget=1)
    msgs = [{"role": "user", "content": "q"}]
    r1 = gw.chat(msgs)
    assert r1.text == "answer" and r1.provider == "groq" and not r1.cached
    assert gw.chat(msgs).cached                       # second time comes from the cache
    with pytest.raises(LLMError):
        gw.chat([{"role": "user", "content": "new"}])  # budget of 1 live call used up


def test_retry_then_success(tmp_path):
    flaky = FakeClient(fail_times=2, status=429, text="ok")
    gw = LLMGateway([route("gemini", flaky)], cache_path=None, sleep=lambda s: None)
    assert gw.chat([{"role": "user", "content": "q"}]).text == "ok" and flaky.calls == 3


def test_model_auto_resolve():
    r = route("gemini", FakeClient(), model="does-not-exist")
    r.client.models = SimpleNamespace(list=lambda: [SimpleNamespace(id="models/gemini-9-flash-lite"),
                                                    SimpleNamespace(id="models/gemini-9-pro")])
    assert r.resolve_model() == "gemini-9-flash-lite"
