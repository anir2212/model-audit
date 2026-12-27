import io
import json

import pytest

from audit import llm_drafter
from audit.llm_drafter import check_draft_numbers


def test_rejects_unseen_figure():
    evidence = {'tests': {'PERF-AUC-01': {'values': {'auc': 0.78, 'count': 6000}}}}
    assert check_draft_numbers('AUC was 0.78 for 6000 rows.', evidence)
    assert not check_draft_numbers('AUC was 0.99 for 6000 rows.', evidence)


def test_rejects_unseen_figures_that_touch_letters_or_start_with_a_point():
    evidence = {'tests': {'PERF-AUC-01': {'values': {'auc': 0.78, 'count': 6000}}}}
    for draft in ('AUC was .99.', 'Exposure was SGD5000000.', 'AUC was 0.78e3.', 'The AUC99 result.'):
        assert not check_draft_numbers(draft, evidence), draft
    assert check_draft_numbers('PERF-AUC-01: AUC was 0.78.', evidence)


def test_interval_bounds_in_lists_are_allowed_and_nothing_else():
    evidence = {'tests': {'PERF-AUC-01': {'values': {'auc': 0.78, 'auc_ci95': [0.76, 0.8]}}}}
    assert check_draft_numbers('AUC 0.78 (95% interval 0.76 to 0.8).', evidence)
    assert not check_draft_numbers('AUC 0.78 (95% interval 0.75 to 0.8).', evidence)


class _Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _ollama_answering(text, sent):
    def fake_urlopen(request, timeout):
        sent.append(json.loads(request.data))
        return _Reply(json.dumps({'response': text}).encode())
    return fake_urlopen


def test_guarded_draft_returns_a_checked_paraphrase_and_sends_only_the_tests(monkeypatch):
    evidence = {'tests': {'PERF-AUC-01': {'values': {'auc': 0.78}}}, 'source': {'rows': 6000}}
    sent = []
    monkeypatch.setattr(llm_drafter, 'urlopen', _ollama_answering('AUC was 0.78.', sent))
    assert llm_drafter.guarded_ollama_draft(evidence, 'local-model') == 'AUC was 0.78.'
    assert sent[0]['model'] == 'local-model' and sent[0]['stream'] is False
    assert '6000' not in sent[0]['prompt'] and '0.78' in sent[0]['prompt']


def test_guarded_draft_with_an_invented_number_is_refused(monkeypatch):
    evidence = {'tests': {'PERF-AUC-01': {'values': {'auc': 0.78}}}}
    monkeypatch.setattr(llm_drafter, 'urlopen', _ollama_answering('AUC was 0.91.', []))
    with pytest.raises(ValueError, match='unverified number'):
        llm_drafter.guarded_ollama_draft(evidence, 'local-model')
