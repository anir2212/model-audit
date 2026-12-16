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
