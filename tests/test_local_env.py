"""A git-ignored .env in the lab folder holds personal settings such as LAB_AI_BACKEND."""
import os

from labctl import load_local_env


def test_env_file_sets_missing_values_only(tmp_path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text('# my settings\nLAB_TEST_A=anthropic\nLAB_TEST_B = "quoted"\nLAB_TEST_C=from-file\nnot a setting\n')
    monkeypatch.setattr(os, "environ", {"LAB_TEST_C": "from-shell"})
    load_local_env(f)
    assert os.environ == {"LAB_TEST_A": "anthropic", "LAB_TEST_B": "quoted",
                          "LAB_TEST_C": "from-shell"}   # a real environment variable wins


def test_missing_env_file_is_fine(tmp_path):
    load_local_env(tmp_path / ".env")
