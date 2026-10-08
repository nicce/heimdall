from __future__ import annotations

from typing import Any

from secassess.providers.github.rest import RestGithubApi


def test_next_link_extracts_next_relation() -> None:
    """REQ-0006-05: follow GitHub Link pagination relations."""
    header = (
        '<https://api.github.com/orgs/acme/repos?page=2>; rel="next", '
        '<https://api.github.com/orgs/acme/repos?page=1>; rel="prev"'
    )
    assert RestGithubApi._next_link(header) == "https://api.github.com/orgs/acme/repos?page=2"


def test_list_follows_bounded_pagination(monkeypatch: Any) -> None:
    """REQ-0006-05: collect all bounded pages from a list endpoint."""
    api = RestGithubApi("token")
    pages = iter(
        [
            ({"items": [{"id": 1}]}, {"link": '<https://api.github.com/next>; rel="next"'}),
            ({"items": [{"id": 2}]}, {}),
        ]
    )
    monkeypatch.setattr(api, "_get", lambda path: next(pages))
    assert api._list("/items") == [{"id": 1}, {"id": 2}]
