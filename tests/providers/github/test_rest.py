from __future__ import annotations

import json
from typing import Any
from urllib.request import Request

from secassess.providers.github.rest import RestGithubApi, _github_ssl_context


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


def test_get_sends_bearer_token(monkeypatch: Any) -> None:
    """REQ-0006-05: authenticate API requests with the configured token."""
    api = RestGithubApi("secret-token")
    captured: dict[str, str] = {}

    class Response:
        def __enter__(self) -> Response:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps({"full_name": "nicce/go-http-cli"}).encode()

        @property
        def headers(self) -> dict[str, str]:
            return {}

    def open_request(request: Request) -> Response:
        captured["authorization"] = request.headers.get("Authorization", "")
        return Response()

    monkeypatch.setattr(api._opener, "open", open_request)
    api.get_repo("nicce", "go-http-cli")
    assert captured["authorization"] == "Bearer secret-token"


def test_github_ssl_context_uses_certifi_bundle(monkeypatch: Any) -> None:
    """GitHub TLS uses an explicit portable CA bundle."""
    captured: dict[str, str] = {}
    expected = object()

    def create_default_context(*, cafile: str) -> object:
        captured["cafile"] = cafile
        return expected

    monkeypatch.setattr("certifi.where", lambda: "/trusted/cacert.pem")
    monkeypatch.setattr("ssl.create_default_context", create_default_context)
    assert _github_ssl_context() is expected
    assert captured["cafile"] == "/trusted/cacert.pem"
