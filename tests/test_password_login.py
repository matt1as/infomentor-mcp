"""Native InfoMentor username/password login against a synthetic IM1 form flow."""

from urllib.parse import parse_qs

import httpx
import pytest

from infomentor_mcp.auth.password import InvalidCredentials, PasswordLogin
from infomentor_mcp.errors import InfoMentorError, UnsafeRedirectError

HUB = "https://hub.infomentor.se"
IM1 = "https://infomentor.se/swedish/production/mentor/"
USERNAME = "synthetic-guardian"
PASSWORD = "synthetic-password"


def token_form(action: str, token: str) -> str:
    return (
        f'<form id="openid_message" action="{action}" method="post">'
        f'<input type="hidden" name="oauth_token" value="{token}" />'
        '<input id="submit_button" type="submit" value="Continue" /></form>'
    )


LOGIN_FORM = (
    '<form method="post" action="./">'
    '<input type="hidden" name="__VIEWSTATE" value="synthetic-state" />'
    '<input name="login_ascx$txtNotandanafn" type="text" />'
    '<input name="login_ascx$txtLykilord" type="password" />'
    '<input type="submit" name="login_ascx$btnLogin" value="Logga in" />'
    '<input type="submit" name="login_ascx$btnPin" value="PIN" />'
    "</form>"
)


class SyntheticIm1:
    """Hub hands a token to IM1, IM1 shows the form, then hands a new token back to Hub."""

    def __init__(self, httpx_mock, *, accept: bool = True, hub_page: str | None = None) -> None:
        self.accept = accept
        self.hub_page = hub_page
        self.authenticated = False
        self.credential_posts: list[dict[str, list[str]]] = []
        httpx_mock.add_callback(self.handle, is_reusable=True)

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url == HUB + "/":
            if self.authenticated:
                return httpx.Response(200, text="<html>Hub</html>", headers={
                    "set-cookie": "IMHome=synthetic; Path=/; Secure",
                })
            if self.hub_page is not None:
                return httpx.Response(200, text=self.hub_page)
            return httpx.Response(302, headers={
                "location": "/Authentication/Authentication/Login?ReturnUrl=%2F"
            })
        if request.method == "GET" and url.startswith(HUB + "/Authentication/"):
            return httpx.Response(200, text=token_form(IM1, "first-token"))
        if request.method == "POST" and url == IM1:
            form = parse_qs(request.content.decode())
            if form.get("oauth_token") == ["first-token"]:
                return httpx.Response(200, text=LOGIN_FORM)
            if form.get("oauth_token") == ["second-token"]:
                return httpx.Response(302, headers={"location": HUB + "/"})
            self.credential_posts.append(form)
            if not self.accept:
                return httpx.Response(200, text=LOGIN_FORM)
            self.authenticated = True
            return httpx.Response(200, text=token_form(IM1, "second-token"))
        if request.method == "POST" and url == HUB + "/timetable/timetable/appData":
            if self.authenticated:
                return httpx.Response(200, json={"items": []})
            return httpx.Response(302, headers={"location": HUB + "/Authentication/"})
        raise AssertionError(f"Unexpected request {request.method} {url}")


def test_password_login_posts_only_login_button_and_returns_verified_session(httpx_mock, capsys):
    im1 = SyntheticIm1(httpx_mock)

    session = PasswordLogin().run(USERNAME, PASSWORD)

    [posted] = im1.credential_posts
    assert posted["login_ascx$txtNotandanafn"] == [USERNAME]
    assert posted["login_ascx$txtLykilord"] == [PASSWORD]
    assert posted["login_ascx$btnLogin"] == ["Logga in"]
    assert posted["__VIEWSTATE"] == ["synthetic-state"]
    assert "login_ascx$btnPin" not in posted
    assert [cookie.name for cookie in session.cookies] == ["IMHome"]
    output = capsys.readouterr().out
    assert PASSWORD not in output and USERNAME not in output and "token" not in output


def test_rejected_credentials_raise_without_retrying(httpx_mock):
    im1 = SyntheticIm1(httpx_mock, accept=False)

    with pytest.raises(InvalidCredentials):
        PasswordLogin(emit_diagnostics=False).run(USERNAME, PASSWORD)

    assert len(im1.credential_posts) == 1


def test_missing_login_form_fails_closed(httpx_mock):
    SyntheticIm1(httpx_mock, hub_page="<html>No login here</html>")

    with pytest.raises(InfoMentorError, match="login form was not found"):
        PasswordLogin(emit_diagnostics=False).run(USERNAME, PASSWORD)


def test_handoff_to_unapproved_host_is_refused(httpx_mock):
    httpx_mock.add_response(
        url=HUB + "/", text=token_form("https://attacker.invalid/collect", "first-token"),
    )

    with pytest.raises(UnsafeRedirectError):
        PasswordLogin(emit_diagnostics=False).run(USERNAME, PASSWORD)


def test_empty_credentials_are_rejected_before_any_request():
    with pytest.raises(InvalidCredentials):
        PasswordLogin(emit_diagnostics=False).run(" ", PASSWORD)
