"""InfoMentor's own username/password login (the IM1 ASP.NET form on infomentor.se).

Used by municipalities whose guardians have a native InfoMentor account, e.g. Nacka.
The password is only sent in the login form post; it is never stored or logged.

Flow (observed live): Hub hands an ``oauth_token`` form to infomentor.se, which shows the
login form; after a successful post IM1 hands a new ``oauth_token`` form back to Hub,
which then sets the Hub session cookies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlparse

import httpx

from infomentor_mcp.errors import InfoMentorError
from infomentor_mcp.hub.transport import HUB_ORIGIN, HubTransport, validate_auth_url
from infomentor_mcp.storage.session import AuthSession

USERNAME_FIELD = "login_ascx$txtNotandanafn"
PASSWORD_FIELD = "login_ascx$txtLykilord"
SUBMIT_FIELD = "login_ascx$btnLogin"
MAX_HOPS = 15
_BUTTON_TYPES = {"submit", "button", "image", "reset"}


class InvalidCredentials(InfoMentorError):
    """InfoMentor showed the login form again after the credentials were posted."""


@dataclass
class _Form:
    action: str
    fields: dict[str, str] = field(default_factory=dict)
    buttons: dict[str, str] = field(default_factory=dict)


class _Forms(HTMLParser):
    """Forms with their non-button inputs, and submit buttons kept apart."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.forms: list[_Form] = []
        self._current: _Form | None = None
        self.feed(html)
        if self._current is not None:  # tolerate an unclosed form
            self.forms.append(self._current)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "form":
            self._current = _Form(attributes.get("action") or "")
        elif tag == "input" and self._current is not None and attributes.get("name"):
            name, value = attributes["name"], attributes.get("value") or ""
            if (attributes.get("type") or "text").lower() in _BUTTON_TYPES:
                self._current.buttons[name] = value
            else:
                self._current.fields[name] = value

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None

    def with_field(self, name: str) -> _Form | None:
        return next((form for form in self.forms if name in form.fields), None)


class PasswordLogin:
    """One explicit username/password login producing a verified Hub session."""

    def __init__(self, *, emit_diagnostics: bool = True) -> None:
        self.emit_diagnostics = emit_diagnostics
        self.stage = "start"

    def _note(self, response: httpx.Response) -> None:
        if self.emit_diagnostics:
            parsed = urlparse(str(response.url))
            print(f"Auth: {self.stage} HTTP {response.status_code} at {parsed.hostname}"
                  f"{parsed.path}.", flush=True)

    def run(self, username: str, password: str) -> AuthSession:
        if not username.strip() or not password:
            raise InvalidCredentials("Username and password are required.")
        with HubTransport() as transport:
            response = transport.request_auth("GET", HUB_ORIGIN + "/")
            submitted = False
            for _ in range(MAX_HOPS):
                self._note(response)
                if response.is_redirect:
                    location = response.headers.get("location")
                    if not location:
                        raise InfoMentorError("Login redirect had no destination.")
                    response = transport.request_auth(
                        "GET", validate_auth_url(location, str(response.url))
                    )
                    continue
                response.raise_for_status()
                forms = _Forms(response.text)
                if login_form := forms.with_field(PASSWORD_FIELD):
                    if submitted:
                        raise InvalidCredentials(
                            "InfoMentor rejected the username or password."
                        )
                    self.stage = "credentials"
                    data = dict(login_form.fields)
                    data[USERNAME_FIELD] = username
                    data[PASSWORD_FIELD] = password
                    data[SUBMIT_FIELD] = login_form.buttons.get(SUBMIT_FIELD, "Logga in")
                    response = transport.request_auth(
                        "POST", validate_auth_url(login_form.action, str(response.url)),
                        data=data, headers={"Referer": str(response.url)},
                    )
                    submitted = True
                    continue
                if token_form := forms.with_field("oauth_token"):
                    self.stage = "handoff"
                    response = transport.request_auth(
                        "POST", validate_auth_url(token_form.action, str(response.url)),
                        data=token_form.fields,
                    )
                    continue
                break
            else:
                raise InfoMentorError("Login redirect/form limit reached.")
            if not submitted:
                raise InfoMentorError("InfoMentor login form was not found.")
            self.stage = "verify"
            try:
                transport.verify_authenticated_read()
            except InfoMentorError:
                raise InfoMentorError(
                    "Login finished but the Hub session did not pass verification."
                ) from None
            return transport.session()
