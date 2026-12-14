"""The browser pages of the interface: rendering, content negotiation and status pages.

A browser asks for ``text/html`` and gets a page; every other client (the tests, scripts, the
API) keeps the JSON answers of the routes. The decision is :func:`wants_html`, read from the
``Accept`` header of the request, and nothing else changes between the two: the same status
codes, the same cookies, the same checks.

Three things live here:

* :func:`shell_for` builds the :class:`~driftsniff.web.templating.Shell` of a request (who is
  signed in, the density cookie, the current path).
* :func:`render_login` and :func:`render_setup` draw the two pre-session pages in every state
  (plain, signed out, failed, throttled, field errors).
* :func:`handle_http_exception` is the application's handler for ``HTTPException``: for a
  browser it turns a 401 into the sign-in redirect (or the setup page while no admin exists) and
  any status with a page in ``STATUS_PAGES`` into that page (403, 404, 405, 500 and 503); for
  everyone else it is the default JSON answer.
* :func:`handle_unhandled_error` is the handler for ``Exception``: an unhandled error in a page
  route gives a browser the designed 500 page, and the error is raised again afterwards so the
  server still logs it.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final
from urllib.parse import quote

from fastapi.concurrency import run_in_threadpool
from fastapi.exception_handlers import (
    http_exception_handler,
    request_validation_exception_handler,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request

from driftsniff.web.auth import SESSION_COOKIE, AuthService, Principal
from driftsniff.web.preferences import DENSITY_COOKIE, density_from_cookie, safe_next
from driftsniff.web.templating import Shell, render

HTML_TYPES: Final = frozenset({"text/html", "application/xhtml+xml"})
# The API is never a page, whatever the client asks for.
_API_PREFIX: Final = "/api/v1"

LOGIN_PATH: Final = "/login"
SETUP_PATH: Final = "/setup"
LOGOUT_QUERY: Final = "signed-out"

# The one generic sign-in failure, whatever the reason (docs/auth.md).
SIGN_IN_FAILED: Final = ("Sign-in failed", "Check the user name and password, then try again.")
SETUP_CODE_WRONG: Final = "This code is not valid. Check it against the container log."

STATUS_PAGES: Final = {
    403: (
        "Your role does not allow this",
        "Ask an admin for a higher role if you need it. Nothing was changed.",
    ),
    404: (
        "Page not found",
        "There is nothing at this address. It may have been removed, or the link is wrong.",
    ),
    405: (
        "This address cannot be opened",
        "It answers only to a form. Go back and use the button or link that leads here.",
    ),
    500: (
        "Something went wrong on the server",
        "The page could not be built. Nothing was changed by opening it. Try again in a moment.",
    ),
    503: (
        "This part is not available",
        "This installation was started without it, so the page cannot be shown.",
    ),
}


@dataclass(frozen=True, slots=True)
class PageError:
    """A page-level message: the title and one sentence that says what to do."""

    title: str
    text: str


def wants_html(request: Request) -> bool:
    """True when the client asks for a page: ``text/html`` is among its ``Accept`` media ranges.

    A bare ``*/*`` (the test client, curl, scripts) is not a request for a page.
    """
    accept = request.headers.get("accept", "")
    for part in accept.split(","):
        media = part.split(";", 1)[0].strip().lower()
        if media in HTML_TYPES:
            return True
    return False


def is_page_path(path: str) -> bool:
    """Every path except the API can be answered with a page."""
    return not (path == _API_PREFIX or path.startswith(_API_PREFIX + "/"))


def current_path(request: Request) -> str:
    """The path of the request with its query, the place a form sends the user back to."""
    query = request.url.query
    return request.url.path + ("?" + query if query else "")


def shell_for(
    request: Request, principal: Principal | None, title: str, nav_current: str = ""
) -> Shell:
    """The shell of a page: the signed-in user (if any) and the cookie preferences."""
    return Shell(
        title=title,
        nav_current=nav_current,
        user_name="" if principal is None else principal.username,
        user_role="" if principal is None else principal.role,
        csrf_token="" if principal is None else principal.csrf_token,
        density=density_from_cookie(request.cookies.get(DENSITY_COOKIE)),
        path=current_path(request),
        display_name="" if principal is None else principal.display_name or principal.username,
        picture_url=picture_url(principal),
        theme="system" if principal is None else principal.theme,
    )


def picture_url(principal: Principal | None) -> str:
    """The address of the user's picture, with its version so a new one shows at once."""
    if principal is None or not principal.picture_version:
        return ""
    return f"/account/picture/{principal.user_id}?v={principal.picture_version}"


def page(
    template: str,
    shell: Shell,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
    **context: object,
) -> HTMLResponse:
    """A rendered page with its status and extra headers."""
    return HTMLResponse(render(template, shell, **context), status_code=status, headers=headers)


def throttled_error(retry_after: int) -> PageError:
    """The message of a 429: it names the wait so the person does not keep trying."""
    unit = "second" if retry_after == 1 else "seconds"
    return PageError(
        "Too many attempts", f"Wait {retry_after} {unit}, then try again. Nothing was changed."
    )


def render_login(
    request: Request,
    *,
    next_path: str = "/",
    username: str = "",
    error: PageError | None = None,
    signed_out: bool = False,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HTMLResponse:
    """The sign-in page: plain, after sign-out, or after a failed or throttled attempt."""
    shell = shell_for(request, None, "Sign in")
    return page(
        "login.html",
        shell,
        status=status,
        headers=headers,
        next_path=safe_next(next_path),
        username=username,
        error=error,
        signed_out=signed_out,
    )


def render_setup(
    request: Request,
    *,
    username: str = "",
    field_errors: dict[str, str] | None = None,
    error: PageError | None = None,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HTMLResponse:
    """The first-run setup page: plain, with a field in error, or after a throttled attempt.

    ``field_errors`` maps ``code``, ``username`` or ``password`` to the message shown next to
    that field; the help text stays. The code and the password are never filled back in.
    """
    shell = shell_for(request, None, "Create the first admin")
    return page(
        "setup.html",
        shell,
        status=status,
        headers=headers,
        username=username,
        field_errors=field_errors or {},
        error=error,
    )


def sign_in_target(path: str, *, admin_exists: bool, method: str = "GET") -> str:
    """Where a browser without a session goes: the setup page first, else the sign-in page.

    The page it asked for is carried in ``next`` so the sign-in brings it back there, unless it
    was the start page, not a local path, or not a page request: a form post cannot be sent
    back to, because its address answers only to that form (405), so signing in goes to the
    start page instead.
    """
    if not admin_exists:
        return SETUP_PATH
    if method.upper() not in ("GET", "HEAD"):
        return LOGIN_PATH
    local = safe_next(path)
    if local == "/" or local != path:
        return LOGIN_PATH
    return f"{LOGIN_PATH}?next={quote(local, safe='/?=')}"


def status_page(
    request: Request,
    principal: Principal | None,
    status: int,
    headers: Mapping[str, str] | None = None,
) -> HTMLResponse:
    """The designed page of a status in ``STATUS_PAGES`` (403, 404, 405, 500, 503).

    ``headers`` are the headers the refusal carries (``Allow`` on a 405, ``Retry-After`` on a
    503); the page keeps them, because a page instead of the JSON answer changes the body only.
    """
    title, text = STATUS_PAGES[status]
    shell = shell_for(request, principal, title)
    return page(
        "status.html",
        shell,
        status=status,
        headers=dict(headers) if headers else None,
        error=PageError(title, text),
    )


async def handle_validation_error(request: Request, exc: Exception) -> Response:
    """An address whose id is not a number in range (``/changes/abc``) is a missing page.

    A browser asking for a page gets the designed not-found page; every other client, and any
    error that is not about the path, gets FastAPI's own 422 answer, unchanged.
    """
    if not isinstance(exc, RequestValidationError):
        raise exc
    in_path = all(error.get("loc", ("",))[0] == "path" for error in exc.errors())
    if in_path and wants_html(request) and is_page_path(request.url.path):
        auth: AuthService | None = request.app.state.auth
        principal = None
        if auth is not None:
            principal = await run_in_threadpool(
                auth.authenticate, request.cookies.get(SESSION_COOKIE)
            )
        return status_page(request, principal, 404)
    return await request_validation_exception_handler(request, exc)


async def handle_http_exception(request: Request, exc: Exception) -> Response:
    """Pages for a browser, the default JSON answer for everyone else.

    Registered for ``HTTPException``. 401 sends the browser to sign in (or to the setup page
    while no admin exists); any status with a page in ``STATUS_PAGES`` (403, 404, 405, 500 and
    503) renders it with the shell of whoever is signed in and keeps the headers of the refusal
    (``Allow`` on a 405). Every other status, every API path and every non-browser client get
    FastAPI's own answer, unchanged.
    """
    if not isinstance(exc, StarletteHTTPException):
        raise exc
    path = request.url.path
    auth: AuthService | None = request.app.state.auth
    if wants_html(request) and is_page_path(path):
        if exc.status_code == 401 and auth is not None:
            admin_exists = await run_in_threadpool(auth.has_admin)
            target = sign_in_target(
                current_path(request), admin_exists=admin_exists, method=request.method
            )
            return RedirectResponse(target, status_code=303)
        if exc.status_code in STATUS_PAGES:
            principal = None
            if auth is not None:
                principal = await run_in_threadpool(
                    auth.authenticate, request.cookies.get(SESSION_COOKIE)
                )
            return status_page(request, principal, exc.status_code, exc.headers)
    return await http_exception_handler(request, exc)


async def handle_unhandled_error(request: Request, exc: Exception) -> Response:
    """An unhandled error: the designed 500 page for a browser, a plain-text 500 otherwise.

    Registered for ``Exception``. Starlette raises the error again after this handler answers,
    so the server still logs the traceback. An API path and every non-browser client get the
    plain text "Internal Server Error", so the application owns the answer instead of leaving
    it to the server's fallback (no body, no content type).
    """
    if wants_html(request) and is_page_path(request.url.path):
        principal = None
        auth: AuthService | None = request.app.state.auth
        if auth is not None:
            try:
                principal = await run_in_threadpool(
                    auth.authenticate, request.cookies.get(SESSION_COOKIE)
                )
            except Exception:
                principal = None
        response = status_page(request, principal, 500)
        # this handler runs outside the hardening middleware (Starlette puts the handler of
        # ``Exception`` in the outermost error middleware), so the page carries the security
        # headers itself; the import stays local because the middleware imports this module
        from driftsniff.web.csrf import NO_STORE, SECURITY_HEADERS

        response.headers["Cache-Control"] = NO_STORE
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        return response
    return PlainTextResponse("Internal Server Error", status_code=500)
