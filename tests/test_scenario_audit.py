"""Regression tests for defects found when the scenario cases were audited by hand.

Each test states a property that a real program needs and that the first version did not have.
They read the generated text only; nothing is executed, imported or built.
"""

import re

import pytest

from corpus.generators.scenario import DIALECTS, sink_for
from corpus.generators.scenario.build import build
from corpus.generators.scenario.techniques import TECHNIQUES
from corpus.generators.spec import Spec
from corpus.parsers import SEMANTIC_GRAMMARS, parse
from corpus.validators.static import static_issues


def program(
    language,
    framework,
    cwe,
    channel="query",
    flow="direct",
    control="straight",
    technique="mitigation",
    layout="single",
    role="vulnerable",
):
    d = DIALECTS[language]
    sink = sink_for(d, d.frameworks[framework], cwe)
    spec = Spec(
        cwe,
        framework,
        channel,
        flow,
        control,
        "none",
        sink.api,
        technique,
        language,
        layout,
        "scenario",
    )
    return build(spec, role, 0)


def entry(language, framework, cwe, **axes):
    files = program(language, framework, cwe, **axes).files
    return next(text for path, text in files.items() if "handler" in path.lower())


# ------------------------------------------------------------------------- path parameters

PATH_ROUTES = {
    ("python", "flask"): r'route\("/items/<(\w+)>"',
    ("python", "fastapi"): r'post\("/items/\{(\w+)\}"',
    ("java", "spring"): r'RequestMapping\("/items/\{term\}"',
    ("kotlin", "spring"): r'RequestMapping\("/items/\{term\}"',
    ("ruby", "sinatra"): r'post\("/items/:id"',
}


@pytest.mark.parametrize(("language", "framework"), PATH_ROUTES)
def test_a_path_parameter_is_declared_in_the_route(language, framework):
    """A path value that no route declares is never set, so the sink would not see input."""
    text = entry(language, framework, "CWE-89", channel="path")
    found = re.search(PATH_ROUTES[(language, framework)], text)
    assert found, text
    if language == "python":
        assert f"({found.group(1)}" in text or f"({found.group(1)})" in text


@pytest.mark.parametrize(("language", "framework"), PATH_ROUTES)
def test_other_channels_keep_the_plain_route(language, framework):
    text = entry(
        language, framework, "CWE-89", channel="query" if framework != "sinatra" else "form"
    )
    assert "/items/" not in text


def test_fastapi_path_parameters_have_no_default():
    """FastAPI rejects a default on a path parameter when the application is built."""
    text = entry("python", "fastapi", "CWE-89", channel="path")
    assert "Path()" in text
    assert 'Path("")' not in text


# ------------------------------------------------------------------------- coherent programs


def static_problems(language, framework, cwe, **axes):
    found = []
    for path, text in program(language, framework, cwe, **axes).files.items():
        if path.endswith(SEMANTIC_GRAMMARS[language][0]):
            found += [str(i) for i in static_issues(language, path, parse(language, text))]
    return found


def test_go_declares_nothing_it_does_not_read():
    found = []
    for technique in TECHNIQUES:
        for role in ("vulnerable", "safe"):
            found += static_problems("go", "net-http", "CWE-89", technique=technique, role=role)
    assert not found, found


@pytest.mark.parametrize("language", ["java", "kotlin", "csharp", "go", "python", "ruby", "php"])
def test_recursion_compares_an_integer_with_an_integer(language):
    framework = next(iter(DIALECTS[language].frameworks))
    assert not static_problems(language, framework, "CWE-89", flow="recursion")


@pytest.mark.parametrize("language", ["javascript", "typescript"])
@pytest.mark.parametrize("flow", ["async", "promise"])
def test_awaited_flows_live_in_async_functions(language, flow):
    for layout in ("single", "service", "layered"):
        assert not static_problems(language, "express", "CWE-89", flow=flow, layout=layout)
    service = program(language, "express", "CWE-89", flow=flow, layout="service").files
    text = next(t for p, t in service.items() if "service" in p)
    assert "export async function" in text
    handler = entry(language, "express", "CWE-89", flow=flow, layout="service")
    assert "await prepareEntry(" in handler


def test_websocket_handlers_await_instead_of_starting_a_loop():
    """``asyncio.run`` inside a running event loop raises, so the sink would not be reached."""
    for layout in ("single", "service"):
        files = program(
            "python", "websockets", "CWE-89", channel="websocket", flow="async", layout=layout
        ).files
        assert not any("asyncio.run" in text for text in files.values())
        assert not static_problems(
            "python", "websockets", "CWE-89", channel="websocket", flow="async", layout=layout
        )
    service = program(
        "python", "websockets", "CWE-89", channel="websocket", flow="async", layout="service"
    ).files
    assert "async def prepare_entry" in next(t for p, t in service.items() if "service" in p)


def test_a_lambda_in_a_sink_captures_a_local_that_is_assigned_once():
    """Java rejects a lambda over a variable that changes; a reassigning flow must not feed one."""
    found = []
    for technique in ("mitigation", "overwrite", "safe-branch", "context-sensitive"):
        for flow in ("reassignment", "direct"):
            found += static_problems(
                "java", "servlet", "CWE-643", flow=flow, technique=technique, role="safe"
            )
    assert not found, found


# ------------------------------------------------------------------------- values that fit a sink


def test_a_numeric_sink_is_given_numbers():
    """``int("daily")`` always fails, so a safe member built on it would not show a barrier."""
    for technique in ("validated-input", "validated-return", "trusted-source"):
        text = entry("python", "flask", "CWE-400", technique=technique, role="safe")
        assert "daily" not in text and "reports" not in text, text
        assert '"64"' in text


@pytest.mark.parametrize(
    ("language", "framework", "cwe", "constant"),
    [
        ("python", "flask", "CWE-611", "<items/>"),
        ("python", "flask", "CWE-918", "https://example.invalid/items"),
        ("python", "flask", "CWE-601", ' = "/items"'),
        ("python", "flask", "CWE-95", '"1"'),
        ("php", "laravel", "CWE-95", "'1;'"),
        ("python", "flask", "CWE-502", '"N."'),
    ],
)
def test_a_constant_is_a_value_the_sink_can_take(language, framework, cwe, constant):
    text = entry(language, framework, cwe, technique="trusted-source", role="safe")
    assert constant in text, text


@pytest.mark.parametrize(
    ("language", "framework", "cwe"),
    [
        ("python", "flask", "CWE-502"),
        ("python", "flask", "CWE-347"),
        ("java", "servlet", "CWE-502"),
    ],
)
def test_an_opaque_payload_has_no_allow_list(language, framework, cwe):
    """No one lists the tokens or serialized objects that a service accepts."""
    d = DIALECTS[language]
    sink = sink_for(d, d.frameworks[framework], cwe)
    from corpus.generators.scenario.techniques import techniques_of

    wanted = {"validated-input", "partial-validation", "validated-return"}
    assert not wanted & set(techniques_of(sink))


def test_a_partial_check_leaves_values_of_any_length_that_an_attacker_can_use():
    """A check on short values only is bypassed by a long payload, which every weakness allows.

    The first version skipped the check for values of eight characters or fewer, which cannot
    carry an XML entity, a token or a regular expression attack.
    """
    text = entry("python", "flask", "CWE-89", technique="partial-validation")
    assert "len(" in text and "< 32" in text and "> 8" not in text
    safe = entry("python", "flask", "CWE-89", technique="partial-validation", role="safe")
    assert '!= ""' in safe


def test_length_limits_leave_room_for_real_payloads():
    for control in ("nested-branch", "short-circuit"):
        text = entry("python", "flask", "CWE-89", control=control)
        assert "< 4096" in text and "256" not in text
    text = entry("python", "flask", "CWE-89", technique="validated-input")
    assert "> 4096" in text


# ------------------------------------------------------------------------- run-time conditions


def test_a_weakness_that_the_runtime_prevents_is_not_generated():
    """The version a case declares must really have the weakness.

    Java 9 and later memoize regular expression loops, Ruby 3.2 and later match most patterns in
    linear time, PHP stops a match at ``pcre.backtrack_limit``, and ``memory_limit`` ends a PHP
    request that allocates too much. A vulnerable label there would be false.
    """
    from corpus.generators.scenario import space
    from corpus.generators.scenario.catalog import EXCLUDED

    assert {("CWE-1333", "java"), ("CWE-1333", "kotlin"), ("CWE-1333", "ruby")} <= set(EXCLUDED)
    assert {("CWE-1333", "php"), ("CWE-400", "php")} <= set(EXCLUDED)
    for (cwe, language), reason in EXCLUDED.items():
        assert len(reason) > 30
        assert cwe not in space.cwes_of(language), (cwe, language)


def test_the_catalog_keeps_the_weaknesses_that_do_hold():
    from corpus.generators.scenario import space

    for language in ("python", "javascript", "typescript", "csharp"):
        assert "CWE-1333" in space.cwes_of(language)
    for language in ("java", "kotlin", "ruby", "go", "csharp", "python"):
        assert "CWE-400" in space.cwes_of(language)


# ------------------------------------------------------------------------- sinks that run


def sink_text(language, framework, cwe, role, **axes):
    return entry(language, framework, cwe, role=role, **axes)


@pytest.mark.parametrize(
    ("language", "framework"),
    [("javascript", "express"), ("php", "laravel"), ("ruby", "rails")],
)
def test_the_risky_cipher_is_one_that_openssl_3_still_provides(language, framework):
    """Single DES is not in the default provider of OpenSSL 3, so ``des-ecb`` always raises."""
    text = sink_text(language, framework, "CWE-327", "vulnerable")
    assert "des-ede3" in text and "des-ecb" not in text


def test_ciphers_are_initialised_before_they_encrypt():
    ruby = sink_text("ruby", "rails", "CWE-327", "vulnerable")
    assert ruby.index(".key =") < ruby.index(".update(")
    for language, framework in (("java", "servlet"), ("kotlin", "ktor")):
        text = sink_text(language, framework, "CWE-327", "vulnerable")
        assert "init(" in text and text.index("init(") < text.index("doFinal(")


def test_an_encryption_key_does_not_include_the_input():
    text = sink_text("go", "net-http", "CWE-327", "vulnerable")
    assert 'DATA_KEY"))' in text and "+ " not in text.split("des.NewCipher", 1)[1].split("\n")[0]


def test_the_authenticated_cipher_never_reuses_a_nonce():
    """A fixed nonce under GCM breaks the mode, so it would make the safe member unsafe."""
    text = sink_text("csharp", "aspnet", "CWE-327", "safe")
    assert "new byte[12]" not in text and "RandomNumberGenerator.GetBytes(12)" in text


def test_random_tokens_are_long_and_available():
    go = sink_text("go", "net-http", "CWE-338", "safe")
    assert "rand.Text" not in go and "rand.Read" in go  # rand.Text needs Go 1.24
    csharp = sink_text("csharp", "aspnet", "CWE-338", "safe")
    assert "GetInt32" not in csharp and "GetBytes(16)" in csharp


def test_ldap_filters_are_sent_and_escaped_with_a_real_function():
    go = sink_text("go", "net-http", "CWE-90", "vulnerable")
    assert ".Search(" in go  # a request that is built and not sent injects nothing
    assert "Ldap.FilterEncode" not in sink_text("csharp", "aspnet", "CWE-90", "safe")
    ruby = sink_text("ruby", "rails", "CWE-90", "safe")
    assert "Filter.escape(" in ruby  # eq() alone turns a * into a wildcard
    assert 'from "ldapts"' in sink_text("javascript", "express", "CWE-90", "safe")


@pytest.mark.parametrize(
    ("language", "framework", "marker"),
    [
        ("csharp", "aspnet", ".Load("),
        ("php", "laravel", "->load("),
        ("ruby", "rails", "File.read("),
    ],
)
def test_xpath_runs_on_a_document(language, framework, marker):
    assert marker in sink_text(language, framework, "CWE-643", "vulnerable")


def test_dotnet_deserialization_uses_a_formatter_that_is_enabled():
    """BinaryFormatter is disabled in ASP.NET Core and gone from .NET 9."""
    bad = sink_text("csharp", "aspnet", "CWE-502", "vulnerable")
    good = sink_text("csharp", "aspnet", "CWE-502", "safe")
    assert "BinaryFormatter" not in bad
    assert "TypeNameHandling.All" in bad and "TypeNameHandling" not in good


@pytest.mark.parametrize(
    ("language", "framework", "use"),
    [
        ("python", "flask", 'print(claims["sub"])'),
        ("javascript", "express", "console.log(claims"),
        ("go", "net-http", 'log.Println(claims["sub"])'),
        ("php", "laravel", "error_log($claims['sub'])"),
        ("ruby", "rails", 'puts(claims[0]["sub"])'),
    ],
)
def test_the_claims_of_a_token_are_used(language, framework, use):
    """A token that is decoded and dropped does not show the weakness."""
    for role in ("vulnerable", "safe"):
        assert use in sink_text(language, framework, "CWE-347", role)


def test_a_failed_signature_check_ends_the_go_member_that_verifies():
    text = sink_text("go", "net-http", "CWE-347", "safe")
    assert "err == nil" in text and text.index("err == nil") < text.index("log.Println")


# ------------------------------------------------------------------------- framework behaviour


def test_a_next_upload_reads_the_file_name_not_the_object_text():
    """``File#toString()`` is ``[object File]``: the attacker would not control the value."""
    for language in ("javascript", "typescript"):
        text = entry(language, "nextjs", "CWE-89", channel="upload")
        assert "toString()" not in text and ".name" in text


def test_a_next_redirect_resolves_against_the_request_url():
    """``Response.redirect`` throws for a relative URL, so the safe member must pass a full one."""
    for role in ("vulnerable", "safe"):
        text = entry("javascript", "nextjs", "CWE-601", role=role)
        assert "Response.redirect(new URL(" in text and "request.url" in text


@pytest.mark.parametrize(
    ("language", "framework", "marker"),
    [("java", "servlet", "setContentType"), ("go", "net-http", "Content-Type")],
)
def test_html_is_sent_as_html(language, framework, marker):
    """A response without a type is sniffed; saying it is HTML removes that doubt."""
    assert marker in entry(language, framework, "CWE-79")


# ------------------------------------------------------------------------- access control

ACCESS = ("CWE-306", "CWE-862", "CWE-863", "CWE-639", "CWE-352")
ACCESS_FRAMEWORKS = [
    ("python", "flask"),
    ("python", "django"),
    ("javascript", "express"),
    ("typescript", "express"),
    ("php", "laravel"),
    ("ruby", "rails"),
    ("java", "servlet"),
    ("csharp", "aspnet"),
]
AUTHENTICATION = re.compile(
    r'"user_id" not in session|is_authenticated|req\.session\.userId\)'
    r"|Auth::check|unless session\[:user_id\]|getUserPrincipal|IsAuthenticated"
)


def _access_cwes(language, framework):
    d = DIALECTS[language]
    return [c for c in ACCESS if sink_for(d, d.frameworks[framework], c)]


@pytest.mark.parametrize(("language", "framework"), ACCESS_FRAMEWORKS)
@pytest.mark.parametrize("role", ["vulnerable", "safe"])
def test_each_access_weakness_has_a_program_of_its_own(language, framework, role):
    """Two weaknesses that render the same program cannot both keep their case after dedupe."""
    cwes = _access_cwes(language, framework)
    texts = {cwe: entry(language, framework, cwe, role=role) for cwe in cwes}
    for a in cwes:
        for b in cwes:
            assert a >= b or texts[a] != texts[b], (a, b, role)


@pytest.mark.parametrize(("language", "framework"), ACCESS_FRAMEWORKS)
def test_only_missing_authentication_lacks_the_login_check(language, framework):
    """CWE-862, 863, 639 and 352 assume a signed-in user; without one the case is CWE-306."""
    assert not AUTHENTICATION.search(entry(language, framework, "CWE-306"))
    for cwe in set(_access_cwes(language, framework)) - {"CWE-306"}:
        for role in ("vulnerable", "safe"):
            text = entry(language, framework, cwe, role=role)
            assert AUTHENTICATION.search(text), (cwe, role)


@pytest.mark.parametrize(("language", "framework"), ACCESS_FRAMEWORKS)
def test_authorization_cases_differ_in_the_role_check(language, framework):
    missing = entry(language, framework, "CWE-862")
    claimed = entry(language, framework, "CWE-863")
    server = entry(language, framework, "CWE-863", role="safe")
    assert "role" not in missing.lower() and "admin" not in missing.lower()
    assert re.search(r"role|admin", claimed, re.I)
    assert claimed != server
    assert not re.search(r"(query|GET|input|params)\W+\[?['\"]?role", server)


@pytest.mark.parametrize(
    ("language", "framework"), [("python", "flask"), ("javascript", "express")]
)
def test_the_token_check_fails_closed_when_no_token_was_issued(language, framework):
    """``undefined !== undefined`` is false: the first form of the check let a request through."""
    text = entry(language, framework, "CWE-352", role="safe")
    assert re.search(r"not expected|!expected|!req\.session\.formToken", text)


def test_sqlite_writes_are_committed():
    """A DELETE through ``connect().execute`` is rolled back when the connection closes."""
    for cwe in _access_cwes("python", "flask"):
        text = entry("python", "flask", cwe)
        assert "isolation_level=None" in text or "commit" in text, cwe


def test_access_weaknesses_exist_where_the_framework_defines_the_check():
    """Each pair has a check the framework itself defines, so the case needs no outside setup."""
    wanted = {
        ("java", "servlet"): {"CWE-306", "CWE-862", "CWE-863", "CWE-639", "CWE-352"},
        ("csharp", "aspnet"): {"CWE-306", "CWE-862", "CWE-863", "CWE-639"},
    }
    for (language, framework), cwes in wanted.items():
        assert set(_access_cwes(language, framework)) == cwes


def test_the_servlet_token_check_fails_closed():
    text = entry("java", "servlet", "CWE-352", role="safe")
    assert "expected == null" in text and "getHeader" in text


def test_asp_net_checks_use_the_identity_of_the_request():
    safe = entry("csharp", "aspnet", "CWE-862", role="safe")
    assert "User.IsInRole" in safe and "User.Identity" in safe
    assert "Request.Query" in entry("csharp", "aspnet", "CWE-863")
