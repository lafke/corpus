"""The weaknesses of scenario cases: definition, when the label holds and where it stops.

Names follow CWE content version 4.21 (https://cwe.mitre.org/). ``condition`` is what makes the
vulnerable member vulnerable; ``limits`` is what the label does not claim.
"""

from __future__ import annotations

from dataclasses import dataclass

CWE_VERSION = "4.21"


@dataclass(frozen=True)
class Weakness:
    category: str
    name: str
    subject: str
    condition: str
    limits: str


def _injection(category: str, name: str, subject: str, what: str) -> Weakness:
    return Weakness(
        category,
        name,
        subject,
        f"Externally controlled data becomes part of {what} without neutralization.",
        "The label covers this sink only and assumes the input channel is attacker controlled.",
    )


CATALOG: dict[str, Weakness] = {
    "CWE-22": _injection(
        "path-traversal",
        "Improper Limitation of a Pathname to a Restricted Directory",
        "a file operation",
        "a path under a restricted directory",
    ),
    "CWE-78": _injection(
        "command-injection",
        "Improper Neutralization of Special Elements used in an OS Command",
        "a process call",
        "an operating system command",
    ),
    "CWE-79": _injection(
        "cross-site-scripting",
        "Improper Neutralization of Input During Web Page Generation",
        "a page renderer",
        "a web page",
    ),
    "CWE-89": _injection(
        "sql-injection",
        "Improper Neutralization of Special Elements used in an SQL Command",
        "a database query",
        "an SQL command",
    ),
    "CWE-90": _injection(
        "ldap-injection",
        "Improper Neutralization of Special Elements used in an LDAP Query",
        "a directory search",
        "an LDAP query",
    ),
    "CWE-95": _injection(
        "eval-injection",
        "Improper Neutralization of Directives in Dynamically Evaluated Code",
        "an evaluation call",
        "dynamically evaluated code",
    ),
    "CWE-306": Weakness(
        "missing-authentication",
        "Missing Authentication for Critical Function",
        "a critical operation",
        "A critical operation runs and nothing in the handler establishes who asks.",
        "Assumes no authentication in front of the handler, such as a gateway or middleware.",
    ),
    "CWE-327": Weakness(
        "risky-algorithm",
        "Use of a Broken or Risky Cryptographic Algorithm",
        "an encryption call",
        "DES or ECB mode protects data that must stay confidential.",
        "Judges the algorithm and mode only, not key handling, nonces or authentication of data.",
    ),
    "CWE-328": Weakness(
        "weak-hash",
        "Use of Weak Hash",
        "a digest",
        "MD5 or SHA-1 is used where collision or preimage resistance matters.",
        "Assumes the digest serves a security purpose. It is not a password storage judgement.",
    ),
    "CWE-338": Weakness(
        "weak-random",
        "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
        "a token generator",
        "A token that must be unpredictable comes from a non-cryptographic generator.",
        "Assumes the value is used in a security context.",
    ),
    "CWE-347": Weakness(
        "unverified-signature",
        "Improper Verification of Cryptographic Signature",
        "a token decoder",
        "Claims of a signed token are used without verifying its signature.",
        "Does not judge the strength or storage of the key, or claim validation.",
    ),
    "CWE-352": Weakness(
        "cross-site-request-forgery",
        "Cross-Site Request Forgery (CSRF)",
        "a state change",
        "A signed-in user's state change relies on cookies and checks no request token.",
        "Assumes cookie authentication and no framework or proxy protection outside the case.",
    ),
    "CWE-362": Weakness(
        "race-condition",
        "Concurrent Execution using Shared Resource with Improper Synchronization "
        "('Race Condition')",
        "a shared file",
        "A file is checked and then created in two steps that another actor can interleave.",
        "Covers this check-then-act form only, and assumes concurrent access to the directory.",
    ),
    "CWE-400": Weakness(
        "resource-consumption",
        "Uncontrolled Resource Consumption",
        "a memory allocation",
        "An allocation size follows the input with no upper bound.",
        "Assumes no request limit outside the case bounds the value.",
    ),
    "CWE-501": Weakness(
        "trust-boundary",
        "Trust Boundary Violation",
        "a session store",
        "Unvalidated input is stored in the session next to trusted data.",
        "A design weakness: the label does not claim that a later use is exploitable.",
    ),
    "CWE-502": _injection(
        "deserialization",
        "Deserialization of Untrusted Data",
        "a deserializer",
        "objects built by a deserializer that can construct arbitrary types",
    ),
    "CWE-601": _injection(
        "open-redirect",
        "URL Redirection to Untrusted Site ('Open Redirect')",
        "a redirect",
        "a redirect target",
    ),
    "CWE-611": Weakness(
        "xml-external-entity",
        "Improper Restriction of XML External Entity Reference",
        "an XML parser",
        "Untrusted XML is parsed with external entity resolution enabled.",
        "Judges the parser settings written in the case, not the defaults of other versions.",
    ),
    "CWE-614": Weakness(
        "cookie-without-secure",
        "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
        "a cookie",
        "A session cookie is set without the Secure attribute.",
        "Assumes HTTPS sessions and no global cookie configuration outside the case.",
    ),
    "CWE-639": Weakness(
        "object-level-authorization",
        "Authorization Bypass Through User-Controlled Key",
        "a record lookup",
        "A signed-in user selects a record by a key they control and the query ignores the owner.",
        "Assumes records belong to users and nothing outside the case filters them.",
    ),
    "CWE-643": _injection(
        "xpath-injection",
        "Improper Neutralization of Data within XPath Expressions",
        "an XML query",
        "an XPath expression",
    ),
    "CWE-862": Weakness(
        "missing-authorization",
        "Missing Authorization",
        "a privileged operation",
        "A privileged operation runs for a signed-in user and nothing checks what they may do.",
        "Assumes no authorization layer in front of the handler.",
    ),
    "CWE-863": Weakness(
        "incorrect-authorization",
        "Incorrect Authorization",
        "a privileged operation",
        "A signed-in user reaches a privileged operation through a role the requester sends.",
        "Covers this form of wrong check only.",
    ),
    "CWE-918": _injection(
        "server-side-request-forgery",
        "Server-Side Request Forgery (SSRF)",
        "an outbound request",
        "the destination of a server-side request",
    ),
    "CWE-943": _injection(
        "nosql-injection",
        "Improper Neutralization of Special Elements in Data Query Logic",
        "a document query",
        "the logic of a document database query (the SQL, LDAP and XPath children excluded)",
    ),
    "CWE-1004": Weakness(
        "cookie-without-httponly",
        "Sensitive Cookie Without 'HttpOnly' Flag",
        "a cookie",
        "A session cookie is set without the HttpOnly attribute.",
        "Assumes the cookie is sensitive and no global configuration outside the case.",
    ),
    "CWE-1333": Weakness(
        "regex-complexity",
        "Inefficient Regular Expression Complexity",
        "a pattern match",
        "Untrusted text is matched by a backtracking pattern with nested quantifiers.",
        "Assumes a backtracking engine and no input length limit outside the case.",
    ),
}


#: Weaknesses that a language does not have in the version a case declares, and why. A vulnerable
#: label there would be false, so the generator writes no such case.
EXCLUDED: dict[tuple[str, str], str] = {
    ("CWE-1333", "java"): (
        "OpenJDK 9 and later memoize regular expression loops, so a nested quantifier such as "
        "(a+)+ no longer takes exponential time on Java 17."
    ),
    ("CWE-1333", "kotlin"): "Kotlin on the JVM uses the Java regular expression engine; see Java.",
    ("CWE-1333", "ruby"): (
        "Ruby 3.2 and later cache matches, so most patterns, this one included, match in linear "
        "time on Ruby 3.3."
    ),
    ("CWE-1333", "php"): (
        "PCRE stops a match at pcre.backtrack_limit, so a request ends early instead of "
        "consuming time without bound."
    ),
    ("CWE-1333", "go"): "The Go regexp package guarantees linear time, so no pattern is slow.",
    ("CWE-400", "php"): (
        "memory_limit ends a PHP request that allocates too much, so one request cannot take the "
        "memory of the server."
    ),
}
