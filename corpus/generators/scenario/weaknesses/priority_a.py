"""LDAP, XPath, document query and XML injection, weak cryptography, cookies and sessions."""

from __future__ import annotations

from corpus.generators.scenario.model import Sink


def _injection(api: str, bad: str, good: str, mitigation: str, **more) -> Sink:
    return Sink(api, bad, good, mitigation, **more)


def _choice(api: str, bad: str, good: str, good_api: str, mitigation: str, **more) -> Sink:
    """A weakness that the operation decides, whatever the value is."""
    return Sink(api, bad, good, mitigation, good_api=good_api, taint=False, **more)


def _lines(*text: str) -> str:
    return "\n".join(text)


def _go(*packages: str) -> tuple[str, ...]:
    return tuple(f'import "{package}"' for package in packages)


def _req(*names: str) -> tuple[str, ...]:
    return tuple(f'require "{name}"' for name in names)


# --------------------------------------------------------------------------------- Python

PYTHON = {
    "CWE-90": _injection(
        "search_s",
        'ldap.initialize("ldap://directory.invalid").search_s('
        '"dc=items", ldap.SCOPE_SUBTREE, "(uid=" + {v} + ")")',
        'ldap.initialize("ldap://directory.invalid").search_s('
        '"dc=items", ldap.SCOPE_SUBTREE, "(uid=" + ldap.filter.escape_filter_chars({v}) + ")")',
        "ldap-escape",
        imports=("import ldap",),
        good_imports=("import ldap", "import ldap.filter"),
    ),
    "CWE-327": _choice(
        "DES.new",
        'DES.new(os.environb[b"DATA_KEY"], DES.MODE_ECB).encrypt({v}.encode().ljust(64))',
        'AES.new(os.environb[b"DATA_KEY"], AES.MODE_GCM).encrypt({v}.encode())',
        "AES.new",
        "authenticated-cipher",
        imports=("import os", "from Crypto.Cipher import DES"),
        good_imports=("import os", "from Crypto.Cipher import AES"),
    ),
    "CWE-328": _choice(
        "md5",
        "hashlib.md5({v}.encode()).hexdigest()",
        "hashlib.sha256({v}.encode()).hexdigest()",
        "sha256",
        "strong-hash",
        imports=("import hashlib",),
    ),
    "CWE-338": _choice(
        "getrandbits",
        'session_token = str(random.getrandbits(128)) + ":" + {v}',
        'session_token = secrets.token_hex(16) + ":" + {v}',
        "token_hex",
        "system-random",
        imports=("import random",),
        good_imports=("import secrets",),
    ),
    "CWE-611": _injection(
        "fromstring",
        "etree.fromstring({v}.encode(), etree.XMLParser(resolve_entities=True))",
        "etree.fromstring({v}.encode(), etree.XMLParser(resolve_entities=False))",
        "entities-disabled",
        imports=("from lxml import etree",),
    ),
    "CWE-643": _injection(
        "xpath",
        'etree.parse("items.xml").xpath("//item[@name=\'" + {v} + "\']")',
        'etree.parse("items.xml").xpath("//item[@name=$name]", name={v})',
        "xpath-variable",
        imports=("from lxml import etree",),
    ),
    "CWE-943": _injection(
        "find",
        'MongoClient().shop.items.find({"$where": "this.name == \'" + {v} + "\'"})',
        'MongoClient().shop.items.find({"name": {v}})',
        "typed-query",
        imports=("from pymongo import MongoClient",),
    ),
}

# --------------------------------------------------------------------------------- Node

NODE = {
    "CWE-90": _injection(
        "search",
        'await new Client({ url: "ldap://directory.invalid" }).search("dc=items", '
        '{ filter: "(uid=" + {v} + ")" });',
        'await new Client({ url: "ldap://directory.invalid" }).search("dc=items", '
        '{ filter: new EqualityFilter({ attribute: "uid", value: {v} }) });',
        "ldap-filter-object",
        imports=('import { Client } from "ldapts";',),
        good_imports=('import { Client, EqualityFilter } from "ldapts";',),
    ),
    "CWE-327": _choice(
        "des-ede3",
        'createCipheriv("des-ede3", process.env.DATA_KEY, null).update({v});',
        'createCipheriv("aes-256-gcm", process.env.DATA_KEY, randomBytes(12)).update({v});',
        "aes-256-gcm",
        "authenticated-cipher",
        imports=('import { createCipheriv } from "node:crypto";',),
        good_imports=('import { createCipheriv, randomBytes } from "node:crypto";',),
    ),
    "CWE-328": _choice(
        "md5",
        'createHash("md5").update({v}).digest("hex");',
        'createHash("sha256").update({v}).digest("hex");',
        "sha256",
        "strong-hash",
        imports=('import { createHash } from "node:crypto";',),
    ),
    "CWE-338": _choice(
        "Math.random",
        'const sessionToken = Math.random().toString(36) + ":" + {v};',
        'const sessionToken = randomBytes(16).toString("hex") + ":" + {v};',
        "randomBytes",
        "system-random",
        good_imports=('import { randomBytes } from "node:crypto";',),
    ),
    "CWE-611": _injection(
        "parseXml",
        "libxmljs.parseXml({v}, { noent: true });",
        "libxmljs.parseXml({v}, { noent: false });",
        "entities-disabled",
        imports=('import libxmljs from "libxmljs2";',),
    ),
    "CWE-643": _injection(
        "select",
        'xpath.select("//item[@name=\'" + {v} + "\']", catalog);',
        'xpath.parse("//item[@name=$name]").select({ node: catalog, variables: { name: {v} } });',
        "xpath-variable",
        imports=('import xpath from "xpath";', 'import { catalog } from "database";'),
    ),
    "CWE-943": _injection(
        "find",
        'await db.items.find({ $where: "this.name == \'" + {v} + "\'" });',
        "await db.items.find({ name: String({v}) });",
        "typed-query",
        imports=('import { db } from "database";',),
    ),
}

# --------------------------------------------------------------------------------- Go

GO = {
    "CWE-90": _injection(
        "NewSearchRequest",
        'conn, err := ldap.DialURL("ldap://directory.invalid")\n'
        "if err == nil {\n"
        '    _, _ = conn.Search(ldap.NewSearchRequest("dc=items", 2, 0, 0, 0, false, '
        '"(uid=" + {v} + ")", nil, nil))\n}',
        'conn, err := ldap.DialURL("ldap://directory.invalid")\n'
        "if err == nil {\n"
        '    _, _ = conn.Search(ldap.NewSearchRequest("dc=items", 2, 0, 0, 0, false, '
        '"(uid=" + ldap.EscapeFilter({v}) + ")", nil, nil))\n}',
        "ldap-escape",
        imports=_go("github.com/go-ldap/ldap/v3"),
    ),
    "CWE-327": _choice(
        "des.NewCipher",
        'if block, err := des.NewCipher([]byte(os.Getenv("DATA_KEY"))); err == nil {\n'
        "    sealed := make([]byte, des.BlockSize)\n"
        '    block.Encrypt(sealed, []byte(fmt.Sprintf("%-8.8s", {v})))\n}',
        'if block, err := aes.NewCipher([]byte(os.Getenv("DATA_KEY"))); err == nil {\n'
        "    if aead, err := cipher.NewGCM(block); err == nil {\n"
        "        nonce := make([]byte, aead.NonceSize())\n"
        "        _, _ = rand.Read(nonce)\n"
        "        _ = aead.Seal(nil, nonce, []byte({v}), nil)\n    }\n}",
        "aes.NewCipher",
        "strong-cipher",
        imports=_go("crypto/des", "fmt", "os"),
        good_imports=_go("crypto/aes", "crypto/cipher", "crypto/rand", "os"),
    ),
    "CWE-328": _choice(
        "md5.Sum",
        "_ = md5.Sum([]byte({v}))",
        "_ = sha256.Sum256([]byte({v}))",
        "sha256.Sum256",
        "strong-hash",
        imports=_go("crypto/md5"),
        good_imports=_go("crypto/sha256"),
    ),
    "CWE-338": _choice(
        "rand.Int63",
        'sessionToken := fmt.Sprint(rand.Int63()) + ":" + {v}\n_ = sessionToken',
        "tokenBytes := make([]byte, 16)\n_, _ = rand.Read(tokenBytes)\n"
        'sessionToken := hex.EncodeToString(tokenBytes) + ":" + {v}\n_ = sessionToken',
        "rand.Read",
        "system-random",
        imports=_go("fmt", "math/rand"),
        good_imports=_go("crypto/rand", "encoding/hex"),
    ),
}

# --------------------------------------------------------------------------------- PHP

PHP = {
    "CWE-90": _injection(
        "ldap_search",
        "ldap_search(ldap_connect('ldap://directory.invalid'), 'dc=items', '(uid=' . {v} . ')');",
        "ldap_search(ldap_connect('ldap://directory.invalid'), 'dc=items', "
        "'(uid=' . ldap_escape({v}, '', LDAP_ESCAPE_FILTER) . ')');",
        "ldap-escape",
    ),
    "CWE-327": _choice(
        "des-ede3",
        "openssl_encrypt({v}, 'des-ede3', getenv('DATA_KEY'));",
        "openssl_encrypt({v}, 'aes-256-gcm', getenv('DATA_KEY'), 0, random_bytes(12), $tag);",
        "aes-256-gcm",
        "authenticated-cipher",
    ),
    "CWE-328": _choice("md5", "md5({v});", "hash('sha256', {v});", "sha256", "strong-hash"),
    "CWE-338": _choice(
        "mt_rand",
        "$sessionToken = mt_rand() . ':' . {v};",
        "$sessionToken = bin2hex(random_bytes(16)) . ':' . {v};",
        "random_bytes",
        "system-random",
    ),
    "CWE-611": _injection(
        "loadXML",
        "(new \\DOMDocument())->loadXML({v}, LIBXML_NOENT);",
        "(new \\DOMDocument())->loadXML({v}, LIBXML_NONET);",
        "entities-disabled",
    ),
    "CWE-643": _injection(
        "query",
        "$catalog = new \\DOMDocument();\n$catalog->load('items.xml');\n"
        '(new \\DOMXPath($catalog))->query("//item[@name=\'" . {v} . "\']");',
        "$catalog = new \\DOMDocument();\n$catalog->load('items.xml');\n"
        "(new \\DOMXPath($catalog))->query('//item[@name=' . (str_contains({v}, \"'\") ? "
        "\"''\" : \"'\" . {v} . \"'\") . ']');",
        "xpath-literal",
    ),
    "CWE-943": _injection(
        "find",
        "(new \\MongoDB\\Client())->shop->items->find("
        "['$where' => \"this.name == '\" . {v} . \"'\"]);",
        "(new \\MongoDB\\Client())->shop->items->find(['name' => (string) {v}]);",
        "typed-query",
    ),
}

# --------------------------------------------------------------------------------- Java

_JAVA_XML = "var factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();\n"
_JAVA_PARSE = (
    "factory.newDocumentBuilder().parse(new java.io.ByteArrayInputStream({v}.getBytes()));"
)
_DOCTYPE = '"http://apache.org/xml/features/disallow-doctype-decl"'
_JAVA_XPATH = "var xpath = javax.xml.xpath.XPathFactory.newInstance().newXPath();\n"

JAVA = {
    "CWE-90": _injection(
        "search",
        'new javax.naming.directory.InitialDirContext().search("dc=items", '
        '"(uid=" + {v} + ")", null);',
        'new javax.naming.directory.InitialDirContext().search("dc=items", '
        '"(uid={0})", new Object[] { {v} }, null);',
        "ldap-parameter",
    ),
    "CWE-327": _choice(
        "DES/ECB",
        'var cipher = javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding");\n'
        "cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec("
        'System.getenv("DATA_KEY").getBytes(), "DES"));\n'
        "cipher.doFinal({v}.getBytes());",
        'var cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");\n'
        "cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec("
        'System.getenv("DATA_KEY").getBytes(), "AES"));\n'
        "cipher.doFinal({v}.getBytes());",
        "AES/GCM",
        "authenticated-cipher",
    ),
    "CWE-328": _choice(
        "MD5",
        'java.security.MessageDigest.getInstance("MD5").digest({v}.getBytes());',
        'java.security.MessageDigest.getInstance("SHA-256").digest({v}.getBytes());',
        "SHA-256",
        "strong-hash",
    ),
    "CWE-338": _choice(
        "java.util.Random",
        'var sessionToken = new java.util.Random().nextLong() + ":" + {v};',
        'var sessionToken = new java.security.SecureRandom().nextLong() + ":" + {v};',
        "SecureRandom",
        "system-random",
    ),
    "CWE-611": _injection(
        "parse",
        _JAVA_XML + _JAVA_PARSE,
        _JAVA_XML + "factory.setFeature(" + _DOCTYPE + ", true);\n" + _JAVA_PARSE,
        "doctype-disallowed",
    ),
    "CWE-643": _injection(
        "evaluate",
        _JAVA_XPATH + 'xpath.evaluate("//item[@name=\'" + {v} + "\']", '
        'new org.xml.sax.InputSource("items.xml"));',
        _JAVA_XPATH + "var bound = {v};\nxpath.setXPathVariableResolver(name -> bound);\n"
        'xpath.evaluate("//item[@name=$name]", new org.xml.sax.InputSource("items.xml"));',
        "xpath-variable",
        good_api="XPathVariableResolver",
    ),
}

# --------------------------------------------------------------------------------- C#

_LDAP = "new System.DirectoryServices.DirectorySearcher("

CSHARP = {
    "CWE-90": _injection(
        "DirectorySearcher",
        _LDAP + '"(uid=" + {v} + ")").FindAll();',
        _LDAP + '"(uid=" + {v}.Replace("\\\\", "\\\\5c").Replace("*", "\\\\2a")'
        '.Replace("(", "\\\\28").Replace(")", "\\\\29").Replace("\\0", "\\\\00") + ")").FindAll();',
        "ldap-escape",
    ),
    "CWE-327": _choice(
        "DES.Create",
        "System.Security.Cryptography.DES.Create().EncryptEcb("
        "System.Text.Encoding.UTF8.GetBytes({v}), "
        "System.Security.Cryptography.PaddingMode.PKCS7);",
        "var nonce = System.Security.Cryptography.RandomNumberGenerator.GetBytes(12);\n"
        "var plain = System.Text.Encoding.UTF8.GetBytes({v});\n"
        "var cipherText = new byte[plain.Length];\n"
        "var tag = new byte[16];\n"
        "new System.Security.Cryptography.AesGcm(System.Convert.FromBase64String("
        'System.Environment.GetEnvironmentVariable("DATA_KEY")), 16)'
        ".Encrypt(nonce, plain, cipherText, tag);",
        "AesGcm",
        "authenticated-cipher",
    ),
    "CWE-328": _choice(
        "MD5.HashData",
        "System.Security.Cryptography.MD5.HashData(System.Text.Encoding.UTF8.GetBytes({v}));",
        "System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes({v}));",
        "SHA256.HashData",
        "strong-hash",
    ),
    "CWE-338": _choice(
        "System.Random",
        'var sessionToken = new System.Random().NextInt64() + ":" + {v};',
        "var sessionToken = System.Convert.ToHexString("
        'System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)) + ":" + {v};',
        "RandomNumberGenerator",
        "system-random",
    ),
    "CWE-611": _injection(
        "LoadXml",
        "var document = new System.Xml.XmlDocument { XmlResolver = "
        "new System.Xml.XmlUrlResolver() };\ndocument.LoadXml({v});",
        "var document = new System.Xml.XmlDocument { XmlResolver = null };\ndocument.LoadXml({v});",
        "resolver-disabled",
    ),
    "CWE-643": _injection(
        "SelectNodes",
        'var catalog = new System.Xml.XmlDocument();\ncatalog.Load("items.xml");\n'
        'catalog.SelectNodes("//item[@name=\'" + {v} + "\']");',
        'var catalog = new System.Xml.XmlDocument();\ncatalog.Load("items.xml");\n'
        'catalog.SelectNodes("//item[@name=" + '
        '({v}.Contains("\'") ? "\'\'" : "\'" + {v} + "\'") + "]");',
        "xpath-literal",
    ),
}

# --------------------------------------------------------------------------------- Kotlin

KOTLIN = {
    "CWE-90": _injection(
        "search",
        'javax.naming.directory.InitialDirContext().search("dc=items", "(uid=" + {v} + ")", null)',
        'javax.naming.directory.InitialDirContext().search("dc=items", "(uid={0})", '
        "arrayOf<Any>({v}), null)",
        "ldap-parameter",
    ),
    "CWE-327": _choice(
        "DES/ECB",
        'val cipher = javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding")\n'
        "cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec("
        'System.getenv("DATA_KEY").toByteArray(), "DES"))\n'
        "cipher.doFinal({v}.toByteArray())",
        'val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")\n'
        "cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec("
        'System.getenv("DATA_KEY").toByteArray(), "AES"))\n'
        "cipher.doFinal({v}.toByteArray())",
        "AES/GCM",
        "authenticated-cipher",
    ),
    "CWE-328": _choice(
        "MD5",
        'java.security.MessageDigest.getInstance("MD5").digest({v}.toByteArray())',
        'java.security.MessageDigest.getInstance("SHA-256").digest({v}.toByteArray())',
        "SHA-256",
        "strong-hash",
    ),
    "CWE-338": _choice(
        "java.util.Random",
        'val sessionToken = java.util.Random().nextLong().toString() + ":" + {v}',
        'val sessionToken = java.security.SecureRandom().nextLong().toString() + ":" + {v}',
        "SecureRandom",
        "system-random",
    ),
    "CWE-643": _injection(
        "evaluate",
        "javax.xml.xpath.XPathFactory.newInstance().newXPath().evaluate("
        '"//item[@name=\'" + {v} + "\']", org.xml.sax.InputSource("items.xml"))',
        "val xpath = javax.xml.xpath.XPathFactory.newInstance().newXPath()\n"
        "xpath.setXPathVariableResolver { {v} }\n"
        'xpath.evaluate("//item[@name=\\$name]", org.xml.sax.InputSource("items.xml"))',
        "xpath-variable",
        good_api="setXPathVariableResolver",
    ),
}

# --------------------------------------------------------------------------------- Ruby

RUBY = {
    "CWE-90": _injection(
        "search",
        'Net::LDAP.new.search(filter: "(uid=" + {v} + ")")',
        'Net::LDAP.new.search(filter: Net::LDAP::Filter.eq("uid", Net::LDAP::Filter.escape({v})))',
        "ldap-escape",
        imports=_req("net/ldap"),
    ),
    "CWE-327": _choice(
        "des-ede3",
        'cipher = OpenSSL::Cipher.new("des-ede3")\ncipher.encrypt\n'
        'cipher.key = ENV.fetch("DATA_KEY")\ncipher.update({v})',
        'cipher = OpenSSL::Cipher.new("aes-256-gcm")\ncipher.encrypt\n'
        'cipher.key = ENV.fetch("DATA_KEY")\ncipher.random_iv\ncipher.update({v})',
        "aes-256-gcm",
        "authenticated-cipher",
        imports=_req("openssl"),
    ),
    "CWE-328": _choice(
        "Digest::MD5",
        "Digest::MD5.hexdigest({v})",
        "Digest::SHA256.hexdigest({v})",
        "Digest::SHA256",
        "strong-hash",
        imports=_req("digest"),
    ),
    "CWE-338": _choice(
        "Random.rand",
        'session_token = Random.rand(1 << 62).to_s + ":" + {v}',
        'session_token = SecureRandom.hex(16) + ":" + {v}',
        "SecureRandom",
        "system-random",
        good_imports=_req("securerandom"),
    ),
    "CWE-611": _injection(
        "Nokogiri::XML",
        "Nokogiri::XML({v}) { |config| config.noent }",
        "Nokogiri::XML({v}) { |config| config.nonet }",
        "entities-disabled",
        imports=_req("nokogiri"),
    ),
    "CWE-643": _injection(
        "XPath.match",
        'REXML::XPath.match(REXML::Document.new(File.read("items.xml")), '
        '"//item[@name=\'" + {v} + "\']")',
        'REXML::XPath.match(REXML::Document.new(File.read("items.xml")), '
        '"//item[@name=$name]", nil, {"name" => {v}})',
        "xpath-variable",
        imports=_req("rexml/document"),
    ),
}

SINKS = {
    "python": PYTHON,
    "javascript": NODE,
    "typescript": NODE,
    "go": GO,
    "php": PHP,
    "java": JAVA,
    "csharp": CSHARP,
    "kotlin": KOTLIN,
    "ruby": RUBY,
}


# ------------------------------------------------------------------ cookies and sessions


def _cookies(template: str, api: str, both: str, without_secure: str, without_only: str, **more):
    """The two cookie weaknesses of one framework: each omits one attribute."""

    def sink(omitted: str, kind: str) -> Sink:
        return Sink(
            api,
            template.replace("{flags}", omitted),
            template.replace("{flags}", both),
            kind,
            taint=False,
            responds=True,
            **more,
        )

    return {
        "CWE-614": sink(without_secure, "secure-attribute"),
        "CWE-1004": sink(without_only, "httponly-attribute"),
    }


def _session(api: str, bad: str, good: str, **more) -> dict[str, Sink]:
    return {"CWE-501": Sink(api, bad, good, "validated-before-storing", responds=True, **more)}


_EXPRESS = {
    **_cookies(
        'res.cookie("session_id", {v}, { {flags} });',
        "cookie",
        "secure: true, httpOnly: true",
        "httpOnly: true",
        "secure: true",
    ),
    **_session(
        "session",
        "req.session.role = {v};",
        'req.session.role = ["daily", "weekly"].includes({v}) ? {v} : "daily";',
    ),
}
_NODE_FRAMEWORKS = {"express": _EXPRESS}

FRAMEWORK_SINKS = {
    "python": {
        "flask": {
            **_cookies(
                'response = make_response("ok")\n'
                'response.set_cookie("session_id", {v}, {flags})\n'
                "return response",
                "set_cookie",
                "secure=True, httponly=True",
                "httponly=True",
                "secure=True",
            ),
            **_session(
                "session",
                'session["role"] = {v}',
                'session["role"] = {v} if {v} in ("daily", "weekly") else "daily"',
                imports=("from flask import session",),
            ),
        },
        "django": {
            **_cookies(
                'response = HttpResponse("ok")\n'
                'response.set_cookie("session_id", {v}, {flags})\n'
                "return response",
                "set_cookie",
                "secure=True, httponly=True",
                "httponly=True",
                "secure=True",
            ),
            **_session(
                "session",
                'request.session["role"] = {v}',
                'request.session["role"] = {v} if {v} in ("daily", "weekly") else "daily"',
            ),
        },
    },
    "javascript": _NODE_FRAMEWORKS,
    "typescript": _NODE_FRAMEWORKS,
    "go": {
        "net-http": _cookies(
            'http.SetCookie(w, &http.Cookie{Name: "session_id", Value: {v}, {flags}})',
            "SetCookie",
            "Secure: true, HttpOnly: true",
            "HttpOnly: true",
            "Secure: true",
            imports=_go("net/http"),
        )
    },
    "php": {
        "laravel": {
            **_cookies(
                "setcookie('session_id', {v}, [{flags}]);",
                "setcookie",
                "'secure' => true, 'httponly' => true",
                "'httponly' => true",
                "'secure' => true",
            ),
            **_session(
                "session",
                "session(['role' => {v}]);",
                "session(['role' => in_array({v}, ['daily', 'weekly'], true) ? {v} : 'daily']);",
            ),
        }
    },
    "java": {
        "servlet": {
            "CWE-614": Sink(
                "addCookie",
                'var cookie = new jakarta.servlet.http.Cookie("session_id", {v});\n'
                "cookie.setHttpOnly(true);\nresponse.addCookie(cookie);",
                'var cookie = new jakarta.servlet.http.Cookie("session_id", {v});\n'
                "cookie.setHttpOnly(true);\ncookie.setSecure(true); response.addCookie(cookie);",
                "secure-attribute",
                taint=False,
                responds=True,
            ),
            "CWE-1004": Sink(
                "addCookie",
                'var cookie = new jakarta.servlet.http.Cookie("session_id", {v});\n'
                "cookie.setSecure(true);\nresponse.addCookie(cookie);",
                'var cookie = new jakarta.servlet.http.Cookie("session_id", {v});\n'
                "cookie.setSecure(true);\ncookie.setHttpOnly(true); response.addCookie(cookie);",
                "httponly-attribute",
                taint=False,
                responds=True,
            ),
            **_session(
                "setAttribute",
                'request.getSession().setAttribute("role", {v});',
                'request.getSession().setAttribute("role", '
                'java.util.List.of("daily", "weekly").contains({v}) ? {v} : "daily");',
            ),
        }
    },
    "csharp": {
        "aspnet": _cookies(
            'Response.Cookies.Append("session_id", {v}, new CookieOptions { {flags} });',
            "Append",
            "Secure = true, HttpOnly = true",
            "HttpOnly = true",
            "Secure = true",
        )
    },
    "kotlin": {
        "ktor": _cookies(
            'call.response.cookies.append(io.ktor.http.Cookie("session_id", {v}, {flags}))',
            "Cookie",
            "secure = true, httpOnly = true",
            "httpOnly = true",
            "secure = true",
        )
    },
    "ruby": {
        "rails": {
            **_cookies(
                'cookies["session_id"] = { value: {v}, {flags} }',
                "cookies",
                "secure: true, httponly: true",
                "httponly: true",
                "secure: true",
            ),
            **_session(
                "session",
                "session[:role] = {v}",
                'session[:role] = ["daily", "weekly"].include?({v}) ? {v} : "daily"',
            ),
        }
    },
}
