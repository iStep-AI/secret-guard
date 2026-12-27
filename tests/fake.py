"""Synthetic secrets for tests and demos. None of these are real.

Each token is assembled from pieces at run time so that this source file never
contains a complete key-shaped string (secret scanners on git hosts would
otherwise flag the repository).
"""
import base64
import json


def anthropic():
    return "sk-" + "ant-" + "api03-" + "FAKEq7Zk2Rw9XmT4vB8nLc3HdYp6sJf1UeGa5oVt0KiNx"


def openai_proj():
    return "sk-" + "proj-" + "FAKE9Tq4mZx7Rk2LwB8nVc3HdYp6sJf1UeGa5oVt0KiNxQz7Wm2Rb"


def openai_legacy():
    return "sk-" + "FAKEw3Rt9Zq4Lm7Xk2Vb8NcHdYp6sJf1UeGa5oVt0Ki"


def github():
    return "gh" + "p_" + "FAKEq7Zk2Rw9XmT4vB8nLc3HdYp6sJf1UeGa"


def github_pat():
    return "github_" + "pat_" + "11FAKE0Zq7Rk2LwB8nVc3HdYp6sJf1UeGa5oVt0KiNxQz7Wm2RbT4vXk9"


def slack():
    return "xo" + "xb-" + "2048913377-1938277465-FAKEq7Zk2Rw9XmT4vB8nLc3H"


def aws_id():
    return "AK" + "IA" + "7QZK2RW9XMT4VB8N"


def aws_secret():
    return "wJq7/Zk2Rw9XmT4vB8nLc3HdYp6sJf1UeGa5oVtK"


def google():
    return "AI" + "za" + "SyFAKEq7Zk2Rw9XmT4vB8nLc3HdYp6sJf12"


def stripe_live():
    return "sk_" + "live_" + "FAKEq7Zk2Rw9XmT4vB8nLc3Hd"


def stripe_restricted():
    return "rk_" + "live_" + "FAKEw3Rt9Zq4Lm7Xk2Vb8NcHdYp"


def discord():
    return "MT" + "AxNjM4OTc3NDAyMTgwMDM4" + "." + "GfK7Zq" + "." + "w3Rt9Zq4Lm7Xk2Vb8NcHdYp6sJf1UeGa5oV"


def jwt():
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(b"fake-signature-bytes-for-tests-0123456789").decode().rstrip("=")
    return seg({"alg": "HS256", "typ": "JWT"}) + "." + seg({"sub": "1234567890", "name": "Test User"}) + "." + sig


def pem():
    body = "\n".join([
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7FAKEq7Zk2Rw9",
        "XmT4vB8nLc3HdYp6sJf1UeGa5oVt0KiNxQz7Wm2RbT4vXk9Lp3Hs8Dc6Ye1Nu0Aj",
        "FAKEw3Rt9Zq4Lm7Xk2Vb8NcHdYp6sJf1UeGa5oVt0KiNxQz7Wm2RbT4vXk9Lp3Hs",
    ])
    return ("-----BEGIN " + "PRIVATE KEY-----\n" + body + "\n-----END " + "PRIVATE KEY-----")


def password():
    return "Sunshine2026!xQ"


def url_password():
    return "Zk2Rw9XmT4vB8nLc"
