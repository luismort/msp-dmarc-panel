"""Entrar con Microsoft 365 (Entra ID, OpenID Connect, flujo de código con PKCE).

Funciona aunque el panel no esté publicado en Internet: Microsoft nunca llama al panel; el navegador va a
Microsoft y vuelve. El panel solo necesita SALIR a login.microsoftonline.com para canjear el código.

Quién puede entrar lo decide Entra ID: la aplicación debe tener «Asignación requerida» y solo el grupo
autorizado asignado. Aquí además se comprueba el inquilino (tid), la audiencia, el emisor, el nonce y la caducidad.
El id_token llega directamente del punto de token de Microsoft por TLS, así que no hace falta comprobar su firma
(OpenID Connect Core 1.0, 3.1.3.7).

Variables de entorno: OIDC_TENANT_ID, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, OIDC_REDIRECT_URI.
"""
import base64
import hashlib
import json
import os
import secrets
import time
from urllib.parse import urlencode

import requests
from itsdangerous import BadSignature, URLSafeTimedSerializer

TENANT = os.environ.get("OIDC_TENANT_ID", "").strip()
CLIENT = os.environ.get("OIDC_CLIENT_ID", "").strip()
SECRET = os.environ.get("OIDC_CLIENT_SECRET", "").strip()
REDIRECT = os.environ.get("OIDC_REDIRECT_URI", "").strip()
COOKIE = "msp_oidc"
AUTH = "https://login.microsoftonline.com/{t}/oauth2/v2.0/authorize"
TOKEN = "https://login.microsoftonline.com/{t}/oauth2/v2.0/token"


class SSOError(Exception):
    pass


def enabled():
    return bool(TENANT and CLIENT and SECRET and REDIRECT.startswith("https://"))


def _ser():
    return URLSafeTimedSerializer(hashlib.sha256(b"oidc:" + os.environ.get("APP_SECRET_KEY", "").encode()).hexdigest(),
                                  salt="oidc-tx")


def start():
    """Devuelve (url de Microsoft, valor firmado de la cookie temporal)."""
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = {"client_id": CLIENT, "response_type": "code", "redirect_uri": REDIRECT, "response_mode": "query",
         "scope": "openid profile email", "state": state, "nonce": nonce,
         "code_challenge": challenge, "code_challenge_method": "S256", "prompt": "select_account"}
    url = AUTH.format(t=TENANT) + "?" + urlencode(q)
    return url, _ser().dumps({"s": state, "n": nonce, "v": verifier})


def _claims(id_token):
    try:
        payload = id_token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError) as e:
        raise SSOError("respuesta de Microsoft no válida") from e


def finish(cookie_value, state, code):
    """Canjea el código y devuelve el identificador de Entra (oid), el usuario (correo en minúsculas) y su nombre."""
    try:
        tx = _ser().loads(cookie_value or "", max_age=600)
    except BadSignature as e:
        raise SSOError("la sesión de acceso ha caducado; vuelve a intentarlo") from e
    if not state or not secrets.compare_digest(state.encode("utf-8", "replace"), str(tx["s"]).encode()):
        raise SSOError("estado no válido")
    if not code:
        raise SSOError("Microsoft no ha devuelto código")
    try:
        r = requests.post(TOKEN.format(t=TENANT), timeout=15, data={
            "client_id": CLIENT, "client_secret": SECRET, "grant_type": "authorization_code", "code": code,
            "redirect_uri": REDIRECT, "code_verifier": tx["v"], "scope": "openid profile email"})
    except requests.RequestException as e:
        raise SSOError("no se pudo contactar con Microsoft") from e
    if r.status_code != 200:
        raise SSOError(f"Microsoft rechazó el canje ({r.status_code})")
    try:
        c = _claims(r.json().get("id_token", ""))
    except ValueError as e:
        raise SSOError("respuesta de Microsoft no válida") from e
    now = time.time()
    if c.get("aud") != CLIENT or c.get("tid") != TENANT \
            or c.get("iss") != f"https://login.microsoftonline.com/{TENANT}/v2.0" \
            or not secrets.compare_digest(str(c.get("nonce", "")), tx["n"]) \
            or not (c.get("exp", 0) > now - 60 and c.get("nbf", 0) <= now + 300):
        raise SSOError("token no válido")
    # invitados de otros inquilinos: fuera (su correo lo eligen ellos y podría parecerse al de alguien de casa)
    # (en las cuentas propias «idp» no viene o es el propio inquilino; en invitados es su origen)
    casa = {f"https://login.microsoftonline.com/{TENANT}/v2.0", f"https://sts.windows.net/{TENANT}/"}
    upn = str(c.get("preferred_username") or "")
    if (c.get("idp") and c["idp"] not in casa) or "#ext#" in upn.lower():
        raise SSOError("solo se admiten cuentas de la propia organización, no invitados")
    oid = str(c.get("oid") or "").strip()
    if not oid:
        raise SSOError("la cuenta no tiene identificador")
    user = (c.get("preferred_username") or c.get("email") or "").strip().lower()
    if "@" not in user:
        raise SSOError("la cuenta no tiene correo")
    return oid, user, c.get("name") or user
