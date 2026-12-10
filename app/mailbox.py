"""Buzón de informes DMARC: genera la configuración de parsedmarc y prueba la conexión (IMAP, Microsoft 365 o Gmail)."""
import configparser
import imaplib
import json
import os
import ssl

import requests

from . import db

BATCH = 100  # mensajes por vuelta; si hay más, el proceso repite enseguida

PROTOCOLS = {
    "imap": "IMAP (cualquier proveedor de correo)",
    "msgraph": "Microsoft 365 (Graph, aplicación con secreto)",
    "gmail": "Google Workspace (cuenta de servicio)",
}


def configured(s):
    p = s.get("mail_protocol")
    if p == "imap":
        return all(s.get(k) for k in ("imap_host", "imap_user", "imap_password"))
    if p == "msgraph":
        return all(s.get(k) for k in ("graph_tenant_id", "graph_client_id", "graph_client_secret", "graph_mailbox"))
    if p == "gmail":
        return bool(s.get("gmail_credentials") and s.get("gmail_delegated_user"))
    return False


def _write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def build_ini(s, workdir):
    """Escribe el .ini de parsedmarc (permisos 600) en un directorio temporal y devuelve su ruta."""
    cp = configparser.ConfigParser(interpolation=None)
    cp["general"] = {"save_aggregate": "True", "save_failure": "True", "save_smtp_tls": "True",
                     "silent": "True", "n_procs": "1"}
    cp["mailbox"] = {"reports_folder": s.get("reports_folder") or "INBOX",
                     "archive_folder": s.get("archive_folder") or "Archive",
                     "watch": "False", "delete": "False", "batch_size": str(BATCH)}
    p = s.get("mail_protocol")
    if p == "imap":
        sec = s.get("imap_security") or "ssl"
        cp["imap"] = {"host": s["imap_host"], "port": s.get("imap_port") or "993", "user": s["imap_user"],
                      "password": s["imap_password"], "ssl": str(sec == "ssl"), "starttls": str(sec == "starttls")}
    elif p == "msgraph":
        cp["msgraph"] = {"auth_method": "ClientSecret", "tenant_id": s["graph_tenant_id"],
                         "client_id": s["graph_client_id"], "client_secret": s["graph_client_secret"],
                         "mailbox": s["graph_mailbox"], "token_file": "/data/graph.token"}
    elif p == "gmail":
        cred = os.path.join(workdir, "gmail.json")
        _write_private(cred, s["gmail_credentials"])
        cp["gmail_api"] = {"credentials_file": cred, "token_file": "/data/gmail.token",
                           "auth_mode": "service_account", "delegated_user": s["gmail_delegated_user"]}
    cp["postgresql"] = {"host": db.PG["host"], "port": str(db.PG["port"]), "user": db.PG["user"],
                        "password": db.PG["password"], "database": db.PG["dbname"], "sslmode": "disable"}
    path = os.path.join(workdir, "parsedmarc.ini")
    import io
    buf = io.StringIO()
    cp.write(buf)
    _write_private(path, buf.getvalue())
    return path


def test_connection(s):
    """Devuelve (ok, mensaje) sin modificar el buzón."""
    p = s.get("mail_protocol")
    if not configured(s):
        return False, "Faltan datos del buzón para este tipo de conexión."
    if p == "imap":
        host, port, sec = s["imap_host"], int(s.get("imap_port") or 993), s.get("imap_security") or "ssl"
        folder = s.get("reports_folder") or "INBOX"
        try:
            ctx = ssl.create_default_context()
            if sec == "ssl":
                m = imaplib.IMAP4_SSL(host, port, ssl_context=ctx, timeout=20)
            else:
                m = imaplib.IMAP4(host, port, timeout=20)
                if sec == "starttls":
                    m.starttls(ssl_context=ctx)
            m.login(s["imap_user"], s["imap_password"])
            typ, dat = m.select(folder, readonly=True)
            n = dat[0].decode() if typ == "OK" else "?"
            m.logout()
            if typ != "OK":
                return False, f"Acceso correcto, pero no existe la carpeta «{folder}»."
            return True, f"Conexión correcta. La carpeta «{folder}» tiene {n} mensajes pendientes de procesar."
        except imaplib.IMAP4.error as e:
            return False, f"El servidor rechazó el usuario o la contraseña ({e})."
        except (OSError, ssl.SSLError) as e:
            return False, f"No se pudo conectar con {host}:{port} ({e.__class__.__name__})."
    if p == "msgraph":
        try:
            t = requests.post(f"https://login.microsoftonline.com/{s['graph_tenant_id']}/oauth2/v2.0/token",
                              data={"client_id": s["graph_client_id"], "client_secret": s["graph_client_secret"],
                                    "scope": "https://graph.microsoft.com/.default",
                                    "grant_type": "client_credentials"}, timeout=20)
            if not t.ok:
                return False, f"Microsoft rechazó la aplicación: {t.json().get('error_description', t.text)[:200]}"
            r = requests.get(f"https://graph.microsoft.com/v1.0/users/{s['graph_mailbox']}/mailFolders/inbox",
                             headers={"Authorization": "Bearer " + t.json()["access_token"]}, timeout=20)
            if not r.ok:
                return False, (f"La aplicación no puede leer el buzón ({r.status_code}). Necesita el permiso de "
                               "aplicación Mail.ReadWrite y, si se restringe, una directiva de acceso al buzón.")
            return True, f"Conexión correcta. Bandeja de entrada: {r.json().get('totalItemCount', '?')} mensajes."
        except (requests.RequestException, ValueError, KeyError) as e:
            return False, f"No se pudo comprobar con Microsoft ({e.__class__.__name__})."
    if p == "gmail":
        try:
            j = json.loads(s["gmail_credentials"])
            if "client_email" not in j:
                return False, "El JSON no parece de una cuenta de servicio (falta client_email)."
            return True, (f"Credencial válida ({j['client_email']}). El acceso real al buzón se comprobará en la "
                          "primera ingesta (requiere delegación de dominio con el permiso gmail.modify).")
        except ValueError:
            return False, "El texto pegado no es un JSON válido."
    return False, "Tipo de conexión desconocido."
