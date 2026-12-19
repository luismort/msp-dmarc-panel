"""Base de datos del panel: esquema propio (tablas msp_*), ajustes con secretos cifrados, usuarios, registro y tareas."""
import base64
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timezone

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from cryptography.fernet import Fernet, InvalidToken

PG = {
    "host": os.environ.get("PG_HOST", "db"),
    "port": int(os.environ.get("PG_PORT", "5432")),
    "user": os.environ.get("PG_USER", "dmarc"),
    "password": os.environ.get("PG_PASSWORD", ""),
    "dbname": os.environ.get("PG_DATABASE", "dmarc"),
}

# Ajustes editables desde el panel (clave -> valor por defecto)
DEFAULTS = {
    "msp_name": "Mi MSP",
    "rua_address": "",
    "exclude_domains": "",
    "grafana_url": "",
    "ingest_interval_min": "15",
    # Buzón de informes
    "mail_protocol": "",
    "imap_host": "", "imap_port": "993", "imap_security": "ssl", "imap_user": "", "imap_password": "",
    "graph_tenant_id": "", "graph_client_id": "", "graph_client_secret": "", "graph_mailbox": "",
    "gmail_credentials": "", "gmail_delegated_user": "",
    "reports_folder": "INBOX", "archive_folder": "Archive",
    # ConnectWise PSA
    "cw_site": "", "cw_company": "", "cw_public_key": "", "cw_private_key": "", "cw_client_id": "",
    "cw_codebase": "", "cw_agreement_type_ids": "", "cw_auto_sync": "1",
    # Avisos y tickets
    "alert_ticket_mode": "supervisado", "alert_min_level": "aviso",
    "cw_ticket_board_id": "", "cw_ticket_type_id": "", "cw_ticket_subtype_id": "", "cw_ticket_status_id": "",
    "cw_ticket_priority_critico": "", "cw_ticket_priority_aviso": "",
    "cw_write_public_key": "", "cw_write_private_key": "",
    # vía para abrir tickets: "cw" = directo con la API de ConnectWise; "n8n" = webhook de alertas del MSP
    "alert_ticket_via": "cw", "n8n_alert_url": "", "n8n_alert_token": "",
    "sender_min_msgs": "5", "fail_spike_min": "50", "fail_spike_pct": "10",
}
SECRETS = {"imap_password", "graph_client_secret", "gmail_credentials", "cw_public_key", "cw_private_key",
           "cw_write_public_key", "cw_write_private_key", "n8n_alert_token"}


def connect():
    return psycopg.connect(**PG, row_factory=dict_row, autocommit=True)


def q(query, params=None):
    with connect() as c:
        cur = c.execute(query, params or ())
        return cur.fetchall() if cur.description else []


def q1(query, params=None):
    rows = q(query, params)
    return rows[0] if rows else None


def _fernet():
    key = os.environ.get("APP_SECRET_KEY", "")
    if len(key) < 32:
        raise RuntimeError("APP_SECRET_KEY debe tener al menos 32 caracteres")
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"msp-settings:" + key.encode()).digest()))


SCHEMA = """
CREATE TABLE IF NOT EXISTS msp_setting (
    key text PRIMARY KEY, value text, is_secret boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(), updated_by text);
CREATE TABLE IF NOT EXISTS msp_user (
    id serial PRIMARY KEY, username text UNIQUE NOT NULL, pass_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(), last_login timestamptz);
CREATE TABLE IF NOT EXISTS msp_client (
    id serial PRIMARY KEY, cw_company_id integer UNIQUE, name text NOT NULL, identifier text,
    agreements text, website text, active boolean NOT NULL DEFAULT true, ignored boolean NOT NULL DEFAULT false,
    source text NOT NULL DEFAULT 'connectwise', notes text,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS msp_domain (
    domain text PRIMARY KEY, client_id integer NOT NULL REFERENCES msp_client(id) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'pendiente' CHECK (status IN ('pendiente','confirmado','descartado')),
    origin text, evidence text,
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_msp_domain_client ON msp_domain(client_id);
CREATE TABLE IF NOT EXISTS msp_domain_dns (
    domain text PRIMARY KEY REFERENCES msp_domain(domain) ON DELETE CASCADE,
    checked_at timestamptz NOT NULL DEFAULT now(), level text, summary text, data jsonb);
CREATE TABLE IF NOT EXISTS msp_run (
    id bigserial PRIMARY KEY, kind text NOT NULL, started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz, ok boolean, detail text);
CREATE INDEX IF NOT EXISTS idx_msp_run_kind ON msp_run(kind, started_at DESC);
CREATE TABLE IF NOT EXISTS msp_sender (
    client_id integer NOT NULL REFERENCES msp_client(id) ON DELETE CASCADE, sender text NOT NULL,
    authorized boolean, decided_by text, decided_at timestamptz, first_seen timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, sender));
CREATE TABLE IF NOT EXISTS msp_alert (
    id bigserial PRIMARY KEY, fingerprint text UNIQUE NOT NULL, kind text NOT NULL,
    client_id integer NOT NULL REFERENCES msp_client(id) ON DELETE CASCADE, domain text, level text NOT NULL,
    que text NOT NULL, como text, baseline boolean NOT NULL DEFAULT false,
    state text NOT NULL DEFAULT 'abierto' CHECK (state IN ('abierto','resuelto','descartado')),
    first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
    resolved_at timestamptz, ticket_id integer, ticket_state text, ticket_detail text);
CREATE INDEX IF NOT EXISTS idx_msp_alert_state ON msp_alert(state, client_id);
ALTER TABLE msp_alert ADD COLUMN IF NOT EXISTS seen_count integer NOT NULL DEFAULT 1;
ALTER TABLE msp_user ADD COLUMN IF NOT EXISTS sso_oid text;
CREATE UNIQUE INDEX IF NOT EXISTS msp_user_sso_oid_key ON msp_user(sso_oid);
CREATE TABLE IF NOT EXISTS msp_audit (
    id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), username text,
    action text NOT NULL, detail text);
"""

VIEW = """
CREATE OR REPLACE VIEW msp_v_record AS
SELECT r.id AS record_id, rep.begin_date, rep.end_date, rep.org_name, lower(rep.domain) AS policy_domain,
       rep.policy, r.source_ip_address, r.source_country, r.source_reverse_dns, r.source_base_domain,
       r.source_name, r.source_type, r.message_count, r.spf_aligned, r.dkim_aligned, r.dmarc_passed,
       r.disposition, lower(r.header_from) AS header_from, c.id AS client_id, c.name AS client_name
FROM dmarc_aggregate_record r
JOIN dmarc_aggregate_report rep ON rep.id = r.report_id
LEFT JOIN msp_domain d ON d.domain = lower(rep.domain) AND d.status = 'confirmado'
LEFT JOIN msp_client c ON c.id = d.client_id;
"""


def init_schema():
    """Crea las tablas propias, las de parsedmarc (si no existen), la vista para Grafana y el usuario de solo lectura."""
    with connect() as c:
        c.execute(SCHEMA)
    try:
        from parsedmarc.postgres import PostgreSQLClient
        pg = PostgreSQLClient(host=PG["host"], port=PG["port"], user=PG["user"], password=PG["password"],
                              database=PG["dbname"], sslmode="disable")
        pg.create_tables()
        pg.close()
        with connect() as c:
            c.execute(VIEW)
    except Exception as e:  # el panel debe arrancar aunque falle esta parte
        print(f"Aviso: no se pudieron crear las tablas de parsedmarc o la vista: {e}")
    ro_pw = os.environ.get("GRAFANA_DB_PASSWORD", "")
    if ro_pw:
        with connect() as c:
            exists = c.execute("SELECT 1 FROM pg_roles WHERE rolname='grafana_ro'").fetchone()
            verb = "ALTER" if exists else "CREATE"
            c.execute(sql.SQL(verb + " ROLE grafana_ro LOGIN PASSWORD {}").format(sql.Literal(ro_pw)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO grafana_ro").format(sql.Identifier(PG["dbname"])))
            c.execute("GRANT USAGE ON SCHEMA public TO grafana_ro")
            c.execute("GRANT SELECT ON ALL TABLES IN SCHEMA public TO grafana_ro")
            c.execute(sql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA public GRANT SELECT ON TABLES TO grafana_ro")
                      .format(sql.Identifier(PG["user"])))
            c.execute("REVOKE ALL ON msp_setting, msp_user, msp_audit FROM grafana_ro")
    ensure_admin()


# ---------- ajustes ----------
def get_settings():
    s = dict(DEFAULTS)
    f = _fernet()
    for r in q("SELECT key, value, is_secret FROM msp_setting WHERE left(key, 1) <> '_'"):
        if r["key"] not in DEFAULTS:
            continue
        v = r["value"] or ""
        if r["is_secret"] and v:
            try:
                v = f.decrypt(v.encode()).decode()
            except InvalidToken:
                v = ""
        s[r["key"]] = v
    return s


def save_settings(values, username):
    """Guarda los valores recibidos. Un secreto vacío significa «no cambiar». Devuelve las claves cambiadas."""
    current = get_settings()
    f = _fernet()
    changed = []
    with connect() as c:
        for k, v in values.items():
            if k not in DEFAULTS:
                continue
            v = (v or "").strip()
            if k in SECRETS and v == "":
                continue
            if v == current.get(k, ""):
                continue
            stored = f.encrypt(v.encode()).decode() if (k in SECRETS and v) else v
            c.execute("""INSERT INTO msp_setting (key, value, is_secret, updated_at, updated_by)
                         VALUES (%s, %s, %s, now(), %s)
                         ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, is_secret=EXCLUDED.is_secret,
                         updated_at=now(), updated_by=EXCLUDED.updated_by""", (k, stored, k in SECRETS, username))
            changed.append(k)
    if changed:
        audit(username, "ajustes", "Cambiados: " + ", ".join(changed))
    return changed


def clear_secret(key, username):
    if key in SECRETS:
        q("DELETE FROM msp_setting WHERE key=%s", (key,))
        audit(username, "ajustes", f"Borrado el secreto {key}")


def set_internal(key, value):
    q("""INSERT INTO msp_setting (key, value, updated_at) VALUES (%s, %s, now())
         ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()""", ("_" + key, value))


def get_internal(key):
    return q1("SELECT value, updated_at FROM msp_setting WHERE key=%s", ("_" + key,))


def request_job(kind, username):
    set_internal("pedido_" + kind, "1")
    audit(username, "tarea", f"Pedida tarea: {kind}")


def pop_request(kind):
    return bool(q("DELETE FROM msp_setting WHERE key=%s RETURNING key", ("_pedido_" + kind,)))


# ---------- usuarios ----------
def hash_pw(pw):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_pw(pw, stored):
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32).hex()
        return hmac.compare_digest(calc, h)
    except (ValueError, TypeError):
        return False


def ensure_admin():
    if q1("SELECT 1 FROM msp_user LIMIT 1"):
        return
    user, pw = os.environ.get("ADMIN_USER", "admin"), os.environ.get("ADMIN_PASSWORD", "")
    if len(pw) >= 12:
        q("INSERT INTO msp_user (username, pass_hash) VALUES (%s, %s)", (user, hash_pw(pw)))
        audit("sistema", "usuarios", f"Creado el administrador inicial {user}")


# ---------- registro y ejecuciones ----------
def audit(username, action, detail=""):
    q("INSERT INTO msp_audit (username, action, detail) VALUES (%s, %s, %s)", (username, action, (detail or "")[:2000]))


def start_run(kind):
    return q1("INSERT INTO msp_run (kind) VALUES (%s) RETURNING id", (kind,))["id"]


def finish_run(run_id, ok, detail):
    q("UPDATE msp_run SET finished_at=now(), ok=%s, detail=%s WHERE id=%s", (ok, (detail or "")[:4000], run_id))


def last_run(kind):
    return q1("SELECT * FROM msp_run WHERE kind=%s ORDER BY started_at DESC LIMIT 1", (kind,))


def report_count():
    try:
        return q1("SELECT count(*) AS n FROM dmarc_aggregate_report")["n"]
    except psycopg.Error:
        return 0


def now():
    return datetime.now(timezone.utc)
