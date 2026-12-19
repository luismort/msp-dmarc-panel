"""Panel web del MSP: acceso, estado, clientes y dominios, ajustes (buzón, ConnectWise, general, usuarios) y registro."""
import hashlib
import ipaddress
import os
import re
import time
from urllib.parse import urlparse, urlencode
from zoneinfo import ZoneInfo

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from jinja2 import DictLoader, Environment, select_autoescape
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.sessions import SessionMiddleware

from . import alerts, db, mailbox, report, sso, worker
from .cw import CW, CWError
from .templates import TEMPLATES

TZ = ZoneInfo(os.environ.get("TZ_NAME", "Europe/Madrid"))
LEVEL_NAME = {3: "critico", 2: "aviso", 1: "info", 0: "ok", None: "sin-datos"}
LEVEL_LABEL = {"critico": "Crítico", "aviso": "Aviso", "info": "Mejorable", "ok": "Correcto", "sin-datos": "Sin comprobar"}
DOMAIN_RE = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")

env = Environment(loader=DictLoader(TEMPLATES), autoescape=select_autoescape(["html"]))
env.filters["fecha"] = lambda d: d.astimezone(TZ).strftime("%d-%m-%Y %H:%M") if d else "—"
env.filters["dia"] = lambda d: d.astimezone(TZ).strftime("%d-%m-%Y") if d else "—"
def _grafana(base, cliente=None):
    """Enlace al tablero DMARC de Grafana (no a su portada), opcionalmente filtrado por cliente."""
    p = urlparse((base or "").strip())
    if p.scheme not in ("http", "https") or not p.netloc:
        return ""
    path = p.path if "/d/" in p.path else p.path.rstrip("/") + "/d/dmarc-clientes"
    q = "&".join(x for x in (p.query, urlencode({"var-cliente": cliente}) if cliente else "") if x)
    return f"{p.scheme}://{p.netloc}{path}" + (f"?{q}" if q else "")


env.filters["grafana"] = _grafana
env.filters["miles"] = lambda n: f"{int(n or 0):,}".replace(",", ".")
env.globals.update(LEVEL_LABEL=LEVEL_LABEL, PROTOCOLS=mailbox.PROTOCOLS)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
FAILS = {}


class OriginCheck(BaseHTTPMiddleware):
    """Defensa CSRF: todo POST debe venir de una página del propio panel."""
    async def dispatch(self, request, call_next):
        if request.method == "POST":
            src = request.headers.get("origin") or request.headers.get("referer") or ""
            if not src or urlparse(src).netloc != request.headers.get("host", ""):
                return PlainTextResponse("Petición rechazada: origen no válido.", status_code=403)
        return await call_next(request)


app.add_middleware(OriginCheck)
app.add_middleware(SessionMiddleware,
                   secret_key=hashlib.sha256(b"session:" + os.environ.get("APP_SECRET_KEY", "").encode()).hexdigest(),
                   max_age=8 * 3600, same_site="strict", https_only=os.environ.get("COOKIE_SECURE") == "1")


@app.on_event("startup")
def _startup():
    for _ in range(30):
        try:
            db.init_schema()
            return
        except psycopg.OperationalError:
            time.sleep(2)
    db.init_schema()


# ---------- utilidades ----------
def _fp(pass_hash):
    return hashlib.sha256(pass_hash.encode()).hexdigest()[:16]


def user_of(request):
    """Usuario de la sesión, solo si sigue existiendo y no ha cambiado su contraseña desde que entró."""
    name, fp = request.session.get("user"), request.session.get("fp")
    if not name:
        return None
    u = db.q1("SELECT pass_hash FROM msp_user WHERE username=%s", (name,))
    if not u or _fp(u["pass_hash"]) != fp:
        request.session.clear()
        return None
    return name


CW_SITE_RE = re.compile(r"^([a-z0-9-]+\.)*myconnectwise\.net$")
CW_EXTRA_SITES = {x.strip().lower() for x in os.environ.get("CW_EXTRA_SITES", "").split(",") if x.strip()}


FAILS_MAX = 5000


def client_key(ip):
    """IPv4 tal cual; IPv6 agrupada por /64 (un atacante suele tener la /64 entera)."""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version == 6:
            return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    except ValueError:
        pass
    return ip


ACCOUNTS = {}  # contadores por cuenta: solo cuentas reales, así que está acotada y nunca se descarta nada


def peek(table, key, window):
    """(comprobaciones de contraseña en la ventana, momento de la última)."""
    n, t0, last = table.get(key, (0, 0.0, 0.0))
    return (n if time.time() - t0 < window else 0), last


def record(table, key, window):
    now = time.time()
    n, t0, _ = table.get(key, (0, now, 0.0))
    if now - t0 >= window:
        n, t0 = 0, now
    table[key] = (n + 1, t0, now)
    if table is FAILS and len(FAILS) > FAILS_MAX:
        # primero se quitan las ventanas caducadas; solo si sigue llena se quitan las IP más antiguas
        # (la protección por cuenta está en ACCOUNTS y no se ve afectada)
        for k in [k for k, (_, t, _l) in FAILS.items() if now - t >= window]:
            FAILS.pop(k, None)
        for k in sorted(FAILS, key=lambda k: FAILS[k][2])[:max(0, len(FAILS) - FAILS_MAX)]:
            FAILS.pop(k, None)


def flash(request, kind, msg):
    fl = request.session.get("flash", [])
    fl.append([kind, msg])
    request.session["flash"] = fl


def go(url):
    return RedirectResponse(url, status_code=303)


def render(request, name, **ctx):
    s = ctx.pop("s", None) or db.get_settings()
    fl = request.session.pop("flash", [])
    user = user_of(request)
    n_avisos = (safe_q("SELECT count(*) AS n FROM msp_alert a JOIN msp_client c ON c.id=a.client_id "
                       "WHERE a.state='abierto' AND NOT a.baseline AND c.active") or [{"n": 0}])[0]["n"] if user else 0
    return HTMLResponse(env.get_template(name).render(user=user, msp_name=s["msp_name"], n_avisos=n_avisos,
                                                      flashes=fl, s=s, **ctx))


def safe_q(query, params=None, default=None):
    try:
        return db.q(query, params)
    except psycopg.Error:
        return default if default is not None else []


def norm_domain(d):
    d = (d or "").strip().lower().rstrip(".")
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0]
    return d[4:] if d.startswith("www.") else d


# ---------- acceso ----------
@app.get("/salud")
def salud():
    return PlainTextResponse("ok")


@app.get("/login")
def login_form(request: Request):
    return render(request, "login.html", sso_on=sso.enabled())


@app.post("/login")
async def login(request: Request):
    ip = request.client.host if request.client else "?"
    f = await request.form()
    uname = f.get("username", "").strip()
    # Equipo: como mucho 10 intentos cada 5 min. Cuenta (venga de donde venga): tras 5 intentos en 15 min,
    # hay que esperar entre intento e intento (2, 4, 8… hasta 60 s); se rechaza sin esperar, no se bloquea.
    # Entre la comprobación y el registro no hay ningún await: dos peticiones simultáneas no pueden colarse.
    # Solo cuentan las comprobaciones reales de contraseña (los rechazos por exceso no alargan la espera).
    generic = "Usuario o contraseña incorrectos, o demasiados intentos seguidos: espera un momento y vuelve a probar."
    kip = client_key(ip)
    u = db.q1("SELECT * FROM msp_user WHERE username=%s", (uname,))
    kuser = u["username"] if u else None
    n_ip, _ = peek(FAILS, kip, 300)
    n_user, last = peek(ACCOUNTS, kuser, 900) if kuser else (0, 0.0)
    if n_ip >= 10 or (n_user >= 5 and time.time() - last < min(2 ** (n_user - 4), 60)):
        flash(request, "error", generic)  # mismo mensaje que con contraseña mala: no revela qué cuentas existen
        return go("/login")
    record(FAILS, kip, 300)
    if kuser:
        record(ACCOUNTS, kuser, 900)
    if not u or not db.check_pw(f.get("password", ""), u["pass_hash"]):
        db.audit(uname[:60], "acceso", f"Intento fallido desde {ip}")
        flash(request, "error", generic)
        return go("/login")
    FAILS.pop(kip, None)
    ACCOUNTS.pop(kuser, None)
    request.session.clear()
    request.session["user"] = u["username"]
    request.session["fp"] = _fp(u["pass_hash"])
    db.q("UPDATE msp_user SET last_login=now() WHERE id=%s", (u["id"],))
    db.audit(u["username"], "acceso", f"Entrada desde {ip}")
    return go("/")


@app.get("/auth/login")
def sso_login(request: Request):
    if not sso.enabled():
        return go("/login")
    url, tx = sso.start()
    resp = RedirectResponse(url, status_code=303)
    # cookie aparte y Lax: la de sesión es Strict y no viaja en la vuelta desde Microsoft
    resp.set_cookie(sso.COOKIE, tx, max_age=600, httponly=True, samesite="lax", path="/auth",
                    secure=os.environ.get("COOKIE_SECURE") == "1")
    return resp


def _hop(url="/", msg=None):
    """Vuelta desde Microsoft: la cookie de sesión es Strict y no viaja en la cadena de saltos de otro sitio,
    así que una página propia hace el último salto. Si hay error, se enseña aquí mismo."""
    from html import escape
    body = (f'<!doctype html><meta charset="utf-8"><title>Entrar</title><body style="font-family:sans-serif;max-width:560px;margin:60px auto">'
            f'<p>No se pudo entrar con Microsoft 365: {escape(msg)}.</p><p><a href="/login">Volver a la entrada</a></p>'
            if msg else f'<!doctype html><meta http-equiv="refresh" content="0;url={url}"><a href="{url}">Continuar</a>')
    resp = HTMLResponse(body)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.delete_cookie(sso.COOKIE, path="/auth")
    return resp


@app.get("/auth/callback")
def sso_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    ip = request.client.host if request.client else "?"
    if not sso.enabled():
        return go("/login")
    kip = client_key(ip)
    if peek(FAILS, kip, 300)[0] >= 10:
        return _hop(msg="demasiados intentos; espera unos minutos")
    try:
        if not request.cookies.get(sso.COOKIE):
            raise sso.SSOError("la sesión de acceso ha caducado; vuelve a intentarlo")
        if error:
            raise sso.SSOError("Microsoft no ha permitido la entrada (¿estás en el grupo autorizado?)")
        oid, user, nombre = sso.finish(request.cookies.get(sso.COOKIE), state, code)
        # se casa por el identificador de Entra (oid), nunca por el correo
        u = db.q1("SELECT * FROM msp_user WHERE sso_oid=%s", (oid,))
        if not u:
            if db.q1("SELECT 1 FROM msp_user WHERE username=%s", (user,)):
                # ya hay un usuario con ese nombre (local o de otra cuenta): no se enlaza solo
                raise sso.SSOError(f"ya existe un usuario «{user}» en el panel; un administrador debe borrarlo antes")
            # cuenta de Microsoft 365: sin contraseña local utilizable (el formato no es el de check_pw)
            u = db.q1("INSERT INTO msp_user (username, pass_hash, sso_oid) VALUES (%s, %s, %s) "
                      "ON CONFLICT DO NOTHING RETURNING *", (user, "sso$" + os.urandom(16).hex(), oid))
            if not u:
                raise sso.SSOError("no se pudo dar de alta la cuenta; vuelve a intentarlo")
    except sso.SSOError as e:
        record(FAILS, kip, 300)
        db.audit("?", "acceso", f"Entrada con Microsoft 365 rechazada desde {ip}: {e}")
        return _hop(msg=str(e))
    request.session.clear()
    request.session["user"] = u["username"]
    request.session["fp"] = _fp(u["pass_hash"])
    db.q("UPDATE msp_user SET last_login=now() WHERE id=%s", (u["id"],))
    db.audit(u["username"], "acceso", f"Entrada con Microsoft 365 ({nombre}) desde {ip}")
    return _hop("/")


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return go("/login")


# ---------- estado ----------
@app.get("/")
def estado(request: Request):
    if not (user := user_of(request)):
        return go("/login")
    s = db.get_settings()
    runs = {k: db.last_run(k) for k in ("ingesta", "connectwise", "dns")}
    latido = db.get_internal("latido")
    latido_min = int((db.now() - latido["updated_at"]).total_seconds() // 60) if latido else None
    st = db.q1("""SELECT
        (SELECT count(*) FROM msp_client WHERE active) AS clientes,
        (SELECT count(*) FROM msp_domain d JOIN msp_client c ON c.id=d.client_id WHERE c.active AND d.status='confirmado') AS dominios,
        (SELECT count(*) FROM msp_domain d JOIN msp_client c ON c.id=d.client_id WHERE c.active AND d.status='pendiente') AS pendientes,
        (SELECT count(*) FROM msp_domain_dns dd JOIN msp_domain d USING (domain) JOIN msp_client c ON c.id=d.client_id
           WHERE c.active AND d.status='confirmado' AND dd.level='critico') AS criticos,
        (SELECT count(*) FROM msp_domain_dns dd JOIN msp_domain d USING (domain) JOIN msp_client c ON c.id=d.client_id
           WHERE c.active AND d.status='confirmado' AND dd.level='aviso') AS avisos""")
    rep = (safe_q("SELECT count(*) AS n, max(end_date) AS ultimo FROM dmarc_aggregate_report") or [{"n": 0, "ultimo": None}])[0]
    desconocidos = len(safe_q(UNKNOWN_SQL))
    pasos = [
        ("Datos generales y dirección de informes", bool(s["rua_address"]), "/ajustes/general"),
        ("Buzón de informes", mailbox.configured(s), "/ajustes/buzon"),
        ("Conexión con ConnectWise", worker.cw_configured(s), "/ajustes/connectwise"),
        ("Tipos de acuerdo de «cliente gestionado»", bool(s["cw_agreement_type_ids"]), "/ajustes/connectwise"),
        ("Clientes importados", st["clientes"] > 0, "/clientes"),
    ]
    return render(request, "estado.html", s=s, runs=runs, latido_min=latido_min, st=st, rep=rep,
                  desconocidos=desconocidos, pasos=pasos, listo=all(p[1] for p in pasos), nav="estado")


@app.post("/acciones/{kind}")
def accion(request: Request, kind: str):
    if not (user := user_of(request)):
        return go("/login")
    if kind in ("ingesta", "dns", "connectwise", "avisos"):
        db.request_job("avisos_ya" if kind == "avisos" else kind, user)
        flash(request, "ok", "Tarea en cola: el proceso en segundo plano la empezará en menos de un minuto. "
                             "Recarga la página para ver el resultado.")
    return go(request.headers.get("referer") or "/")


# ---------- clientes ----------
CLIENTS_SQL = """
SELECT c.id, c.name, c.identifier, c.agreements, c.active, c.ignored, c.source,
  coalesce(array_agg(d.domain ORDER BY d.domain) FILTER (WHERE d.status='confirmado'), '{}') AS dominios,
  count(d.domain) FILTER (WHERE d.status='pendiente') AS pendientes,
  max(CASE dd.level WHEN 'critico' THEN 3 WHEN 'aviso' THEN 2 WHEN 'info' THEN 1 WHEN 'ok' THEN 0 END)
      FILTER (WHERE d.status='confirmado') AS peor,
  v.total, v.pasan
FROM msp_client c
LEFT JOIN msp_domain d ON d.client_id=c.id
LEFT JOIN msp_domain_dns dd ON dd.domain=d.domain
LEFT JOIN (SELECT d2.client_id, sum(r.message_count) AS total,
                  sum(r.message_count) FILTER (WHERE r.dmarc_passed) AS pasan
           FROM dmarc_aggregate_record r JOIN dmarc_aggregate_report rep ON rep.id=r.report_id
           JOIN msp_domain d2 ON d2.domain=lower(rep.domain) AND d2.status='confirmado'
           WHERE rep.begin_date > now() - interval '30 days' GROUP BY d2.client_id) v ON v.client_id=c.id
GROUP BY c.id, v.total, v.pasan
ORDER BY c.active DESC, lower(c.name)"""


@app.get("/clientes")
def clientes(request: Request):
    if not user_of(request):
        return go("/login")
    rows = safe_q(CLIENTS_SQL)
    for r in rows:
        r["nivel"] = LEVEL_NAME[r["peor"]]
    return render(request, "clientes.html", rows=rows, run=db.last_run("connectwise"), nav="clientes")


@app.post("/clientes/nuevo")
async def cliente_nuevo(request: Request):
    if not (user := user_of(request)):
        return go("/login")
    name = (await request.form()).get("name", "").strip()
    if name:
        r = db.q1("INSERT INTO msp_client (name, source) VALUES (%s, 'manual') RETURNING id", (name,))
        db.audit(user, "clientes", f"Alta manual de {name}")
        return go(f"/clientes/{r['id']}")
    return go("/clientes")


@app.get("/clientes/{cid}")
def cliente(request: Request, cid: int):
    if not user_of(request):
        return go("/login")
    c = db.q1("SELECT * FROM msp_client WHERE id=%s", (cid,))
    if not c:
        return go("/clientes")
    doms = db.q("""SELECT d.*, dd.level, dd.summary, dd.data, dd.checked_at FROM msp_domain d
                   LEFT JOIN msp_domain_dns dd ON dd.domain=d.domain WHERE d.client_id=%s
                   ORDER BY CASE d.status WHEN 'confirmado' THEN 0 WHEN 'pendiente' THEN 1 ELSE 2 END, d.domain""", (cid,))
    fuentes = safe_q(f"""
        SELECT {alerts.SENDER_SQL} AS fuente, string_agg(DISTINCT lower(rep.domain), ', ') AS dominio,
               sum(r.message_count) AS mensajes, sum(r.message_count) FILTER (WHERE r.dmarc_passed) AS pasan,
               sum(r.message_count) FILTER (WHERE r.spf_aligned) AS spf,
               sum(r.message_count) FILTER (WHERE r.dkim_aligned) AS dkim,
               max(r.source_type) AS tipo, s.authorized, s.decided_by
        FROM dmarc_aggregate_record r JOIN dmarc_aggregate_report rep ON rep.id=r.report_id
        JOIN msp_domain d ON d.domain=lower(rep.domain) AND d.status='confirmado' AND d.client_id=%s
        LEFT JOIN msp_sender s ON s.client_id=d.client_id AND s.sender={alerts.SENDER_SQL}
        WHERE rep.begin_date > now() - interval '30 days'
        GROUP BY 1, s.authorized, s.decided_by ORDER BY 3 DESC LIMIT 40""", (cid,))
    for d in doms:
        if d["status"] == "confirmado":
            pol = ((d["data"] or {}).get("dmarc_tags") or {}).get("p", "")
            try:
                d["semaforo"] = alerts.readiness(d["domain"], pol, cid)
            except psycopg.Error:
                d["semaforo"] = None
    avisos = db.q("SELECT * FROM msp_alert WHERE client_id=%s AND state='abierto' ORDER BY baseline, id DESC", (cid,))
    return render(request, "cliente.html", c=c, doms=doms, fuentes=fuentes, avisos=avisos,
                  listo=alerts.ticket_ready(db.get_settings()), nav="clientes")


@app.get("/clientes/{cid}/informe.pdf")
def cliente_informe(request: Request, cid: int, mes: str = ""):
    if not (user := user_of(request)):
        return go("/login")
    if mes and not re.fullmatch(r"\d{4}-\d{2}", mes):
        flash(request, "error", "Mes no válido (formato AAAA-MM).")
        return go(f"/clientes/{cid}")
    try:
        pdf, nombre = report.render(cid, mes or None)
    except (ValueError, psycopg.Error) as e:
        flash(request, "error", f"No se pudo generar el informe: {type(e).__name__}.")
        return go(f"/clientes/{cid}")
    if pdf is None:
        return go("/clientes")
    db.audit(user, "informe_pdf", f"cliente {cid} mes {mes or 'anterior'}")
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{nombre}"', "Cache-Control": "no-store"})


@app.post("/clientes/{cid}/dominio")
async def dominio_nuevo(request: Request, cid: int):
    if not (user := user_of(request)):
        return go("/login")
    d = norm_domain((await request.form()).get("domain"))
    if not DOMAIN_RE.match(d):
        flash(request, "error", "Ese dominio no es válido.")
        return go(f"/clientes/{cid}")
    ex = db.q1("SELECT d.client_id, c.name FROM msp_domain d JOIN msp_client c ON c.id=d.client_id WHERE domain=%s", (d,))
    if ex and ex["client_id"] != cid:
        flash(request, "error", f"{d} ya está asignado a {ex['name']}.")
    else:
        db.q("""INSERT INTO msp_domain (domain, client_id, status, origin, evidence) VALUES (%s, %s, 'confirmado', 'manual', %s)
                ON CONFLICT (domain) DO UPDATE SET status='confirmado', updated_at=now()""", (d, cid, f"añadido por {user}"))
        worker.check_dns([d])
        db.audit(user, "dominios", f"Añadido {d} al cliente {cid}")
        flash(request, "ok", f"Dominio {d} añadido y comprobado.")
    return go(f"/clientes/{cid}")


@app.post("/dominios/estado")
async def dominio_estado(request: Request):
    if not (user := user_of(request)):
        return go("/login")
    f = await request.form()
    d, st = f.get("domain", ""), f.get("status", "")
    r = db.q1("SELECT client_id FROM msp_domain WHERE domain=%s", (d,))
    if r and st in ("confirmado", "descartado", "pendiente"):
        db.q("UPDATE msp_domain SET status=%s, updated_at=now() WHERE domain=%s", (st, d))
        db.audit(user, "dominios", f"{d} → {st}")
        if st != "confirmado":
            alerts.close_domain(d)
        if st == "confirmado":
            worker.check_dns([d])
        return go(f"/clientes/{r['client_id']}")
    return go("/clientes")


@app.post("/clientes/{cid}/dns")
def cliente_dns(request: Request, cid: int):
    if not user_of(request):
        return go("/login")
    doms = [r["domain"] for r in db.q("SELECT domain FROM msp_domain WHERE client_id=%s AND status='confirmado'", (cid,))]
    flash(request, "ok", worker.check_dns(doms) if doms else "Este cliente no tiene dominios confirmados.")
    return go(f"/clientes/{cid}")


@app.post("/clientes/{cid}/ignorar")
def cliente_ignorar(request: Request, cid: int):
    if not (user := user_of(request)):
        return go("/login")
    r = db.q1("UPDATE msp_client SET ignored = NOT ignored, active = ignored, updated_at=now() WHERE id=%s "
              "RETURNING name, ignored", (cid,))
    if r:
        db.audit(user, "clientes", f"{r['name']}: {'ignorado' if r['ignored'] else 'vuelve a incluirse'}")
    return go(f"/clientes/{cid}")


@app.post("/clientes/{cid}/remitente")
async def cliente_remitente(request: Request, cid: int):
    if not (user := user_of(request)):
        return go("/login")
    f = await request.form()
    sender, val = (f.get("sender") or "").strip()[:200], f.get("autorizado", "")
    auth = {"si": True, "no": False}.get(val)
    if sender:
        db.q("""INSERT INTO msp_sender (client_id, sender, authorized, decided_by, decided_at)
                VALUES (%s, %s, %s, %s, now())
                ON CONFLICT (client_id, sender) DO UPDATE SET authorized=EXCLUDED.authorized,
                decided_by=EXCLUDED.decided_by, decided_at=now()""", (cid, sender, auth, user))
        if auth is not None:
            alerts.resolve_sender_alert(cid, sender)
        db.audit(user, "remitentes", f"Cliente {cid}: «{sender}» -> "
                 + {True: "autorizado", False: "no autorizado", None: "sin clasificar"}[auth])
    return go(f"/clientes/{cid}#remitentes")


# ---------- avisos ----------
@app.get("/avisos")
def avisos(request: Request):
    if not user_of(request):
        return go("/login")
    s = db.get_settings()
    ver = request.query_params.get("ver", "abiertos")
    cond = {"abiertos": "a.state='abierto' AND NOT a.baseline", "partida": "a.state='abierto' AND a.baseline",
            "cerrados": "a.state<>'abierto' AND coalesce(a.resolved_at, a.last_seen) > now() - interval '30 days'"}
    rows = safe_q(f"""SELECT a.*, c.name AS cliente, c.cw_company_id FROM msp_alert a JOIN msp_client c ON c.id=a.client_id
                      WHERE c.active AND {cond.get(ver, cond['abiertos'])}
                      ORDER BY CASE a.level WHEN 'critico' THEN 0 ELSE 1 END, a.last_seen DESC LIMIT 500""")
    for a in rows:
        a["candidato"] = alerts.ticket_candidate(a, s)
    cuenta = (safe_q("""SELECT count(*) FILTER (WHERE state='abierto' AND NOT baseline) AS abiertos,
                               count(*) FILTER (WHERE state='abierto' AND baseline) AS partida
                        FROM msp_alert a JOIN msp_client c ON c.id=a.client_id WHERE c.active""") or [{}])[0]
    return render(request, "avisos.html", s=s, rows=rows, ver=ver, cuenta=cuenta, listo=alerts.ticket_ready(s),
                  run=db.last_run("avisos"), nav="avisos")


@app.post("/avisos/{aid}/{op}")
def aviso_op(request: Request, aid: int, op: str):
    if not (user := user_of(request)):
        return go("/login")
    if op == "ticket":
        if db.get_settings().get("alert_ticket_mode") == "apagado":
            flash(request, "error", "Los tickets están apagados en Ajustes > Avisos y tickets.")
        else:
            try:
                tid = alerts.create_ticket(aid, user)
                flash(request, "ok", f"Ticket #{tid} abierto en ConnectWise.")
            except CWError as e:
                flash(request, "error", f"No se pudo abrir el ticket: {e}")
    elif op in ("descartar", "reabrir"):
        st = "descartado" if op == "descartar" else "abierto"
        r = db.q1("UPDATE msp_alert SET state=%s, resolved_at=CASE WHEN %s='abierto' THEN NULL ELSE now() END "
                  "WHERE id=%s RETURNING domain", (st, st, aid))
        if r:
            db.audit(user, "avisos", f"Aviso #{aid} ({r['domain']}): {st}")
    return go(request.headers.get("referer") or "/avisos")


# ---------- dominios sin cliente ----------
UNKNOWN_SQL = """
SELECT lower(rep.domain) AS dominio, count(DISTINCT rep.id) AS informes, sum(r.message_count) AS mensajes,
       max(rep.end_date) AS ultimo
FROM dmarc_aggregate_report rep JOIN dmarc_aggregate_record r ON r.report_id=rep.id
LEFT JOIN msp_domain d ON d.domain=lower(rep.domain) AND d.status <> 'descartado'
WHERE d.domain IS NULL GROUP BY 1 ORDER BY ultimo DESC"""


@app.get("/desconocidos")
def desconocidos(request: Request):
    if not user_of(request):
        return go("/login")
    return render(request, "desconocidos.html", rows=safe_q(UNKNOWN_SQL),
                  clientes=db.q("SELECT id, name FROM msp_client WHERE active ORDER BY lower(name)"), nav="desconocidos")


@app.post("/desconocidos/asignar")
async def desconocido_asignar(request: Request):
    if not (user := user_of(request)):
        return go("/login")
    f = await request.form()
    d, cid = norm_domain(f.get("domain")), f.get("client_id", "")
    if DOMAIN_RE.match(d) and cid.isdigit():
        db.q("""INSERT INTO msp_domain (domain, client_id, status, origin, evidence) VALUES (%s, %s, 'confirmado', 'informes', %s)
                ON CONFLICT (domain) DO UPDATE SET client_id=EXCLUDED.client_id, status='confirmado', updated_at=now()""",
             (d, int(cid), f"asignado por {user} desde informes"))
        alerts.close_domain(d, keep_client=int(cid))
        worker.check_dns([d])
        db.audit(user, "dominios", f"{d} asignado al cliente {cid}")
        flash(request, "ok", f"{d} asignado.")
    return go("/desconocidos")


# ---------- ajustes ----------
@app.get("/ajustes/general")
def ajustes_general(request: Request):
    if not user_of(request):
        return go("/login")
    return render(request, "ajustes_general.html", nav="ajustes")


@app.post("/ajustes/general")
async def ajustes_general_post(request: Request):
    if not (user := user_of(request)):
        return go("/login")
    f = await request.form()
    vals = {k: f.get(k, "") for k in ("msp_name", "rua_address", "exclude_domains", "grafana_url", "ingest_interval_min")}
    vals["rua_address"] = vals["rua_address"].strip().lower().removeprefix("mailto:")
    vals["cw_auto_sync"] = "1" if f.get("cw_auto_sync") else "0"
    if vals["grafana_url"].strip() and not _grafana(vals["grafana_url"]):
        vals["grafana_url"] = ""
        flash(request, "error", "La dirección de las gráficas debe empezar por http:// o https://.")
    if vals["ingest_interval_min"] and not vals["ingest_interval_min"].isdigit():
        vals["ingest_interval_min"] = "15"
    ch = db.save_settings(vals, user)
    flash(request, "ok", "Guardado." if ch else "No había cambios.")
    return go("/ajustes/general")


@app.get("/ajustes/buzon")
def ajustes_buzon(request: Request):
    if not user_of(request):
        return go("/login")
    return render(request, "ajustes_buzon.html", nav="ajustes", run=db.last_run("ingesta"))


@app.post("/ajustes/buzon")
async def ajustes_buzon_post(request: Request):
    if not (user := user_of(request)):
        return go("/login")
    f = await request.form()
    keys = ["mail_protocol", "imap_host", "imap_port", "imap_security", "imap_user", "imap_password",
            "graph_tenant_id", "graph_client_id", "graph_client_secret", "graph_mailbox",
            "gmail_credentials", "gmail_delegated_user", "reports_folder", "archive_folder"]
    vals = {k: f.get(k, "") for k in keys}
    s = db.get_settings()
    # Si cambia el destino de la conexión, el secreto guardado no se reutiliza: hay que volver a escribirlo
    for dest, secret in ((("imap_host", "imap_port", "imap_security", "imap_user"), "imap_password"),
                         (("graph_tenant_id", "graph_client_id"), "graph_client_secret")):
        moved = any(vals[k].strip() and vals[k].strip() != s[k] for k in dest)
        if moved and not vals[secret].strip() and s[secret]:
            db.clear_secret(secret, user)
            flash(request, "error", "Has cambiado el servidor o el usuario: vuelve a escribir la contraseña o el secreto.")
    db.save_settings(vals, user)
    if f.get("accion") == "probar":
        ok, msg = mailbox.test_connection(db.get_settings())
        db.audit(user, "buzón", ("Prueba correcta: " if ok else "Prueba fallida: ") + msg)
        flash(request, "ok" if ok else "error", msg)
    else:
        flash(request, "ok", "Guardado. La ingesta usará estos datos en su próxima vuelta.")
    return go("/ajustes/buzon")


@app.get("/ajustes/connectwise")
def ajustes_cw(request: Request):
    if not user_of(request):
        return go("/login")
    s = db.get_settings()
    tipos, error = [], ""
    if worker.cw_configured(s):
        try:
            tipos = CW.from_settings(s).agreement_types()
        except CWError as e:
            error = str(e)
    sel = {x for x in s["cw_agreement_type_ids"].split(",") if x}
    return render(request, "ajustes_cw.html", s=s, tipos=tipos, sel=sel, error=error, nav="ajustes")


@app.post("/ajustes/connectwise")
async def ajustes_cw_post(request: Request):
    if not (user := user_of(request)):
        return go("/login")
    f = await request.form()
    vals = {k: f.get(k, "") for k in ("cw_site", "cw_company", "cw_public_key", "cw_private_key", "cw_client_id")}
    s = db.get_settings()
    site = re.sub(r"^https?://", "", vals["cw_site"].strip().lower()).split("/")[0]
    if site and not (CW_SITE_RE.match(site) or site in CW_EXTRA_SITES):
        flash(request, "error", "El sitio debe ser de ConnectWise (…myconnectwise.net). Para un servidor propio, "
                                "añádelo a la variable CW_EXTRA_SITES del .env.")
        return go("/ajustes/connectwise")
    vals["cw_site"] = site
    if site != s["cw_site"] or vals["cw_company"].strip() != s["cw_company"]:
        vals["cw_codebase"] = ""
        # nuevo destino: no se reutilizan las claves guardadas
        if s["cw_site"] and not (vals["cw_public_key"].strip() and vals["cw_private_key"].strip()):
            db.clear_secret("cw_public_key", user)
            db.clear_secret("cw_private_key", user)
            flash(request, "error", "Has cambiado el sitio o la empresa: vuelve a escribir las dos claves.")
        # las claves de escritura (Avisos y tickets) eran para el destino anterior: siempre se borran
        if s["cw_site"] and (s.get("cw_write_public_key") or s.get("cw_write_private_key")):
            db.clear_secret("cw_write_public_key", user)
            db.clear_secret("cw_write_private_key", user)
            flash(request, "error", "Se han borrado las claves de escritura de Avisos y tickets: vuelve a escribirlas.")
    if f.get("tipos_mostrados"):
        vals["cw_agreement_type_ids"] = ",".join(sorted(f.getlist("tipo"), key=int))
    db.save_settings(vals, user)
    if f.get("accion") == "probar":
        try:
            cw = CW.from_settings(db.get_settings())
            version = cw.test()
            db.save_settings({"cw_codebase": cw.base.split("/")[3]}, user)
            db.audit(user, "connectwise", f"Prueba correcta (versión {version})")
            flash(request, "ok", f"Conexión correcta con ConnectWise (versión {version}). Ahora marca qué tipos "
                                 "de acuerdo cuentan como «cliente gestionado» y guarda.")
        except CWError as e:
            db.audit(user, "connectwise", f"Prueba fallida: {e}")
            flash(request, "error", str(e))
    else:
        flash(request, "ok", "Guardado.")
    return go("/ajustes/connectwise")


@app.get("/ajustes/usuarios")
def ajustes_usuarios(request: Request):
    if not user_of(request):
        return go("/login")
    return render(request, "ajustes_usuarios.html", nav="ajustes",
                  users=db.q("SELECT id, username, created_at, last_login, sso_oid IS NOT NULL AS sso FROM msp_user ORDER BY username"),
                  me_sso=bool((db.q1("SELECT sso_oid FROM msp_user WHERE username=%s", (user_of(request),)) or {}).get("sso_oid")))


@app.post("/ajustes/usuarios/{op}")
async def ajustes_usuarios_post(request: Request, op: str):
    if not (user := user_of(request)):
        return go("/login")
    f = await request.form()
    me = db.q1("SELECT * FROM msp_user WHERE username=%s", (user,))
    if op in ("nuevo", "borrar") and me.get("sso_oid"):
        # las cuentas de Microsoft 365 no crean ni borran usuarios: eso solo desde el usuario local de administración
        flash(request, "error", "Los usuarios solo se gestionan con la cuenta local de administración.")
        return go("/ajustes/usuarios")
    if op == "nuevo":
        u, p = f.get("username", "").strip(), f.get("password", "")
        if not re.fullmatch(r"[A-Za-z0-9._@-]{3,60}", u) or len(p) < 12:
            flash(request, "error", "Usuario de 3 a 60 caracteres y contraseña de al menos 12.")
        elif db.q1("SELECT 1 FROM msp_user WHERE username=%s", (u,)):
            flash(request, "error", "Ese usuario ya existe.")
        else:
            db.q("INSERT INTO msp_user (username, pass_hash) VALUES (%s, %s)", (u, db.hash_pw(p)))
            db.audit(user, "usuarios", f"Alta de {u}")
            flash(request, "ok", f"Usuario {u} creado.")
    elif op == "clave":
        me = db.q1("SELECT * FROM msp_user WHERE username=%s", (user,))
        if not db.check_pw(f.get("actual", ""), me["pass_hash"]) or len(f.get("nueva", "")) < 12:
            flash(request, "error", "La contraseña actual no es correcta o la nueva tiene menos de 12 caracteres.")
        else:
            new_hash = db.hash_pw(f["nueva"])
            db.q("UPDATE msp_user SET pass_hash=%s WHERE id=%s", (new_hash, me["id"]))
            request.session["fp"] = _fp(new_hash)  # esta sesión sigue; las demás quedan cerradas
            db.audit(user, "usuarios", "Cambio de contraseña propia")
            flash(request, "ok", "Contraseña cambiada.")
    elif op == "borrar":
        r = db.q1("DELETE FROM msp_user WHERE id=%s AND username<>%s AND (sso_oid IS NOT NULL OR "
                  "(SELECT count(*) FROM msp_user WHERE sso_oid IS NULL) > 1) RETURNING username",
                  (int(f.get("id", 0)), user))
        if r:
            db.audit(user, "usuarios", f"Baja de {r['username']}")
            flash(request, "ok", f"Usuario {r['username']} eliminado.")
    return go("/ajustes/usuarios")


@app.get("/ajustes/avisos")
def ajustes_avisos(request: Request):
    if not user_of(request):
        return go("/login")
    return render(request, "ajustes_avisos.html", nav="ajustes")


@app.post("/ajustes/avisos")
async def ajustes_avisos_post(request: Request):
    if not (user := user_of(request)):
        return go("/login")
    f = await request.form()
    keys = ("alert_ticket_mode", "alert_min_level", "cw_ticket_board_id", "cw_ticket_type_id", "cw_ticket_subtype_id",
            "cw_ticket_status_id", "cw_ticket_priority_critico", "cw_ticket_priority_aviso", "cw_write_public_key",
            "cw_write_private_key", "sender_min_msgs", "fail_spike_min", "fail_spike_pct",
            "alert_ticket_via", "n8n_alert_url", "n8n_alert_token")
    vals = {k: (f.get(k) or "").strip() for k in keys}
    if vals["alert_ticket_mode"] not in ("apagado", "supervisado", "automatico"):
        vals["alert_ticket_mode"] = "supervisado"
    if vals["alert_min_level"] not in ("aviso", "critico"):
        vals["alert_min_level"] = "aviso"
    if vals["alert_ticket_via"] not in ("cw", "n8n"):
        vals["alert_ticket_via"] = "cw"
    if vals["n8n_alert_url"] and not vals["n8n_alert_url"].startswith("https://"):
        flash(request, "error", "La dirección de n8n tiene que empezar por https://")
        return go("/ajustes/avisos")
    for k in keys:
        if k.startswith("cw_ticket_") or k in ("sender_min_msgs", "fail_spike_min", "fail_spike_pct"):
            if vals[k] and not vals[k].replace(".", "", 1).isdigit():
                flash(request, "error", f"El campo {k} tiene que ser un número.")
                return go("/ajustes/avisos")
    old = db.get_settings()
    if vals["n8n_alert_url"] != (old.get("n8n_alert_url") or "") and not vals["n8n_alert_token"] \
            and old.get("n8n_alert_token"):
        # la clave no viaja a una dirección nueva sin volver a escribirla
        db.clear_secret("n8n_alert_token", user)
        flash(request, "error", "Ha cambiado la dirección de n8n: la clave guardada se ha borrado; escríbela otra vez.")
    ch = db.save_settings(vals, user)
    flash(request, "ok", "Guardado." if ch else "No había cambios.")
    return go("/ajustes/avisos")


# ---------- registro ----------
@app.get("/registro")
def registro(request: Request):
    if not user_of(request):
        return go("/login")
    return render(request, "registro.html", nav="registro",
                  runs=db.q("SELECT * FROM msp_run ORDER BY started_at DESC LIMIT 60"),
                  audit=db.q("SELECT * FROM msp_audit ORDER BY at DESC LIMIT 150"))
