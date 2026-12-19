"""Proceso en segundo plano: ingesta de informes con parsedmarc, sincronización con ConnectWise y comprobación DNS."""
import collections
import logging
import subprocess
import tempfile
import time
from datetime import timedelta

from psycopg.types.json import Jsonb

from . import alerts, db, dnscheck, mailbox
from .cw import CW, CWError, FREEMAIL, domain_from_website

log = logging.getLogger("worker")


def cw_configured(s):
    return all(s.get(k) for k in ("cw_site", "cw_company", "cw_public_key", "cw_private_key", "cw_client_id"))


def run_ingest():
    s = db.get_settings()
    rid = db.start_run("ingesta")
    before = db.report_count()
    ok, detail = False, ""
    try:
        with tempfile.TemporaryDirectory(prefix="ingesta-") as td:
            ini = mailbox.build_ini(s, td)
            p = subprocess.run(["parsedmarc", "-c", ini], cwd=td, capture_output=True, text=True, timeout=3600)
            ok = p.returncode == 0
            err = "\n".join(l for l in (p.stderr or "").splitlines() if "password" not in l.lower())
            detail = err.strip()[-1500:]
    except subprocess.TimeoutExpired:
        detail = "La ingesta superó 60 minutos y se canceló."
    except Exception as e:
        detail = f"{e.__class__.__name__}: {e}"
    new = db.report_count() - before
    db.finish_run(rid, ok, (f"{new} informes nuevos. " if ok else "Error. ") + detail)
    if ok and new > 0:  # puede quedar más correo pendiente: otra vuelta en el siguiente ciclo
        db.set_internal("pedido_ingesta", "1")
        db.set_internal("pedido_avisos", "1")
    return ok


def sync_clients(username="sistema"):
    """Importa/actualiza los clientes con acuerdo gestionado activo y propone sus dominios."""
    s = db.get_settings()
    cw = CW.from_settings(s)
    type_ids = [int(x) for x in s.get("cw_agreement_type_ids", "").split(",") if x.strip().isdigit()]
    comps = cw.managed_companies(type_ids)
    excluded = {d.strip().lower() for d in s.get("exclude_domains", "").replace(";", ",").split(",") if d.strip()}
    excluded |= FREEMAIL
    contacts = {c["id"]: cw.contact_domains(c["id"]) for c in comps}
    spread = collections.Counter(d for cnt in contacts.values() for d in cnt)
    common = {d for d, n in spread.items() if n >= 3}  # p. ej. el dominio del propio MSP en contactos de muchos clientes
    active_ids, new_clients, new_domains = [], 0, 0
    for c in comps:
        row = db.q1("""INSERT INTO msp_client (cw_company_id, name, identifier, agreements, website, active, source)
                       VALUES (%s, %s, %s, %s, %s, true, 'connectwise')
                       ON CONFLICT (cw_company_id) DO UPDATE SET name=EXCLUDED.name, identifier=EXCLUDED.identifier,
                         agreements=EXCLUDED.agreements, website=EXCLUDED.website,
                         active = NOT msp_client.ignored, updated_at=now()
                       RETURNING id, (xmax = 0) AS inserted""",
                    (c["id"], c["name"], c["identifier"], ", ".join(c["agreements"]), c["website"]))
        cid = row["id"]
        active_ids.append(cid)
        new_clients += int(row["inserted"])
        sugg = {}
        wd = domain_from_website(c["website"])
        if wd and wd not in excluded:
            sugg[wd] = ["web de la ficha de ConnectWise"]
        cnt = contacts[c["id"]]
        total = sum(cnt.values())
        strong = set()
        for d, n in cnt.most_common():
            if d in excluded or d.endswith(".onmicrosoft.com") or (d in common and d != wd):
                continue
            if n >= 2 or (total and n / total >= 0.3):
                sugg.setdefault(d, []).append(f"correo de {n} contacto(s)")
                if n >= 10 and n / total >= 0.6:
                    strong.add(d)
        for d, ev in sugg.items():
            status = "confirmado" if (len(ev) > 1 or d in strong) else "pendiente"
            r = db.q("""INSERT INTO msp_domain (domain, client_id, status, origin, evidence)
                        VALUES (%s, %s, %s, 'connectwise', %s) ON CONFLICT (domain) DO NOTHING RETURNING domain""",
                     (d, cid, status, "; ".join(ev)))
            new_domains += len(r)
    gone = db.q("""UPDATE msp_client SET active=false, updated_at=now()
                   WHERE source='connectwise' AND active AND NOT (id = ANY(%s)) RETURNING name""", (active_ids,))
    msg = (f"{len(comps)} clientes gestionados en ConnectWise; {new_clients} nuevos; {new_domains} dominios nuevos "
           f"propuestos; {len(gone)} pasan a inactivos" + (": " + ", ".join(g['name'] for g in gone) if gone else "") + ".")
    db.audit(username, "connectwise", msg)
    sin = [r["domain"] for r in db.q("""SELECT d.domain FROM msp_domain d LEFT JOIN msp_domain_dns dd USING (domain)
                                        WHERE d.status='confirmado' AND dd.domain IS NULL""")]
    if sin:
        msg += " " + check_dns(sin)
    return msg


def check_dns(domains=None):
    s = db.get_settings()
    if domains is None:
        domains = [r["domain"] for r in db.q("SELECT domain FROM msp_domain WHERE status='confirmado' ORDER BY domain")]
    counts = collections.Counter()
    for d in domains:
        prev = db.q1("SELECT data FROM msp_domain_dns WHERE domain=%s", (d,))
        sels = [r["selector"] for r in db.q("""
            SELECT DISTINCT k.selector FROM dmarc_aggregate_record_dkim k
            JOIN dmarc_aggregate_record r ON r.id=k.record_id JOIN dmarc_aggregate_report rep ON rep.id=r.report_id
            WHERE lower(k.domain)=%s AND lower(rep.domain)=%s AND k.selector IS NOT NULL AND k.selector <> ''
              AND k.selector <> 'none' AND rep.begin_date > now() - interval '30 days'""", (d, d))]
        level, summary, data = dnscheck.check(d, s.get("rua_address", ""), sels)
        counts[level] += 1
        db.q("""INSERT INTO msp_domain_dns (domain, checked_at, level, summary, data) VALUES (%s, now(), %s, %s, %s)
                ON CONFLICT (domain) DO UPDATE SET checked_at=now(), level=EXCLUDED.level, summary=EXCLUDED.summary,
                data=EXCLUDED.data""", (d, level, summary, Jsonb(data)))
        try:
            alerts.from_dns(d, prev["data"] if prev else None, data)
        except Exception:
            log.exception("Avisos DNS de %s", d)
    extra = " ".join(x for x in (alerts.auto_tickets(), alerts.close_resolved()) if x)
    return f"{len(domains)} dominios comprobados: " + ", ".join(f"{k} {v}" for k, v in counts.most_common()) + \
        (" " + extra if extra else "")


def check_reports():
    msg = alerts.from_reports()
    extra = " ".join(x for x in (alerts.auto_tickets(), alerts.close_resolved()) if x)
    return msg + (" " + extra if extra else "")


def _job(kind, fn):
    rid = db.start_run(kind)
    try:
        db.finish_run(rid, True, fn())
    except CWError as e:
        db.finish_run(rid, False, str(e))
    except Exception as e:
        log.exception("Fallo en %s", kind)
        db.finish_run(rid, False, f"{e.__class__.__name__}: {e}")


def due(kind, minutes):
    r = db.last_run(kind)
    return r is None or r["started_at"] < db.now() - timedelta(minutes=minutes)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    while True:
        try:
            db.init_schema()
            break
        except Exception as e:
            log.warning("Base de datos no disponible todavía: %s", e)
            time.sleep(5)
    log.info("Proceso en segundo plano iniciado")
    while True:
        try:
            db.set_internal("latido", db.now().isoformat())
            s = db.get_settings()
            interval = max(5, int(s.get("ingest_interval_min") or 15))
            if mailbox.configured(s) and (db.pop_request("ingesta") or due("ingesta", interval)):
                run_ingest()
            if cw_configured(s) and (db.pop_request("connectwise") or (s.get("cw_auto_sync") == "1"
                                                                         and due("connectwise", 24 * 60))):
                _job("connectwise", sync_clients)
            if db.pop_request("dns") or due("dns", 24 * 60):
                _job("dns", check_dns)
            if db.pop_request("avisos_ya") or due("avisos", 6 * 60) or \
                    (db.get_internal("pedido_avisos") and due("avisos", 30)):
                db.pop_request("avisos")
                _job("avisos", check_reports)
        except Exception:
            log.exception("Error en el ciclo")
        time.sleep(30)


if __name__ == "__main__":
    main()
