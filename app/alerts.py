"""Avisos: cambios a peor en el DNS, remitentes nuevos y picos de fallos; tickets en ConnectWise con el procedimiento.

Escalones de autonomía (ajuste alert_ticket_mode):
  apagado      -> solo se ven en el panel
  supervisado  -> el panel propone el ticket y una persona pulsa «Crear ticket» (por defecto)
  automatico   -> el proceso en segundo plano crea el ticket solo
La primera vez que se ve un dominio o un cliente, lo que ya estaba mal se registra como «situación de partida»
y no propone ticket: el ticket es para lo que EMPEORA, no para el estado de siempre (eso es el plan de cada cliente).
"""
import hashlib

import requests

from . import db
from .cw import CW, CWError

# Avisos que describen la fase en la que está el dominio, no un problema nuevo: nunca abren ticket
NO_TICKET = {"dmarc_none", "dmarc_quarantine", "dmarc_pct", "mta_sts_falta", "tls_rpt_falta", "mta_sts_testing",
             "dkim_falta", "ruf", "sin_correo", "sin_correo_reject",
             "autorizacion_externa"}  # este depende del DNS del propio MSP, no del cliente
MAX_AUTO_POR_VUELTA = 5  # más tickets automáticos de golpe = algo común ha cambiado: no se abre ninguno
LV = {"info": 1, "aviso": 2, "critico": 3}

SENDER_SQL = "coalesce(nullif(r.source_name, ''), nullif(r.source_base_domain, ''), host(r.source_ip_address))"


def _fp(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:24]


def _upsert(fp, kind, client_id, domain, level, que, como, baseline):
    """Crea el aviso o lo mantiene vivo. Si estaba resuelto y vuelve, se reabre como nuevo (otro ticket)."""
    return db.q1("""
        INSERT INTO msp_alert (fingerprint, kind, client_id, domain, level, que, como, baseline)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (fingerprint) DO UPDATE SET last_seen=now(), level=EXCLUDED.level, que=EXCLUDED.que,
            como=EXCLUDED.como, client_id=EXCLUDED.client_id,
            seen_count = CASE WHEN msp_alert.state='resuelto' THEN 1 ELSE msp_alert.seen_count + 1 END,
            state = CASE WHEN msp_alert.state='resuelto' THEN 'abierto' ELSE msp_alert.state END,
            baseline = CASE WHEN msp_alert.state='resuelto' THEN false ELSE msp_alert.baseline END,
            ticket_id = CASE WHEN msp_alert.state='resuelto' THEN NULL ELSE msp_alert.ticket_id END,
            ticket_state = CASE WHEN msp_alert.state='resuelto' THEN NULL ELSE msp_alert.ticket_state END,
            resolved_at = CASE WHEN msp_alert.state='resuelto' THEN NULL ELSE msp_alert.resolved_at END
        RETURNING id, (xmax = 0) AS nuevo""", (fp, kind, client_id, domain, level, que[:500], como[:2000], baseline))


# ---------- DNS ----------
def from_dns(domain, previous, data):
    """Se llama tras comprobar un dominio. previous = datos de la comprobación anterior (o None)."""
    row = db.q1("SELECT client_id FROM msp_domain WHERE domain=%s", (domain,))
    if not row:
        return
    cid = row["client_id"]
    if data.get("incompleto"):
        return  # el DNS no respondió del todo: ni avisos nuevos, ni cambios, ni resoluciones
    # situación de partida: primera comprobación del dominio o primera vez con esta versión de las comprobaciones
    baseline = previous is None or previous.get("v") != 2 or previous.get("incompleto")
    vivos = []
    for i in data.get("issues", []):
        if i["nivel"] not in ("aviso", "critico"):
            continue
        fp = _fp("dns", domain, i.get("codigo") or i["que"])
        vivos.append(fp)
        _upsert(fp, "dns", cid, domain, i["nivel"], i["que"], i["como"],
                baseline or i.get("codigo") in NO_TICKET)
    # lo que ya no aparece, se da por resuelto
    db.q("""UPDATE msp_alert SET state='resuelto', resolved_at=now()
            WHERE kind='dns' AND domain=%s AND state='abierto' AND NOT (fingerprint = ANY(%s))""", (domain, vivos))
    if previous and not baseline:
        for campo, nombre in (("dmarc", "DMARC"), ("spf", "SPF")):
            antes, ahora = previous.get(campo) or [], data.get(campo) or []
            if antes and antes != ahora:
                _upsert(_fp("cambio", domain, campo, "|".join(ahora)), "cambio", cid, domain, "aviso",
                        f"El registro {nombre} ha cambiado. Antes: {' / '.join(antes)[:180]}. "
                        f"Ahora: {' / '.join(ahora)[:180] or '(ya no existe)'}",
                        "Confirmar con el cliente o con el técnico que hizo el cambio que era intencionado. "
                        "Si nadie lo hizo, restaurar el valor anterior y cambiar las claves del panel DNS del dominio.",
                        False)


# ---------- informes ----------
def from_reports():
    """Remitentes nuevos, picos de fallos y suplantación sin bloquear (últimos 7 días)."""
    s = db.get_settings()
    min_msgs = int(s.get("sender_min_msgs") or 5)
    spike_min = int(s.get("fail_spike_min") or 50)
    spike_pct = float(s.get("fail_spike_pct") or 10)
    rows = db.q(f"""
        SELECT d.client_id, lower(rep.domain) AS domain, {SENDER_SQL} AS sender,
               sum(r.message_count) AS msgs, sum(r.message_count) FILTER (WHERE r.dmarc_passed) AS pass,
               sum(r.message_count) FILTER (WHERE NOT coalesce(r.spf_aligned, false)
                                             AND NOT coalesce(r.dkim_aligned, false)) AS sin_alinear,
               max(rep.policy) AS policy
        FROM dmarc_aggregate_record r JOIN dmarc_aggregate_report rep ON rep.id=r.report_id
        JOIN msp_domain d ON d.domain=lower(rep.domain) AND d.status='confirmado'
        JOIN msp_client c ON c.id=d.client_id AND c.active
        WHERE rep.begin_date > now() - interval '7 days'
        GROUP BY 1, 2, 3""")
    known = {(r["client_id"], r["sender"]): r["authorized"] for r in db.q("SELECT * FROM msp_sender")}
    clientes_con_historia = {r["client_id"] for r in db.q("SELECT DISTINCT client_id FROM msp_sender")}
    if not clientes_con_historia:
        # primera vez: lo de los últimos 30 días es la situación de partida (sin avisos)
        for r in db.q(f"""SELECT DISTINCT d.client_id, {SENDER_SQL} AS sender
                          FROM dmarc_aggregate_record r JOIN dmarc_aggregate_report rep ON rep.id=r.report_id
                          JOIN msp_domain d ON d.domain=lower(rep.domain) AND d.status='confirmado'
                          WHERE rep.begin_date > now() - interval '30 days'"""):
            db.q("INSERT INTO msp_sender (client_id, sender) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                 (r["client_id"], r["sender"]))
            known[(r["client_id"], r["sender"])] = None
            clientes_con_historia.add(r["client_id"])
    recientes = {r["d"] for r in db.q("""SELECT lower(domain) AS d FROM dmarc_aggregate_report GROUP BY 1
                                            HAVING min(begin_date) > now() - interval '7 days'""")}
    nuevos = 0
    for r in rows:
        key = (r["client_id"], r["sender"])
        if key in known or not r["sender"]:
            continue
        # situación de partida: cliente sin historia o dominio del que llevamos menos de 7 días recibiendo informes
        baseline = r["client_id"] not in clientes_con_historia or r["domain"] in recientes
        db.q("INSERT INTO msp_sender (client_id, sender) VALUES (%s, %s) ON CONFLICT DO NOTHING", key)
        known[key] = None
        if not baseline and r["msgs"] >= min_msgs:
            pct = round(100 * (r["pass"] or 0) / r["msgs"], 1)
            _upsert(_fp("remitente", *key), "remitente", r["client_id"], r["domain"], "aviso",
                    f"Remitente nuevo: «{r['sender']}» ha enviado {r['msgs']} correos como {r['domain']} "
                    f"en los últimos 7 días (pasan DMARC el {pct} %).",
                    "Preguntar al cliente si usa ese servicio. Si lo usa: marcarlo como «Autorizado» en la ficha del "
                    "cliente del panel DMARC y, si no pasa DMARC, configurar en ese servicio su SPF (include) y su DKIM "
                    "con el dominio del cliente. Si nadie lo reconoce: marcarlo «No autorizado»; es un intento de "
                    "suplantación y la protección real es subir la política a quarantine/reject.", False)
            nuevos += 1
    # por dominio: fallos de los remitentes legítimos y suplantación sin bloquear
    agg = {}
    for r in rows:
        a = agg.setdefault((r["client_id"], r["domain"]), {"leg": 0, "leg_fail": 0, "malo": 0, "policy": r["policy"]})
        auth = known.get((r["client_id"], r["sender"]))
        fail = r["msgs"] - (r["pass"] or 0)
        # El nombre del remitente sale del DNS inverso, que el atacante puede falsear: lo que no alinea ni SPF ni
        # DKIM cuenta como posible suplantación aunque venga con la etiqueta de un remitente autorizado.
        a["malo"] += (r["sin_alinear"] or 0) if auth is not False else fail
        if auth is not False:
            a["leg"] += r["msgs"]
            a["leg_fail"] += fail
    vivos = []
    for (cid, dom), a in agg.items():
        if a["leg"] and a["leg_fail"] >= spike_min and 100 * a["leg_fail"] / a["leg"] >= spike_pct:
            vivos.append(_fp("fallos", dom))
            _upsert(vivos[-1], "fallos", cid, dom, "aviso",
                    f"{a['leg_fail']} de {a['leg']} correos de remitentes legítimos o sin clasificar de {dom} "
                    f"fallaron DMARC en los últimos 7 días ({round(100 * a['leg_fail'] / a['leg'], 1)} %).",
                    "Abrir la ficha del cliente en el panel DMARC, ver qué remitente falla y revisar su SPF y DKIM. "
                    "Si el remitente no es del cliente, marcarlo «No autorizado».", False)
        if a["malo"] >= spike_min and (a["policy"] or "none") == "none":
            # «info»: es lo normal en un dominio en p=none; se ve en el panel pero no propone ticket
            vivos.append(_fp("suplantacion", dom))
            _upsert(vivos[-1], "suplantacion", cid, dom, "info",
                    f"{a['malo']} correos sin SPF ni DKIM válidos (o de remitentes no autorizados) se han enviado "
                    f"como {dom} en 7 días y la política p=none deja que lleguen al destinatario.",
                    "Proponer al cliente subir la política DMARC a quarantine (ver el semáforo de la ficha): "
                    "mientras sea p=none, estos correos llegan.", False)
    db.q("""UPDATE msp_alert SET state='resuelto', resolved_at=now()
            WHERE kind IN ('fallos', 'suplantacion') AND state='abierto' AND NOT (fingerprint = ANY(%s))""", (vivos,))
    return f"{nuevos} remitentes nuevos con aviso."


def close_domain(domain, keep_client=None):
    """El dominio deja de vigilarse o cambia de cliente: sus avisos abiertos de otro cliente se cierran."""
    # 'resuelto' (no 'descartado'): si el problema sigue con el cliente nuevo, la próxima comprobación lo reabre
    db.q("""UPDATE msp_alert SET state='resuelto', resolved_at=now()
            WHERE domain=%s AND state='abierto' AND client_id IS DISTINCT FROM %s""", (domain, keep_client))


def resolve_sender_alert(client_id, sender):
    db.q("""UPDATE msp_alert SET state='resuelto', resolved_at=now()
            WHERE kind='remitente' AND fingerprint=%s AND state='abierto'""", (_fp("remitente", client_id, sender),))


# ---------- tickets ----------
def ticket_candidate(a, s):
    # los problemas de DNS tienen que verse en dos comprobaciones seguidas (evita tickets por un fallo puntual)
    return (a["state"] == "abierto" and not a["baseline"] and not a["ticket_id"]
            and (a["kind"] != "dns" or (a.get("seen_count") or 1) >= 2)
            and LV.get(a["level"], 0) >= LV.get(s.get("alert_min_level") or "aviso", 2))


def via_n8n(s):
    return s.get("alert_ticket_via") == "n8n"


def ticket_ready(s):
    if via_n8n(s):  # el flujo de n8n del MSP pone tablero, tipo y estado; el panel solo necesita la URL y la clave
        return (s.get("n8n_alert_url") or "").startswith("https://") and bool(s.get("n8n_alert_token"))
    w_pub, w_priv = bool(s.get("cw_write_public_key")), bool(s.get("cw_write_private_key"))
    if w_pub != w_priv:
        return False  # media pareja de claves de escritura: no se usan las de lectura en silencio
    return all(s.get(k) for k in ("cw_ticket_board_id", "cw_ticket_status_id", "cw_site", "cw_company",
                                  "cw_client_id")) and (w_pub or bool(s.get("cw_public_key")))


def _cw_write(s):
    s2 = dict(s)
    if s.get("cw_write_public_key") and s.get("cw_write_private_key"):
        s2["cw_public_key"], s2["cw_private_key"] = s["cw_write_public_key"], s["cw_write_private_key"]
    return CW.from_settings(s2)


def _marca(alert_id):
    return f"DMARC-AVISO-{int(alert_id)}"  # sin corchetes ni comodines: «contains» de ConnectWise es un LIKE


def create_ticket(alert_id, username):
    s = db.get_settings()
    a = db.q1("""SELECT a.*, c.cw_company_id, c.name FROM msp_alert a JOIN msp_client c ON c.id=a.client_id
                 WHERE a.id=%s""", (alert_id,))
    if not a:
        raise CWError("El aviso no existe.")
    if a["ticket_id"]:
        return a["ticket_id"]
    if not a["cw_company_id"]:
        raise CWError("Este cliente no viene de ConnectWise: no se puede abrir ticket.")
    if not db.q1("SELECT 1 FROM msp_domain WHERE domain=%s AND client_id=%s AND status='confirmado'",
                 (a["domain"], a["client_id"])):
        raise CWError("El dominio ya no está vigilado para este cliente: no se abre ticket.")
    if not ticket_ready(s):
        raise CWError("Faltan datos del ticket en Ajustes > Avisos y tickets.")
    cw = None if via_n8n(s) else _cw_write(s)
    # reserva: un doble clic o el modo automático a la vez no pueden abrir dos tickets
    if not db.q1("""UPDATE msp_alert SET ticket_state='creando', ticket_detail=%s
                    WHERE id=%s AND ticket_id IS NULL AND coalesce(ticket_state, '') <> 'creando' RETURNING id""",
                 (f"por {username}", alert_id)):
        raise CWError("Ya se está abriendo el ticket de este aviso.")
    try:
        if cw is None:
            return _open_n8n(s, a, alert_id, username)
        return _open(cw, s, a, alert_id, username)
    except Exception as e:  # cualquier fallo deja el aviso en «error» (nunca bloqueado en «creando»)
        db.q("UPDATE msp_alert SET ticket_state='error', ticket_detail=%s WHERE id=%s AND ticket_id IS NULL",
             (str(e)[:500], alert_id))
        db.audit(username, "avisos", f"Error al abrir ticket del aviso #{alert_id}: {e}")
        raise CWError(str(e)) if not isinstance(e, CWError) else e


def _open(cw, s, a, alert_id, username):
    marca = _marca(alert_id)
    if a["ticket_state"] == "error":  # el intento anterior pudo crear el ticket aunque no llegara la respuesta
        # si no se puede comprobar, no se arriesga un duplicado: falla y se reintenta más tarde
        cond = (f"summary contains '{marca}' and company/id={int(a['cw_company_id'])}"
                + (f" and board/id={int(s['cw_ticket_board_id'])}" if s.get("cw_ticket_board_id", "").isdigit() else ""))
        prev = [t for t in cw.get("/service/tickets", conditions=cond, fields="id,summary", pageSize=25)
                if (t.get("summary") or "").startswith(marca + " ")]  # marca exacta (la 2 no es la 23)
        if prev:
            db.q("UPDATE msp_alert SET ticket_id=%s, ticket_state='creado' WHERE id=%s", (prev[0]["id"], alert_id))
            db.audit(username, "avisos", f"Aviso #{alert_id}: ya existía el ticket #{prev[0]['id']}")
            return prev[0]["id"]

    def ref(k):
        v = (s.get(k) or "").strip()
        return {"id": int(v)} if v.isdigit() else None

    body = {
        "summary": f"{marca} {a['domain']}: {a['que']}"[:100],
        "board": ref("cw_ticket_board_id"), "company": {"id": a["cw_company_id"]},
        "status": ref("cw_ticket_status_id"), "type": ref("cw_ticket_type_id"),
        "subType": ref("cw_ticket_subtype_id"),
        "priority": ref("cw_ticket_priority_critico" if a["level"] == "critico" else "cw_ticket_priority_aviso"),
        # lo que puede leer el cliente: neutro. El detalle técnico va en el análisis interno.
        "initialDescription": f"Revisión de la configuración de seguridad del correo del dominio {a['domain']}.",
        "initialInternalAnalysis": f"Qué pasa:\n{a['que']}\n\nCómo resolverlo:\n{a['como']}\n\n"
                                   f"Dominio: {a['domain']}. Detectado por el panel DMARC el "
                                   f"{a['first_seen'].strftime('%d-%m-%Y %H:%M')} UTC (aviso #{a['id']}). "
                                   f"Ticket pedido por: {username}.",
    }
    body = {k: v for k, v in body.items() if v is not None}
    t = cw.post("/service/tickets", body)
    db.q("UPDATE msp_alert SET ticket_id=%s, ticket_state='creado', ticket_detail=%s WHERE id=%s",
         (t["id"], f"por {username}", alert_id))
    db.audit(username, "avisos", f"Ticket #{t['id']} abierto en ConnectWise para el aviso #{alert_id} ({a['domain']})")
    return t["id"]


def _n8n_send(s, payload):
    """Envía PROBLEM o RECOVERY al flujo «Alertas → ConnectWise» de n8n. Devuelve su respuesta (action, ticket_id)."""
    try:
        r = requests.post(s["n8n_alert_url"], json=payload, timeout=90, allow_redirects=False,
                          headers={"X-Alert-Token": s["n8n_alert_token"]})
    except requests.RequestException as e:
        raise CWError(f"No se pudo contactar con n8n: {e.__class__.__name__}")
    if r.status_code == 401:
        raise CWError("n8n rechazó la clave del panel (401).")
    try:
        data = r.json()
    except ValueError:
        data = {}
    if r.status_code != 200 or not data.get("ok"):
        # sin el cuerpo de la respuesta: el error se enseña en el panel y no debe reflejar lo que devuelva la URL
        raise CWError(f"n8n respondió {r.status_code}" + (" (ok=false)" if r.status_code == 200 else "") + ".")
    return data


def _payload(a, state):
    return {"state": state, "host": a["domain"], "service": _marca(a["id"]), "output": a["que"],
            "cw_company_id": int(a["cw_company_id"]), "nivel": a["level"], "aviso_id": int(a["id"])}


def _open_n8n(s, a, alert_id, username):
    # si ya hay un ticket abierto con esta marca (reintento tras error), n8n le añade una nota y devuelve el mismo
    p = _payload(a, "PROBLEM")
    p["analisis_interno"] = (f"Qué pasa:\n{a['que']}\n\nCómo resolverlo:\n{a['como']}\n\n"
                             f"Dominio: {a['domain']}. Detectado por el panel DMARC el "
                             f"{a['first_seen'].strftime('%d-%m-%Y %H:%M')} UTC (aviso #{a['id']}). "
                             f"Ticket pedido por: {username}.")
    data = _n8n_send(s, p)
    tid = data.get("ticket_id")
    if not str(tid or "").isdigit():
        raise CWError(f"n8n no devolvió el número de ticket (acción: {data.get('action')}).")
    db.q("UPDATE msp_alert SET ticket_id=%s, ticket_state='creado', ticket_detail=%s WHERE id=%s",
         (int(tid), f"por {username} (vía n8n)", alert_id))
    db.audit(username, "avisos", f"Ticket #{tid} en ConnectWise (vía n8n) para el aviso #{alert_id} ({a['domain']})")
    return int(tid)


def close_resolved():
    """Vía n8n: los avisos resueltos con ticket abierto mandan RECOVERY y n8n cierra el ticket.
    Los descartados no: descartar es una decisión de una persona sobre el aviso, no sobre el ticket."""
    s = db.get_settings()
    if not via_n8n(s) or not ticket_ready(s):
        return ""
    hechos, errores = 0, 0
    for a in db.q("""SELECT a.*, c.cw_company_id FROM msp_alert a JOIN msp_client c ON c.id=a.client_id
                     WHERE a.state='resuelto' AND a.ticket_id IS NOT NULL AND a.ticket_state='creado'
                       AND c.cw_company_id IS NOT NULL ORDER BY a.id"""):
        try:
            data = _n8n_send(s, _payload(a, "RECOVERY"))
            db.q("UPDATE msp_alert SET ticket_state='cerrado' WHERE id=%s AND state='resuelto'", (a["id"],))
            db.audit("sistema", "avisos", f"Aviso #{a['id']} resuelto: ticket #{a['ticket_id']} "
                     + ("cerrado" if data.get("action") == "close" else "ya no estaba abierto"))
            hechos += 1
        except CWError as e:
            errores += 1
            db.audit("sistema", "avisos", f"No se pudo cerrar el ticket del aviso #{a['id']}: {e}")
    return f"Tickets cerrados por resolución: {hechos}" + (f", {errores} con error." if errores else ".") \
        if (hechos or errores) else ""


def auto_tickets():
    s = db.get_settings()
    if s.get("alert_ticket_mode") != "automatico" or not ticket_ready(s):
        return ""
    hechos, errores = 0, 0
    cands = [a for a in db.q("SELECT * FROM msp_alert WHERE state='abierto' AND ticket_id IS NULL AND NOT baseline "
                             "AND coalesce(ticket_state,'') NOT IN ('error', 'creando') ORDER BY id")
             if ticket_candidate(a, s)]
    if len(cands) > MAX_AUTO_POR_VUELTA:
        db.audit("sistema", "avisos", f"{len(cands)} tickets pendientes de golpe (tope {MAX_AUTO_POR_VUELTA}): "
                 "no se abre ninguno automáticamente; revisar la página Avisos.")
        return f"Tickets automáticos frenados: {len(cands)} de golpe (tope {MAX_AUTO_POR_VUELTA}); revisar Avisos."
    for a in cands:
        try:
            create_ticket(a["id"], "sistema")
            hechos += 1
        except CWError:
            errores += 1
    return f"Tickets automáticos: {hechos} abiertos, {errores} con error."


# ---------- semáforo ----------
def readiness(domain, policy, client_id):
    """¿Está el dominio listo para subir de fase? Devuelve (nivel para el color, texto)."""
    policy = (policy or "").lower()
    if policy == "reject":
        return "ok", "Protegido: la política ya es reject."
    rows = db.q(f"""
        SELECT {SENDER_SQL} AS sender, sum(r.message_count) AS msgs,
               sum(r.message_count) FILTER (WHERE r.dmarc_passed) AS pass
        FROM dmarc_aggregate_record r JOIN dmarc_aggregate_report rep ON rep.id=r.report_id
        WHERE lower(rep.domain)=%s AND rep.begin_date > now() - interval '30 days' GROUP BY 1""", (domain,))
    dias = db.q1("""SELECT count(DISTINCT date_trunc('day', begin_date)) AS n FROM dmarc_aggregate_report
                    WHERE lower(domain)=%s AND begin_date > now() - interval '30 days'""", (domain,))["n"]
    total = sum(r["msgs"] for r in rows)
    if total < 100 or dias < 14:
        return "sin-datos", (f"Faltan datos: {total} correos en {dias} días. Hacen falta al menos 14 días con "
                             "informes y 100 correos para decidir.")
    auth = {r["sender"]: r["authorized"] for r in db.q("SELECT sender, authorized FROM msp_sender WHERE client_id=%s",
                                                        (client_id,))}
    sin = [r for r in rows if auth.get(r["sender"]) is None and r["msgs"] >= total * 0.01]
    if sin:
        return "aviso", ("Antes de decidir, clasifica estos remitentes (autorizado o no): "
                         + ", ".join(r["sender"] for r in sin[:5]) + ".")
    malos = [r for r in rows if auth.get(r["sender"]) and r["msgs"] and (r["pass"] or 0) / r["msgs"] < 0.98]
    if malos:
        return "critico", ("No listo: estos remitentes autorizados no pasan DMARC en el 98 % de su correo: "
                           + ", ".join(f"{r['sender']} ({round(100 * (r['pass'] or 0) / r['msgs'], 1)} %)"
                                       for r in malos[:5]) + ". Configurar su SPF y DKIM primero.")
    siguiente = "quarantine" if policy in ("", "none") else "reject"
    return "ok", (f"Listo para subir a p={siguiente}: todos los remitentes autorizados pasan DMARC "
                  f"({total} correos en {dias} días). Cambio con aprobación del cliente.")
