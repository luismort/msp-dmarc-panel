"""Informe mensual en PDF por cliente: qué correo sale en nombre de sus dominios, cuánto está autenticado,
quién lo envía, qué ha pasado en el mes y qué es lo siguiente. Pensado para entregarlo al cliente:
no lleva IPs, claves, tickets ni notas internas."""
import calendar
import pathlib
from datetime import date, datetime, timezone

from fpdf import FPDF

from . import alerts, db

MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre",
         "octubre", "noviembre", "diciembre"]
FONTS = pathlib.Path(__file__).parent / "fonts"
AZUL, AZUL_CLARO, GRIS, VERDE, AMBAR, ROJO = (50, 71, 107), (91, 147, 211), (110, 118, 130), (40, 140, 70), (200, 140, 0), (190, 40, 40)
ESTADO_DNS = {"ok": ("Correcto", VERDE), "info": ("Mejorable", AZUL_CLARO), "aviso": ("Revisar", AMBAR),
              "critico": ("Urgente", ROJO), None: ("Sin comprobar", GRIS)}
def siguiente_paso(sem, politica):
    """Texto para el cliente a partir del semáforo interno (sin nombres de herramientas ni tareas internas)."""
    if not sem:
        return ""
    nivel = sem[0]
    if nivel == "ok":
        if politica == "reject":
            return "Protección completa: los correos que suplanten este dominio se rechazan."
        siguiente = "quarantine (cuarentena)" if politica in ("", "none") else "reject (rechazo)"
        return f"Listo para subir la protección a p={siguiente}. Se lo propondremos para su aprobación."
    if nivel == "critico":
        return ("Algunos servicios autorizados todavía no se autentican bien. Los configuramos antes de subir "
                "la protección para no bloquear correo legítimo.")
    if nivel == "aviso":
        return ("Estamos identificando con ustedes qué servicios envían correo en su nombre antes de proponer "
                "el siguiente paso.")
    return "Seguimos recogiendo datos: hacen falta al menos 14 días de informes y 100 correos para decidir."
POLITICA = {"none": "solo observación (p=none)", "quarantine": "cuarentena (p=quarantine)",
            "reject": "rechazo (p=reject)", "": "sin registro DMARC"}


def month_range(mes):
    """'2026-11' -> (date(2026,11,1), date(2026,12,1)). Por defecto, el mes anterior al actual."""
    if mes:
        y, m = (int(x) for x in mes.split("-", 1))
        if not (2000 <= y <= 2100 and 1 <= m <= 12):
            raise ValueError("mes fuera de rango")
    else:
        hoy = date.today()
        y, m = (hoy.year - 1, 12) if hoy.month == 1 else (hoy.year, hoy.month - 1)
    ini = date(y, m, 1)
    fin = date(y + 1, 1, 1) if m == 12 else date(y, m + 1, 1)
    return ini, fin


def _pct(a, b):
    return f"{100 * (a or 0) / b:.1f} %".replace(".", ",") if b else "—"


def _n(x):
    return f"{int(x or 0):,}".replace(",", ".")


def gather(cid, mes=None):
    ini, fin = month_range(mes)
    c = db.q1("SELECT * FROM msp_client WHERE id=%s", (cid,))
    if not c:
        return None
    doms = db.q("""SELECT d.domain, dd.level, dd.data FROM msp_domain d LEFT JOIN msp_domain_dns dd ON dd.domain=d.domain
                   WHERE d.client_id=%s AND d.status='confirmado' ORDER BY d.domain""", (cid,))
    vol = {r["dominio"]: r for r in db.q("""
        SELECT lower(rep.domain) AS dominio, sum(r.message_count) AS total,
               sum(r.message_count) FILTER (WHERE r.dmarc_passed) AS pasan,
               count(DISTINCT rep.org_name) AS informantes
        FROM dmarc_aggregate_record r JOIN dmarc_aggregate_report rep ON rep.id=r.report_id
        JOIN msp_domain d ON d.domain=lower(rep.domain) AND d.status='confirmado' AND d.client_id=%s
        WHERE rep.begin_date >= %s AND rep.begin_date < %s GROUP BY 1""", (cid, ini, fin))}
    remitentes = db.q(f"""
        SELECT {alerts.SENDER_SQL} AS fuente, sum(r.message_count) AS total,
               sum(r.message_count) FILTER (WHERE r.dmarc_passed) AS pasan, s.authorized
        FROM dmarc_aggregate_record r JOIN dmarc_aggregate_report rep ON rep.id=r.report_id
        JOIN msp_domain d ON d.domain=lower(rep.domain) AND d.status='confirmado' AND d.client_id=%s
        LEFT JOIN msp_sender s ON s.client_id=d.client_id AND s.sender={alerts.SENDER_SQL}
        WHERE rep.begin_date >= %s AND rep.begin_date < %s
        GROUP BY 1, s.authorized ORDER BY 2 DESC""", (cid, ini, fin))
    avisos = db.q("""SELECT domain, level, que, state, first_seen, resolved_at FROM msp_alert
                     WHERE client_id=%s AND baseline=false AND first_seen < %s
                       AND (state='abierto' OR resolved_at >= %s) ORDER BY level='critico' DESC, first_seen""",
                  (cid, fin, ini))
    filas = []
    for d in doms:
        pol = ((d["data"] or {}).get("dmarc_tags") or {}).get("p", "").lower()
        v = vol.get(d["domain"]) or {}
        try:
            sem = alerts.readiness(d["domain"], pol, cid)
        except Exception:  # noqa: BLE001 - el informe no debe romperse por el semáforo
            sem = None
        filas.append({"dominio": d["domain"], "politica": pol, "nivel": d["level"], "total": v.get("total") or 0,
                      "pasan": v.get("pasan") or 0, "semaforo": sem,
                      "pendientes": [i["que"] for i in ((d["data"] or {}).get("issues") or [])
                                     if i.get("nivel") in ("critico", "aviso")]})
    return {"cliente": c, "ini": ini, "fin": fin, "filas": filas, "remitentes": remitentes, "avisos": avisos,
            "msp": db.get_settings().get("msp_name") or "", "generado": datetime.now(timezone.utc)}


class _PDF(FPDF):
    fam = "Helvetica"
    pie = ""

    def footer(self):
        self.set_y(-14)
        self.set_font(self.fam, "", 8)
        self.set_text_color(*GRIS)
        self.cell(0, 6, self.pie, align="L")
        self.cell(0, 6, f"Página {self.page_no()} de {{nb}}", align="R")


def _safe(t, unicode_ok):
    t = str(t if t is not None else "")
    if unicode_ok:
        return t
    return t.replace("—", "-").replace("–", "-").replace("·", "-").replace("«", '"').replace("»", '"') \
            .encode("latin-1", "replace").decode("latin-1")


def build_pdf(data):
    pdf = _PDF(format="A4")
    unicode_ok = (FONTS / "Montserrat-Regular.ttf").exists()
    if unicode_ok:
        pdf.add_font("Montserrat", "", str(FONTS / "Montserrat-Regular.ttf"))
        pdf.add_font("Montserrat", "B", str(FONTS / "Montserrat-SemiBold.ttf"))
        pdf.fam = "Montserrat"
    S = lambda t: _safe(t, unicode_ok)  # noqa: E731
    c, ini = data["cliente"], data["ini"]
    mes_txt = f"{MESES[ini.month - 1]} de {ini.year}"
    pdf.pie = S(f"{data['msp']} · Informe de seguridad del correo · {c['name']} · {mes_txt}")
    pdf.set_auto_page_break(True, margin=20)
    pdf.set_margins(18, 18, 18)
    pdf.add_page()
    W = pdf.epw

    def h2(t):
        pdf.ln(4)
        pdf.set_font(pdf.fam, "B", 12.5)
        pdf.set_text_color(*AZUL)
        pdf.cell(0, 8, S(t), new_x="LMARGIN", new_y="NEXT")
        pdf.set_draw_color(*AZUL_CLARO)
        pdf.set_line_width(0.5)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + W, pdf.get_y())
        pdf.ln(2.5)

    def p(t, size=9.5, color=(30, 30, 30), bold=False):
        pdf.set_font(pdf.fam, "B" if bold else "", size)
        pdf.set_text_color(*color)
        pdf.multi_cell(0, 5, S(t), new_x="LMARGIN", new_y="NEXT", align="L")

    def tabla(cab, filas, anchos, colores=None):
        pdf.set_font(pdf.fam, "B", 8.5)
        pdf.set_fill_color(*AZUL)
        pdf.set_text_color(255, 255, 255)
        for t, w in zip(cab, anchos):
            pdf.cell(W * w, 7, S(t), fill=True)
        pdf.ln()
        pdf.set_font(pdf.fam, "", 8.5)
        for i, fila in enumerate(filas):
            if pdf.get_y() > pdf.h - 30:
                pdf.add_page()
            pdf.set_fill_color(*((241, 245, 250) if i % 2 == 0 else (255, 255, 255)))
            for j, (t, w) in enumerate(zip(fila, anchos)):
                col = (colores or {}).get((i, j))
                pdf.set_text_color(*(col or (30, 30, 30)))
                txt = S(t)
                while txt and pdf.get_string_width(txt) > W * w - 2:
                    txt = txt[:-2] + "…" if unicode_ok else txt[:-2]
                pdf.cell(W * w, 6.5, txt, fill=True)
            pdf.ln()

    # Cabecera
    pdf.set_fill_color(*AZUL)
    pdf.rect(0, 0, pdf.w, 34, style="F")
    pdf.set_xy(18, 9)
    pdf.set_text_color(195, 216, 241)
    pdf.set_font(pdf.fam, "B", 9)
    pdf.cell(0, 5, S(f"INFORME MENSUAL DE SEGURIDAD DEL CORREO · {mes_txt.upper()}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(18)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font(pdf.fam, "B", 18)
    pdf.cell(0, 11, S(c["name"]), new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(18)
    pdf.set_font(pdf.fam, "", 8.5)
    pdf.cell(0, 5, S(f"Preparado por {data['msp']}" if data["msp"] else ""), new_x="LMARGIN", new_y="NEXT")
    pdf.set_y(42)

    filas = data["filas"]
    total = sum(f["total"] for f in filas)
    pasan = sum(f["pasan"] for f in filas)
    no_aut = sum((r["total"] or 0) - (r["pasan"] or 0) for r in data["remitentes"] if r["authorized"] is False)
    protegidos = sum(1 for f in filas if f["politica"] == "reject")

    # Resumen en cifras
    cajas = [(_n(total), "correos enviados en nombre de sus dominios"),
             (_pct(pasan, total), "autenticados correctamente (DMARC)"),
             (f"{protegidos} de {len(filas)}", "dominios con protección completa (p=reject)"),
             (_n(no_aut), "correos de remitentes no autorizados")]
    ancho = (W - 3 * 4) / 4
    y0 = pdf.get_y()
    for k, (cifra, txt) in enumerate(cajas):
        x = pdf.l_margin + k * (ancho + 4)
        pdf.set_fill_color(241, 245, 250)
        pdf.rect(x, y0, ancho, 24, style="F")
        pdf.set_xy(x + 3, y0 + 3)
        pdf.set_font(pdf.fam, "B", 14)
        pdf.set_text_color(*AZUL)
        pdf.cell(ancho - 6, 8, S(cifra))
        pdf.set_xy(x + 3, y0 + 12)
        pdf.set_font(pdf.fam, "", 7.5)
        pdf.set_text_color(*GRIS)
        pdf.multi_cell(ancho - 6, 3.8, S(txt), align="L")
    pdf.set_y(y0 + 28)
    if total == 0:
        p("Este mes no se han recibido informes de los proveedores de correo para estos dominios. "
          "Suele significar que el registro DMARC todavía no envía los informes a nuestro buzón.", color=GRIS)

    # Qué es esto
    h2("Qué mide este informe")
    p("Los grandes proveedores de correo (Microsoft, Google, Yahoo y otros) nos envían cada día un resumen de los "
      "correos que han recibido con el nombre de sus dominios en el remitente, y de si esos correos demostraban ser "
      "legítimos (DMARC, apoyado en SPF y DKIM). Con eso vemos quién envía correo en su nombre, si está bien "
      "configurado y si alguien intenta suplantarles.", color=(60, 60, 60))

    # Dominios
    h2("Sus dominios")
    cab = ["Dominio", "Política DMARC", "Correos", "Autenticados", "Configuración"]
    anch = [0.28, 0.27, 0.13, 0.14, 0.18]
    rows, col = [], {}
    for i, f in enumerate(filas):
        est, color = ESTADO_DNS.get(f["nivel"], ESTADO_DNS[None])
        rows.append([f["dominio"], POLITICA.get(f["politica"], f"p={f['politica']}"), _n(f["total"]),
                     _pct(f["pasan"], f["total"]), est])
        col[(i, 4)] = color
    if rows:
        tabla(cab, rows, anch, col)
    else:
        p("No hay dominios vigilados para este cliente.", color=GRIS)

    # Remitentes
    h2("Quién envía correo en su nombre")
    rem = data["remitentes"][:12]
    if rem:
        rows, col = [], {}
        for i, r in enumerate(rem):
            aut = {True: "Autorizado", False: "No autorizado", None: "En revisión"}[r["authorized"]]
            rows.append([r["fuente"], _n(r["total"]), _pct(r["pasan"], r["total"]), aut])
            col[(i, 3)] = {True: VERDE, False: ROJO, None: AMBAR}[r["authorized"]]
        tabla(["Servicio o servidor", "Correos", "Autenticados", "Estado"], rows, [0.46, 0.16, 0.18, 0.20], col)
        if len(data["remitentes"]) > 12:
            p(f"Y {len(data['remitentes']) - 12} remitentes más con menos volumen.", size=8, color=GRIS)
        if no_aut:
            p(f"Hemos visto {_n(no_aut)} correos de remitentes no autorizados que no superan la comprobación. "
              "Mientras la política no sea p=reject, algunos proveedores pueden entregarlos.", size=8.5, color=ROJO)
    else:
        p("Sin datos de remitentes este mes.", color=GRIS)

    # Incidencias del mes
    h2("Qué ha pasado este mes")
    avisos = data["avisos"]
    if avisos:
        for a in avisos[:15]:
            estado = "resuelto" if a["state"] == "resuelto" else ("descartado" if a["state"] == "descartado" else "en curso")
            p(f"• {a['domain'] or ''}: {a['que']} ({estado})", size=8.5)
    else:
        p("Ninguna incidencia nueva: la configuración se ha mantenido estable.", color=(60, 60, 60))

    # Próximos pasos
    h2("Próximos pasos")
    hay = False
    for f in filas:
        lineas = []
        if f["semaforo"]:
            lineas.append(siguiente_paso(f["semaforo"], f["politica"]))
        lineas += [f"Pendiente: {x}" for x in f["pendientes"][:4]]
        if lineas:
            hay = True
            p(f["dominio"], size=9.5, bold=True, color=AZUL)
            for ln in lineas:
                p(f"• {ln}", size=8.5)
            pdf.ln(1)
    if not hay:
        p("Nada pendiente.", color=(60, 60, 60))
    pdf.ln(3)
    p(f"Datos de los informes recibidos entre el 1 de {mes_txt} y el {calendar.monthrange(ini.year, ini.month)[1]} "
      f"de {mes_txt}. Cualquier cambio en sus registros DNS se hace siempre con su aprobación.", size=7.5, color=GRIS)
    return bytes(pdf.output())


def render(cid, mes=None):
    data = gather(cid, mes)
    if data is None:
        return None, None
    nombre = f"informe-correo-{data['ini']:%Y-%m}-{''.join(ch for ch in data['cliente']['name'] if ch.isalnum())[:40]}.pdf"
    return build_pdf(data), nombre
