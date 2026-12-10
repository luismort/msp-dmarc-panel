"""Comprobación DNS del correo de un dominio (DMARC, SPF, MX, DKIM en selectores habituales).
Cada problema lleva qué pasa y cómo arreglarlo, redactado para un técnico de primer nivel."""
import dns.exception
import dns.resolver

RES = dns.resolver.Resolver()
RES.lifetime = 8.0
COMMON_DKIM = ["selector1", "selector2", "google", "default", "k1", "k2", "s1", "s2", "dkim", "mail", "smtp"]
LEVELS = {"ok": 0, "info": 1, "aviso": 2, "critico": 3}


def _txt(name):
    try:
        ans = RES.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.DNSException:
        return None
    return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]


def _mx(domain):
    try:
        return sorted(str(r.exchange).rstrip(".").lower() for r in RES.resolve(domain, "MX"))
    except dns.exception.DNSException:
        return []


def parse_tags(rec):
    tags = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def check(domain, rua_address=""):
    domain = domain.strip().lower().rstrip(".")
    rua_address = (rua_address or "").strip().lower()
    issues = []

    def add(level, que, como):
        issues.append({"nivel": level, "que": que, "como": como})

    data = {"domain": domain}
    recs = _txt(f"_dmarc.{domain}")
    if recs is None:
        add("aviso", "No se pudo consultar el DNS del dominio (tiempo agotado).", "Se reintentará en la próxima comprobación.")
        recs = []
    dm = [r for r in recs if r.lower().replace(" ", "").startswith("v=dmarc1")]
    mx = _mx(domain)
    spf = [r for r in (_txt(domain) or []) if r.lower().startswith("v=spf1")]
    data.update({"dmarc": dm, "mx": mx, "spf": spf})
    sugerido = "v=DMARC1; p=none; rua=mailto:" + (rua_address or "<dirección de informes>")

    if not dm:
        add("critico", "No tiene registro DMARC: cualquiera puede suplantar este dominio y no recibimos informes.",
            f"Crear en la zona DNS del cliente un registro TXT con nombre _dmarc.{domain} y valor: {sugerido}")
    elif len(dm) > 1:
        add("critico", "Tiene varios registros DMARC; los servidores de correo los ignoran todos.",
            f"Dejar un único registro TXT en _dmarc.{domain}.")
    else:
        t = parse_tags(dm[0])
        data["dmarc_tags"] = t
        p = t.get("p", "").lower()
        if p == "none":
            add("aviso", "Política p=none: solo se observa; no protege contra la suplantación.",
                "Cuando los informes muestren que todos los envíos legítimos pasan DMARC, subir a p=quarantine y "
                "después a p=reject (cambio con aprobación).")
        elif p == "quarantine":
            add("info", "Política p=quarantine: el correo falso va a la carpeta de spam.",
                "Siguiente paso: p=reject cuando no haya fallos legítimos durante 30 días.")
        elif p != "reject":
            add("critico", f"La política no es válida (p={p or 'vacío'}).",
                "Corregir el registro: p debe ser none, quarantine o reject.")
        if t.get("pct") and t.get("pct") != "100":
            add("aviso", f"pct={t['pct']}: la política solo se aplica a una parte del correo "
                         "(pct desaparece en la nueva norma DMARCbis).", "Quitar pct= en el próximo cambio de fase.")
        rua = [u.strip().lower().removeprefix("mailto:").split("!")[0] for u in t.get("rua", "").split(",") if u.strip()]
        data["rua"] = rua
        if rua_address and rua_address not in rua:
            add("aviso", "Los informes DMARC de este dominio no llegan a la plataforma.",
                f"Añadir mailto:{rua_address} a la etiqueta rua= del registro _dmarc.{domain} "
                "(se puede mantener la dirección actual, separadas por coma).")
        elif rua_address:
            rdom = rua_address.split("@")[1]
            if not (domain == rdom or domain.endswith("." + rdom)):
                ext = _txt(f"{domain}._report._dmarc.{rdom}") or []
                ok_ext = any(r.lower().replace(" ", "").startswith("v=dmarc1") for r in ext)
                data["autorizacion_externa"] = ok_ext
                if not ok_ext:
                    add("critico", f"Falta la autorización para recibir sus informes en {rdom}: muchos proveedores "
                                   "(Microsoft, Yahoo…) no los enviarán.",
                        f"En la zona DNS de {rdom} (la del MSP, no la del cliente) crear un TXT con nombre "
                        f"*._report._dmarc.{rdom} y valor v=DMARC1 (un solo registro sirve para todos los clientes).")
        elif not rua:
            add("aviso", "El registro DMARC no pide informes (no tiene rua=).", "Añadir rua=mailto:<dirección de informes>.")
        if t.get("ruf"):
            add("info", "Pide informes forenses (ruf=): casi nadie los envía y pueden contener datos personales.",
                "Quitar la etiqueta ruf= del registro.")

    if len(spf) > 1:
        add("critico", "Tiene varios registros SPF, así que SPF falla siempre.",
            "Unificar en un único TXT v=spf1 con todos los servicios que envían correo.")
    elif not spf:
        if mx:
            add("aviso", "No tiene registro SPF.",
                f"Crear un TXT en {domain} con v=spf1, los servicios que envían su correo "
                "(p. ej. include:spf.protection.outlook.com para Microsoft 365) y terminado en -all o ~all.")
        else:
            add("info", "No recibe correo (sin MX) ni tiene SPF.",
                "Si el dominio no envía correo: publicar TXT v=spf1 -all y DMARC p=reject (protección total sin riesgo).")
    else:
        toks = spf[0].lower().split()
        if "+all" in toks or "all" in toks:
            add("critico", "SPF con +all: autoriza a todo Internet a enviar en su nombre.", "Cambiar +all por -all o ~all.")
        elif "?all" in toks:
            add("aviso", "SPF con ?all (neutral): no protege.", "Cambiar ?all por ~all o -all.")
        lookups = sum(1 for tok in toks if tok.lstrip("+-~?").split(":")[0].split("=")[0]
                      in ("include", "a", "mx", "ptr", "exists", "redirect"))
        if lookups > 10:
            add("critico", f"SPF con al menos {lookups} consultas DNS (el máximo es 10): SPF da error.",
                "Quitar servicios que ya no se usan o aplanar el SPF.")

    if mx or spf:
        found = [sel for sel in COMMON_DKIM if any("p=" in r for r in (_txt(f"{sel}._domainkey.{domain}") or []))]
        data["dkim_selectores"] = found
        if not found:
            add("info", "No se ha encontrado DKIM en los selectores habituales (Microsoft 365, Google…).",
                "Comprobar en el proveedor de correo que DKIM está activado y publicados sus registros "
                "(en Microsoft 365: portal de Defender > Políticas > DKIM).")
    elif dm and parse_tags(dm[0]).get("p", "").lower() != "reject":
        add("info", "El dominio no envía correo y su política no es reject.",
            "Subir directamente a p=reject: no hay correo legítimo que pueda bloquearse.")

    level = max((i["nivel"] for i in issues), key=lambda x: LEVELS[x], default="ok")
    top = next((i["que"] for i in sorted(issues, key=lambda i: -LEVELS[i["nivel"]])), "Correcto")
    data["issues"] = issues
    return level, top, data
