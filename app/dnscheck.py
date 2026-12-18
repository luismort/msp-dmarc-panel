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


SPF_MAX_NAMES = 25    # tope de nombres visitados: un SPF malicioso no puede tenernos consultando sin fin
SPF_MAX_TERMS = 50    # tope de términos leídos por registro


def spf_lookups(domain, _seen=None, _depth=0):
    """Cuenta las consultas DNS del SPF siguiendo include y redirect (RFC 7208 §4.6.4).
    Devuelve (consultas, consultas vacías, nombres que no se pueden resolver)."""
    seen = _seen if _seen is not None else set()
    if domain in seen or _depth > 10 or len(seen) >= SPF_MAX_NAMES:
        return 0, 0, []
    seen.add(domain)
    recs = [r for r in (_txt(domain) or []) if r.lower().startswith("v=spf1")]
    if len(recs) != 1:
        return 0, 0, ([domain] if _depth else [])
    n, voids, errs = 0, 0, []
    for tok in recs[0].split()[1:SPF_MAX_TERMS + 1]:
        t = tok.lstrip("+-~?").lower()
        mech, _, arg = t.partition(":") if ":" in t else t.partition("=")
        mech = mech.split("/")[0]
        arg = arg.split("/")[0] if mech in ("a", "mx") else arg
        if mech in ("include", "redirect"):
            n += 1
            if len(seen) >= SPF_MAX_NAMES:
                continue
            sub_n, sub_v, sub_e = spf_lookups(arg, seen, _depth + 1)
            if sub_n == 0 and sub_e:
                voids += 1
            n, voids, errs = n + sub_n, voids + sub_v, errs + sub_e
        elif mech in ("a", "mx", "ptr", "exists"):
            n += 1
    return n, voids, errs


def dkim_bits(rec):
    """Longitud de la clave pública DKIM en bits (0 = revocada, None = no se puede leer)."""
    import base64
    p = parse_tags(rec).get("p", "").replace(" ", "")
    if not p:
        return 0
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        key = load_der_public_key(base64.b64decode(p + "=" * (-len(p) % 4)))
        return getattr(key, "key_size", None) or 256  # ed25519 no tiene key_size: es segura
    except Exception:
        return None


def mta_sts_policy(domain):
    """(modo, error) de la política MTA-STS publicada por HTTPS.
    Se resuelve el nombre una vez, se exige dirección pública y se conecta a ESA dirección (con SNI y Host del
    nombre), sin proxies ni redirecciones: el panel está en la red interna y no debe poder consultar equipos internos."""
    import ipaddress
    import socket
    import ssl
    host = f"mta-sts.{domain}"
    try:
        ips = [ai[4][0] for ai in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)]
    except OSError:
        return None, "el nombre mta-sts no existe"
    if not ips or not all(ipaddress.ip_address(ip.split("%")[0]).is_global for ip in ips):
        return None, "mta-sts apunta a una dirección no pública"
    import time
    ctx = ssl.create_default_context()
    deadline = time.monotonic() + 15  # tope total (conexión, saludo TLS y lectura), no por cada lectura
    try:
        with socket.create_connection((ips[0], 443), timeout=10) as raw, \
                ctx.wrap_socket(raw, server_hostname=host) as tls:
            tls.settimeout(max(0.1, deadline - time.monotonic()))
            tls.sendall(f"GET /.well-known/mta-sts.txt HTTP/1.0\r\nHost: {host}\r\nUser-Agent: dmarc-msp\r\n"
                        "Connection: close\r\n\r\n".encode())
            data = b""
            while len(data) < 65536:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None, "tiempo agotado"
                tls.settimeout(left)
                chunk = tls.recv(8192)
                if not chunk:
                    break
                data += chunk
    except (OSError, ssl.SSLError) as e:
        return None, e.__class__.__name__
    head, _, body = data.partition(b"\r\n\r\n")
    status = head.split(b" ", 2)[1:2]
    if status != [b"200"]:
        return None, f"responde {(status or [b'?'])[0].decode(errors='replace')}"
    modo = next((l.split(":", 1)[1].strip().lower() for l in body.decode("utf-8", "replace").splitlines()
                 if l.lower().startswith("mode:")), None)
    return modo, (None if modo in ("enforce", "testing", "none") else "sin modo válido")

def check(domain, rua_address="", selectores=None):
    domain = domain.strip().lower().rstrip(".")
    rua_address = (rua_address or "").strip().lower()
    issues = []

    def add(level, que, como, codigo=""):
        issues.append({"nivel": level, "que": que, "como": como, "codigo": codigo or que[:40]})

    data = {"domain": domain, "v": 2}
    recs = _txt(f"_dmarc.{domain}")
    raiz = _txt(domain)
    if recs is None or raiz is None:
        data["incompleto"] = True  # fallo puntual del DNS: esta vuelta no genera ni resuelve avisos
    if recs is None:
        add("aviso", "No se pudo consultar el DNS del dominio (tiempo agotado).", "Se reintentará en la próxima comprobación.")
        recs = []
    dm = [r for r in recs if r.lower().replace(" ", "").startswith("v=dmarc1")]
    mx = _mx(domain)
    spf = [r for r in (raiz or []) if r.lower().startswith("v=spf1")]
    data.update({"dmarc": dm, "mx": mx, "spf": spf})
    sugerido = "v=DMARC1; p=none; rua=mailto:" + (rua_address or "<dirección de informes>")

    if not dm:
        add("critico", "No tiene registro DMARC: cualquiera puede suplantar este dominio y no recibimos informes.",
            f"Crear en la zona DNS del cliente un registro TXT con nombre _dmarc.{domain} y valor: {sugerido}", "dmarc_falta")
    elif len(dm) > 1:
        add("critico", "Tiene varios registros DMARC; los servidores de correo los ignoran todos.",
            f"Dejar un único registro TXT en _dmarc.{domain}.", "dmarc_varios")
    else:
        t = parse_tags(dm[0])
        data["dmarc_tags"] = t
        p = t.get("p", "").lower()
        if p == "none":
            add("aviso", "Política p=none: solo se observa; no protege contra la suplantación.",
                "Cuando los informes muestren que todos los envíos legítimos pasan DMARC, subir a p=quarantine y "
                "después a p=reject (cambio con aprobación).", "dmarc_none")
        elif p == "quarantine":
            add("info", "Política p=quarantine: el correo falso va a la carpeta de spam.",
                "Siguiente paso: p=reject cuando no haya fallos legítimos durante 30 días.", "dmarc_quarantine")
        elif p != "reject":
            add("critico", f"La política no es válida (p={p or 'vacío'}).",
                "Corregir el registro: p debe ser none, quarantine o reject.", "dmarc_invalida")
        if t.get("pct") and t.get("pct") != "100":
            add("aviso", f"pct={t['pct']}: la política solo se aplica a una parte del correo "
                         "(pct desaparece en la nueva norma DMARCbis).", "Quitar pct= en el próximo cambio de fase.", "dmarc_pct")
        rua = [u.strip().lower().removeprefix("mailto:").split("!")[0] for u in t.get("rua", "").split(",") if u.strip()]
        data["rua"] = rua
        if rua_address and rua_address not in rua:
            add("aviso", "Los informes DMARC de este dominio no llegan a la plataforma.",
                f"Añadir mailto:{rua_address} a la etiqueta rua= del registro _dmarc.{domain} "
                "(se puede mantener la dirección actual, separadas por coma).", "rua_falta")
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
                        f"*._report._dmarc.{rdom} y valor v=DMARC1 (un solo registro sirve para todos los clientes).",
                        "autorizacion_externa")
        elif not rua:
            add("aviso", "El registro DMARC no pide informes (no tiene rua=).", "Añadir rua=mailto:<dirección de informes>.",
                "rua_vacio")
        if t.get("ruf"):
            add("info", "Pide informes forenses (ruf=): casi nadie los envía y pueden contener datos personales.",
                "Quitar la etiqueta ruf= del registro.", "ruf")

    if len(spf) > 1:
        add("critico", "Tiene varios registros SPF, así que SPF falla siempre.",
            "Unificar en un único TXT v=spf1 con todos los servicios que envían correo.", "spf_varios")
    elif not spf:
        if mx:
            add("aviso", "No tiene registro SPF.",
                f"Crear un TXT en {domain} con v=spf1, los servicios que envían su correo "
                "(p. ej. include:spf.protection.outlook.com para Microsoft 365) y terminado en -all o ~all.", "spf_falta")
        else:
            add("info", "No recibe correo (sin MX) ni tiene SPF.",
                "Si el dominio no envía correo: publicar TXT v=spf1 -all y DMARC p=reject (protección total sin riesgo).",
                "sin_correo")
    else:
        toks = spf[0].lower().split()
        if "+all" in toks or "all" in toks:
            add("critico", "SPF con +all: autoriza a todo Internet a enviar en su nombre.", "Cambiar +all por -all o ~all.", "spf_mas_all")
        elif "?all" in toks:
            add("aviso", "SPF con ?all (neutral): no protege.", "Cambiar ?all por ~all o -all.", "spf_neutral")
        n, voids, errs = spf_lookups(domain)
        data["spf_consultas"] = n
        if n > 10:
            add("critico", f"El SPF necesita {n} consultas DNS contando los include anidados (el máximo es 10): "
                           "SPF da error (permerror) y el correo legítimo puede fallar DMARC.",
                "Quitar los include de servicios que ya no se usan o aplanar el SPF (sustituir include por las IP "
                "del servicio, revisándolo cada mes).", "spf_10")
        elif n >= 9:
            add("aviso", f"El SPF usa {n} de las 10 consultas DNS permitidas: añadir un servicio más lo romperá.",
                "Antes de añadir otro include, quitar los que no se usan o aplanar el SPF.", "spf_casi_10")
        if voids > 2:
            add("aviso", f"El SPF tiene {voids} consultas que no devuelven nada (el máximo es 2).",
                "Quitar los include, a o mx que apuntan a nombres que ya no existen.", "spf_vacias")
        for e in errs[:3]:
            add("aviso", f"El SPF incluye algo que no se puede resolver: {e}.",
                "Revisar ese include: si el servicio ya no se usa, quitarlo.", "spf_roto:" + e[:30])
    if mx or spf:
        sels = list(dict.fromkeys(list(selectores or []) + COMMON_DKIM))
        found, claves = [], {}
        for sel in sels:
            recs_k = [r for r in (_txt(f"{sel}._domainkey.{domain}") or []) if "p=" in r]
            if recs_k:
                found.append(sel)
                bits = dkim_bits(recs_k[0])
                claves[sel] = bits
                if bits == 0:
                    add("info", f"El selector DKIM «{sel}» está revocado (clave vacía).",
                        "Si ese servicio ya no envía correo, no hace falta hacer nada; si envía, publicar su clave.",
                        "dkim_revocado:" + sel)
                elif bits and bits < 1024:
                    add("critico", f"La clave DKIM del selector «{sel}» es de {bits} bits: se puede romper.",
                        "Generar una clave nueva de 2048 bits en el servicio que firma y publicarla.", "dkim_debil:" + sel)
                elif bits and bits < 2048:
                    add("info", f"La clave DKIM del selector «{sel}» es de {bits} bits; lo recomendado hoy es 2048.",
                        "En la próxima rotación de claves, generarla de 2048 bits (en Microsoft 365: "
                        "Defender > Políticas > DKIM > Rotar claves).", "dkim_1024:" + sel)
        data["dkim_selectores"] = found
        data["dkim_bits"] = claves
        faltan = [sel for sel in (selectores or []) if sel not in found]
        for sel in faltan[:3]:
            add("aviso", f"Los informes muestran correo firmado con el selector DKIM «{sel}», pero no está publicado.",
                f"Publicar el registro {sel}._domainkey.{domain} que indique el servicio que firma, "
                "o desactivar DKIM con ese selector.", "dkim_no_publicado:" + sel)
        if not found:
            add("info", "No se ha encontrado DKIM en los selectores habituales (Microsoft 365, Google…).",
                "Comprobar en el proveedor de correo que DKIM está activado y publicados sus registros "
                "(en Microsoft 365: portal de Defender > Políticas > DKIM).", "dkim_falta")
    elif dm and parse_tags(dm[0]).get("p", "").lower() != "reject":
        add("info", "El dominio no envía correo y su política no es reject.",
            "Subir directamente a p=reject: no hay correo legítimo que pueda bloquearse.", "sin_correo_reject")

    if mx:
        sts = [r for r in (_txt(f"_mta-sts.{domain}") or []) if r.lower().replace(" ", "").startswith("v=stsv1")]
        rpt = [r for r in (_txt(f"_smtp._tls.{domain}") or []) if r.lower().replace(" ", "").startswith("v=tlsrptv1")]
        data["mta_sts"] = sts
        data["tls_rpt"] = rpt
        if sts:
            modo, err = mta_sts_policy(domain)
            data["mta_sts_modo"] = modo
            if err:
                add("aviso", f"Tiene MTA-STS anunciado, pero la política no se puede leer ({err}).",
                    f"Comprobar que https://mta-sts.{domain}/.well-known/mta-sts.txt responde con un certificado "
                    "válido; si no, quitar el registro _mta-sts.", "mta_sts_rota")
            elif modo == "testing":
                add("info", "MTA-STS en modo testing: se vigila pero no obliga a cifrar.",
                    "Cuando los informes TLS no muestren fallos, pasar la política a mode: enforce.", "mta_sts_testing")
        else:
            add("info", "No tiene MTA-STS: el correo que recibe puede viajar sin cifrar si alguien lo fuerza.",
                "Opcional pero recomendado: publicar la política MTA-STS (mode: testing) y el registro _mta-sts.",
                "mta_sts_falta")
        if not rpt:
            add("info", "No pide informes TLS (TLS-RPT): no sabremos si falla la entrega cifrada.",
                f"Crear un TXT en _smtp._tls.{domain} con v=TLSRPTv1; rua=mailto:<dirección de informes>.",
                "tls_rpt_falta")

    level = max((i["nivel"] for i in issues), key=lambda x: LEVELS[x], default="ok")
    top = next((i["que"] for i in sorted(issues, key=lambda i: -LEVELS[i["nivel"]])), "Correcto")
    data["issues"] = issues
    return level, top, data
