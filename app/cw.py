"""Cliente mínimo de ConnectWise PSA (Manage) REST: prueba, tipos de acuerdo, empresas gestionadas y dominios de contactos."""
import base64
import collections
import re

import requests

FREEMAIL = {
    "gmail.com", "googlemail.com", "hotmail.com", "hotmail.es", "outlook.com", "outlook.es", "live.com", "live.es",
    "msn.com", "yahoo.com", "yahoo.es", "icloud.com", "me.com", "protonmail.com", "proton.me", "gmx.com", "gmx.es",
    "aol.com", "telefonica.net", "movistar.es", "orange.es", "vodafone.es", "terra.es", "ya.com", "wanadoo.es",
    "mail.com", "zoho.com", "yandex.com",
}


class CWError(Exception):
    pass


def _site(site):
    return re.sub(r"^https?://", "", (site or "").strip()).split("/")[0]


def discover_codebase(site, company):
    """ConnectWise publica la versión de código de cada empresa; si falla se usa la habitual."""
    try:
        r = requests.get(f"https://{_site(site)}/login/companyinfo/{company}", timeout=15)
        if r.ok:
            cb = (r.json() or {}).get("Codebase")
            if cb:
                return cb.strip("/")
    except (requests.RequestException, ValueError):
        pass
    return "v4_6_release"


def domain_from_website(w):
    w = (w or "").strip().lower()
    if not w:
        return ""
    w = re.sub(r"^[a-z]+://", "", w).split("/")[0].split(":")[0]
    if w.startswith("www."):
        w = w[4:]
    return w if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", w) else ""


class CW:
    def __init__(self, site, company, public_key, private_key, client_id, codebase=""):
        if not all([site, company, public_key, private_key, client_id]):
            raise CWError("Faltan datos de ConnectWise: sitio, empresa, clave pública, clave privada y clientId.")
        self.company = company.strip().rstrip("+")
        cb = (codebase or discover_codebase(site, self.company)).strip("/")
        self.base = f"https://{_site(site)}/{cb}/apis/3.0"
        tok = base64.b64encode(f"{self.company}+{public_key.strip()}:{private_key.strip()}".encode()).decode()
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Basic {tok}", "clientId": client_id.strip(),
                               "Accept": "application/json"})

    @classmethod
    def from_settings(cls, s):
        return cls(s["cw_site"], s["cw_company"], s["cw_public_key"], s["cw_private_key"], s["cw_client_id"],
                   s.get("cw_codebase", ""))

    def get(self, path, **params):
        try:
            r = self.s.get(self.base + path, params=params, timeout=40)
        except requests.RequestException as e:
            raise CWError(f"No se puede conectar con ConnectWise ({e.__class__.__name__}).") from e
        if r.status_code >= 400:
            msg = r.text[:200]
            try:
                msg = r.json().get("message", msg)
            except ValueError:
                pass
            raise CWError(f"ConnectWise respondió {r.status_code}: {msg}")
        return r.json()

    def post(self, path, body):
        try:
            r = self.s.post(self.base + path, json=body, timeout=40)
        except requests.RequestException as e:
            raise CWError(f"No se puede conectar con ConnectWise ({e.__class__.__name__}).") from e
        if r.status_code >= 400:
            msg = r.text[:300]
            try:
                j = r.json()
                msg = j.get("message", msg) + "".join(f" {x.get('field', '')}: {x.get('message', '')}"
                                                      for x in (j.get("errors") or []))
            except ValueError:
                pass
            raise CWError(f"ConnectWise respondió {r.status_code}: {msg}")
        return r.json()

    def get_all(self, path, **params):
        out, page = [], 1
        while True:
            chunk = self.get(path, page=page, pageSize=1000, **params)
            out += chunk
            if len(chunk) < 1000:
                return out
            page += 1

    def test(self):
        return self.get("/system/info").get("version", "?")

    def agreement_types(self):
        return sorted(({"id": t["id"], "name": t["name"]} for t in self.get_all("/finance/agreements/types")),
                      key=lambda t: t["name"].lower())

    def managed_companies(self, type_ids):
        cond = "agreementStatus='Active' and cancelledFlag=false"
        if type_ids:
            cond += " and type/id in (" + ",".join(str(int(i)) for i in type_ids) + ")"
        ags = self.get_all("/finance/agreements", conditions=cond, fields="id,type/name,company/id")
        comp = {}
        for a in ags:
            comp.setdefault(a["company"]["id"], set()).add(a["type"]["name"])
        ids, out = list(comp), []
        for i in range(0, len(ids), 100):
            chunk = ids[i:i + 100]
            cs = self.get_all("/company/companies", conditions="id in (" + ",".join(map(str, chunk)) + ")",
                              fields="id,name,identifier,website,deletedFlag")
            for c in cs:
                if c.get("deletedFlag"):
                    continue
                out.append({"id": c["id"], "name": c["name"], "identifier": c.get("identifier", ""),
                            "website": c.get("website") or "", "agreements": sorted(comp[c["id"]])})
        return out

    def contact_domains(self, company_id):
        cons = self.get_all("/company/contacts", conditions=f"company/id={int(company_id)} and inactiveFlag=false",
                            fields="id,communicationItems")
        cnt = collections.Counter()
        for k in cons:
            seen = set()
            for it in k.get("communicationItems") or []:
                v = (it.get("value") or "").strip().lower()
                if it.get("communicationType") == "Email" and "@" in v:
                    d = v.rsplit("@", 1)[1]
                    if d not in seen:
                        seen.add(d)
                        cnt[d] += 1
        return cnt
