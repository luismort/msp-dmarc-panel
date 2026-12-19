"""Plantillas HTML del panel (Jinja2, en un solo fichero para simplificar el despliegue)."""

BASE = r"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{% block title %}DMARC{% endblock %} · {{ msp_name }}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Montserrat:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root{--bg:#f4f6f9;--card:#fff;--ink:#1d2433;--muted:#5d6b82;--line:#dfe4ec;--brand:#0f2d52;--acc:#0b7a75;
--crit:#c62828;--warn:#b26a00;--info:#1f5fa8;--ok:#2e7d32}
*{box-sizing:border-box}body{margin:0;font-family:Montserrat,system-ui,sans-serif;background:var(--bg);color:var(--ink);font-size:14px}
header{background:var(--brand);color:#fff;display:flex;align-items:center;gap:8px 24px;padding:8px 24px;min-height:56px;flex-wrap:wrap}
.card{overflow-x:auto}
header .brand{font-weight:700;letter-spacing:.2px}header nav{display:flex;gap:4px;flex:1;flex-wrap:wrap}
header nav a{color:#cfd8e6;text-decoration:none;padding:8px 12px;border-radius:6px;font-weight:500}
header nav a.on,header nav a:hover{background:rgba(255,255,255,.12);color:#fff}header .me{font-size:13px;color:#cfd8e6}
header .me a{color:#fff}
main{max-width:1200px;margin:24px auto;padding:0 16px}
h1{font-size:22px;margin:0 0 16px}h2{font-size:16px;margin:0 0 12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin-bottom:18px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:18px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.kpi b{display:block;font-size:26px;margin-top:4px}.kpi span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.4px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.3px;font-weight:600}
tr.off td{color:#9aa5b5}
a{color:var(--acc)}.muted{color:var(--muted)}.small{font-size:12px}
.tag{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;background:#eef1f5;color:var(--muted);margin:1px 2px 1px 0}
.lv-critico{background:#fde8e8;color:var(--crit)}.lv-aviso{background:#fff3e0;color:var(--warn)}
.lv-info{background:#e8f0fb;color:var(--info)}.lv-ok{background:#e8f5e9;color:var(--ok)}
.flash{padding:10px 14px;border-radius:8px;margin-bottom:14px;font-weight:500}.flash.ok{background:#e8f5e9;color:#1b5e20}
.flash.error{background:#fde8e8;color:#8e1c1c}
form.inline{display:inline}label{display:block;font-weight:600;margin:12px 0 4px}
input[type=text],input[type=password],input[type=number],input[type=email],select,textarea{width:100%;max-width:520px;padding:8px 10px;border:1px solid var(--line);border-radius:6px;font:inherit;background:#fff}
textarea{min-height:90px;font-family:ui-monospace,monospace;font-size:12px}
.help{color:var(--muted);font-size:12px;margin-top:3px;max-width:640px}
button,.btn{background:var(--acc);color:#fff;border:0;border-radius:6px;padding:8px 14px;font:inherit;font-weight:600;cursor:pointer;text-decoration:none;display:inline-block}
button.sec,.btn.sec{background:#e9edf3;color:var(--ink)}button.danger{background:var(--crit)}button.mini{padding:4px 9px;font-size:12px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.right{margin-left:auto}
.steps li{margin:4px 0}.done{color:var(--ok)}.todo{color:var(--warn)}
.issue{border-left:3px solid var(--line);padding:4px 10px;margin:6px 0}.issue.critico{border-color:var(--crit)}
.issue.aviso{border-color:var(--warn)}.issue.info{border-color:var(--info)}.issue .como{color:var(--muted);font-size:12px}
fieldset{border:1px solid var(--line);border-radius:8px;padding:6px 16px 14px;margin:14px 0}legend{font-weight:700;padding:0 6px}
.checks{columns:2;max-width:700px}.checks label{font-weight:500;margin:4px 0}
code{background:#eef1f5;padding:1px 5px;border-radius:4px;font-size:12px}
</style></head><body>
{% if user %}<header><div class="brand">{{ msp_name }} · DMARC</div><nav>
<a href="/" class="{{ 'on' if nav=='estado' }}">Estado</a>
<a href="/clientes" class="{{ 'on' if nav=='clientes' }}">Clientes</a>
<a href="/avisos" class="{{ 'on' if nav=='avisos' }}">Avisos{% if n_avisos %} <span class="tag lv-critico" style="margin:0">{{ n_avisos }}</span>{% endif %}</a>
<a href="/desconocidos" class="{{ 'on' if nav=='desconocidos' }}">Dominios sin cliente</a>
<a href="/ajustes/general" class="{{ 'on' if nav=='ajustes' }}">Ajustes</a>
<a href="/registro" class="{{ 'on' if nav=='registro' }}">Registro</a>
{% if s.grafana_url %}<a href="{{ s.grafana_url|grafana }}" target="_blank" rel="noopener">Gráficas ↗</a>{% endif %}
</nav><div class="me">{{ user }} · <a href="/logout">Salir</a></div></header>{% endif %}
<main>{% for k, m in flashes %}<div class="flash {{ k }}">{{ m }}</div>{% endfor %}
{% block body %}{% endblock %}</main></body></html>"""

LOGIN = r"""{% extends "base.html" %}{% block title %}Entrar{% endblock %}{% block body %}
<div class="card" style="max-width:380px;margin:80px auto">
<h1>{{ msp_name }} · DMARC</h1>
{% if sso_on %}<p><a class="btn" href="/auth/login" style="display:block;text-align:center">Entrar con Microsoft 365</a></p>
<details><summary class="small muted">Acceso de emergencia (usuario local)</summary>{% endif %}
<form method="post" action="/login">
<label>Usuario</label><input type="text" name="username" autocomplete="username" required autofocus>
<label>Contraseña</label><input type="password" name="password" autocomplete="current-password" required>
<p><button>Entrar</button></p></form>{% if sso_on %}</details>{% endif %}</div>{% endblock %}"""

AJ_NAV = r"""<div class="row" style="margin-bottom:14px">
<a class="btn {{ '' if sub=='general' else 'sec' }}" href="/ajustes/general">General</a>
<a class="btn {{ '' if sub=='buzon' else 'sec' }}" href="/ajustes/buzon">Buzón de informes</a>
<a class="btn {{ '' if sub=='cw' else 'sec' }}" href="/ajustes/connectwise">ConnectWise</a>
<a class="btn {{ '' if sub=='avisos' else 'sec' }}" href="/ajustes/avisos">Avisos y tickets</a>
<a class="btn {{ '' if sub=='usuarios' else 'sec' }}" href="/ajustes/usuarios">Usuarios</a></div>"""

ESTADO = r"""{% extends "base.html" %}{% block title %}Estado{% endblock %}{% block body %}
<h1>Estado</h1>
{% if not listo %}
<div class="card"><h2>Puesta en marcha</h2><ol class="steps">
{% for t, ok, url in pasos %}<li class="{{ 'done' if ok else 'todo' }}">{{ '✔' if ok else '•' }} <a href="{{ url }}">{{ t }}</a></li>{% endfor %}
</ol></div>{% endif %}
<div class="grid">
<div class="kpi"><span>Clientes gestionados</span><b>{{ st.clientes }}</b></div>
<div class="kpi"><span>Dominios vigilados</span><b>{{ st.dominios }}</b></div>
<div class="kpi"><span>Dominios por revisar</span><b>{{ st.pendientes }}</b></div>
<div class="kpi"><span>Dominios críticos</span><b style="color:var(--crit)">{{ st.criticos }}</b></div>
<div class="kpi"><span>Dominios con aviso</span><b style="color:var(--warn)">{{ st.avisos }}</b></div>
<div class="kpi"><span>Informes recibidos</span><b>{{ rep.n|miles }}</b></div>
<div class="kpi"><span>Avisos abiertos</span><b><a href="/avisos">{{ n_avisos }}</a></b></div>
<div class="kpi"><span>Dominios sin cliente</span><b><a href="/desconocidos">{{ desconocidos }}</a></b></div>
</div>
<div class="card"><h2>Procesos</h2><table>
<tr><th>Proceso</th><th>Última ejecución</th><th>Resultado</th><th></th></tr>
{% for k, t in [('ingesta','Lectura del buzón de informes'),('connectwise','Importación de clientes de ConnectWise'),('dns','Comprobación DNS de los dominios'),('avisos','Avisos por informes (remitentes nuevos, fallos)')] %}
{% set r = runs[k] %}<tr><td>{{ t }}</td><td>{{ r.started_at|fecha if r else '—' }}</td>
<td>{% if not r %}<span class="muted">Nunca</span>{% elif r.ok is none %}<span class="tag">En curso…</span>{% elif r.ok %}<span class="tag lv-ok">Correcto</span>{% else %}<span class="tag lv-critico">Error</span>{% endif %}
<div class="small muted" style="white-space:pre-wrap;max-width:620px">{{ (r.detail or '')[:400] if r }}</div></td>
<td><form class="inline" method="post" action="/acciones/{{ k }}"><button class="mini sec">Ejecutar ahora</button></form></td></tr>{% endfor %}
</table>
<p class="small muted">Proceso en segundo plano: {% if latido_min is none %}<b style="color:var(--crit)">no ha arrancado</b>{% elif latido_min > 5 %}<b style="color:var(--crit)">sin señal hace {{ latido_min }} min</b>{% else %}activo{% endif %}.
Último informe recibido: {{ rep.ultimo|dia }}.</p></div>
{% endblock %}"""

CLIENTES = r"""{% extends "base.html" %}{% block title %}Clientes{% endblock %}{% block body %}
<div class="row"><h1>Clientes</h1><div class="right row">
<form class="inline" method="post" action="/acciones/connectwise"><button>Importar / actualizar desde ConnectWise</button></form></div></div>
{% if run %}<p class="small muted">Última importación: {{ run.started_at|fecha }} — {{ run.detail }}</p>{% endif %}
<div class="card"><table>
<tr><th>Cliente</th><th>Acuerdos</th><th>Dominios vigilados</th><th>Estado DNS</th><th>Correo 30 días</th><th>Pasa DMARC</th></tr>
{% for r in rows %}<tr class="{{ '' if r.active else 'off' }}">
<td><a href="/clientes/{{ r.id }}">{{ r.name }}</a>{% if r.ignored %} <span class="tag">ignorado</span>{% elif not r.active %} <span class="tag">sin acuerdo</span>{% endif %}
{% if r.source=='manual' %} <span class="tag">manual</span>{% endif %}</td>
<td class="small muted">{{ r.agreements or '' }}</td>
<td>{% for d in r.dominios %}<span class="tag">{{ d }}</span>{% endfor %}{% if r.pendientes %}<a class="tag lv-aviso" href="/clientes/{{ r.id }}">{{ r.pendientes }} por revisar</a>{% endif %}</td>
<td><span class="tag lv-{{ r.nivel }}">{{ LEVEL_LABEL[r.nivel] }}</span></td>
<td>{{ r.total|miles if r.total else '—' }}</td>
<td>{% if r.total %}{{ ((r.pasan or 0) * 100 / r.total)|round(1) }} %{% else %}—{% endif %}</td></tr>
{% else %}<tr><td colspan="6" class="muted">Todavía no hay clientes. Configura ConnectWise en Ajustes y pulsa «Importar».</td></tr>{% endfor %}
</table></div>
<div class="card"><h2>Añadir un cliente a mano</h2><p class="help">Solo si no está en ConnectWise.</p>
<form method="post" action="/clientes/nuevo" class="row"><input type="text" name="name" placeholder="Nombre del cliente" required style="max-width:320px"><button class="sec">Añadir</button></form></div>
{% endblock %}"""

CLIENTE = r"""{% extends "base.html" %}{% block title %}{{ c.name }}{% endblock %}{% block body %}
<p class="small"><a href="/clientes">← Clientes</a></p>
<div class="row"><h1>{{ c.name }}</h1><div class="right row">
{% if s.grafana_url %}<a class="btn sec" href="{{ s.grafana_url|grafana(c.name) }}" target="_blank" rel="noopener">Gráficas de este cliente ↗</a>{% endif %}
<form class="inline" method="get" action="/clientes/{{ c.id }}/informe.pdf"><input type="month" name="mes" style="max-width:150px" title="Mes del informe (vacío = mes anterior)"> <button class="sec">Informe PDF del mes</button></form>
<form class="inline" method="post" action="/clientes/{{ c.id }}/dns"><button class="sec">Comprobar DNS ahora</button></form>
<form class="inline" method="post" action="/clientes/{{ c.id }}/ignorar"><button class="sec">{{ 'Volver a incluir' if c.ignored else 'Ignorar este cliente' }}</button></form></div></div>
<p class="muted small">{{ c.identifier or '' }} {% if c.cw_company_id %}· ConnectWise #{{ c.cw_company_id }}{% endif %} · {{ c.agreements or 'sin acuerdos' }}{% if c.website %} · {{ c.website }}{% endif %}</p>
<div class="card"><h2>Dominios</h2><table>
<tr><th>Dominio</th><th>Estado</th><th>Situación DNS</th><th></th></tr>
{% for d in doms %}<tr class="{{ 'off' if d.status=='descartado' }}">
<td><b>{{ d.domain }}</b><div class="small muted">{{ d.evidence or '' }}</div></td>
<td>{% if d.status=='confirmado' %}<span class="tag lv-ok">Vigilado</span>{% elif d.status=='pendiente' %}<span class="tag lv-aviso">Por revisar</span>{% else %}<span class="tag">Descartado</span>{% endif %}</td>
<td>{% if d.status=='confirmado' and d.level %}<span class="tag lv-{{ d.level }}">{{ LEVEL_LABEL[d.level] }}</span> <span class="small muted">{{ d.checked_at|fecha }}</span>
{% for i in d.data.issues %}<div class="issue {{ i.nivel }}">{{ i.que }}<div class="como">Cómo arreglarlo: {{ i.como }}</div></div>{% endfor %}
{% if d.data.dmarc %}<div class="small muted">DMARC actual: <code>{{ d.data.dmarc[0] }}</code></div>{% endif %}
{% if d.semaforo %}<div class="issue {{ d.semaforo[0] if d.semaforo[0] in ('critico','aviso') else 'info' }}" style="margin-top:8px"><b>¿Listo para subir de fase?</b> <span class="tag lv-{{ d.semaforo[0] }}">{{ {'ok':'Sí','critico':'No','aviso':'Falta clasificar','sin-datos':'Faltan datos'}[d.semaforo[0]] }}</span><div class="como">{{ d.semaforo[1] }}</div></div>{% endif %}
{% elif d.status=='confirmado' %}<span class="muted small">Sin comprobar todavía</span>{% endif %}</td>
<td style="white-space:nowrap">{% for st, t in [('confirmado','Vigilar'),('descartado','Descartar')] if st != d.status %}
<form class="inline" method="post" action="/dominios/estado"><input type="hidden" name="domain" value="{{ d.domain }}"><input type="hidden" name="status" value="{{ st }}"><button class="mini {{ '' if st=='confirmado' else 'sec' }}">{{ t }}</button></form>{% endfor %}</td></tr>
{% else %}<tr><td colspan="4" class="muted">Sin dominios.</td></tr>{% endfor %}</table>
<form method="post" action="/clientes/{{ c.id }}/dominio" class="row" style="margin-top:12px">
<input type="text" name="domain" placeholder="otrodominio.es" required style="max-width:300px"><button class="sec">Añadir dominio</button></form>
<p class="help">«Por revisar» = propuesto automáticamente desde ConnectWise (web de la ficha o correo de los contactos). Confírmalo con «Vigilar» o «Descartar».</p></div>
{% if avisos %}<div class="card"><h2>Avisos abiertos</h2><table><tr><th>Nivel</th><th>Dominio</th><th>Qué pasa</th><th>Ticket</th><th></th></tr>
{% for a in avisos %}<tr><td><span class="tag lv-{{ a.level }}">{{ LEVEL_LABEL[a.level] }}</span>{% if a.baseline %}<div class="small muted">de partida</div>{% endif %}</td>
<td>{{ a.domain }}</td><td>{{ a.que }}<div class="como small muted">Cómo: {{ a.como }}</div></td>
<td>{% if a.ticket_id %}#{{ a.ticket_id }}{% elif a.ticket_state=='error' %}<span class="tag lv-critico">error</span>{% else %}—{% endif %}</td>
<td style="white-space:nowrap">{% if not a.ticket_id and s.alert_ticket_mode != 'apagado' and c.cw_company_id and listo %}<form class="inline" method="post" action="/avisos/{{ a.id }}/ticket"><button class="mini">Crear ticket</button></form>{% endif %}
<form class="inline" method="post" action="/avisos/{{ a.id }}/descartar"><button class="mini sec">Descartar</button></form></td></tr>{% endfor %}</table></div>{% endif %}
<div class="card" id="remitentes"><h2>Quién envía correo en su nombre (30 días)</h2>
<p class="help">Marca cada remitente: <b>Autorizado</b> = servicio que usa el cliente (su correo, su CRM, su boletín…); <b>No autorizado</b> = nadie lo reconoce (suplantación). Con esto el panel sabe si el dominio está listo para subir de fase y no vuelve a avisar.</p>
{% if fuentes %}<table>
<tr><th>Remitente</th><th>Dominio</th><th>Mensajes</th><th>Pasan DMARC</th><th>SPF / DKIM alineados</th><th>Clasificación</th></tr>
{% for f in fuentes %}<tr><td><b>{{ f.fuente or '¿desconocido?' }}</b>{% if f.tipo %}<div class="small muted">{{ f.tipo }}</div>{% endif %}</td><td class="small">{{ f.dominio }}</td><td>{{ f.mensajes|miles }}</td>
<td>{{ ((f.pasan or 0) * 100 / f.mensajes)|round(1) if f.mensajes else '—' }} %</td>
<td class="small">{{ ((f.spf or 0) * 100 / f.mensajes)|round(0)|int }} % / {{ ((f.dkim or 0) * 100 / f.mensajes)|round(0)|int }} %</td>
<td style="white-space:nowrap">{% if f.authorized is sameas true %}<span class="tag lv-ok">Autorizado</span>{% elif f.authorized is sameas false %}<span class="tag lv-critico">No autorizado</span>{% else %}<span class="tag lv-aviso">Sin clasificar</span>{% endif %}
{% for v, t in [('si','Autorizar'),('no','No autorizado'),('','Sin clasificar')] %}{% if (v=='si' and f.authorized is not sameas true) or (v=='no' and f.authorized is not sameas false) or (v=='' and f.authorized is not none) %}
<form class="inline" method="post" action="/clientes/{{ c.id }}/remitente"><input type="hidden" name="sender" value="{{ f.fuente }}"><input type="hidden" name="autorizado" value="{{ v }}"><button class="mini sec">{{ t }}</button></form>{% endif %}{% endfor %}
{% if f.decided_by %}<div class="small muted">por {{ f.decided_by }}</div>{% endif %}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">Aún no hay informes de sus dominios vigilados.</p>{% endif %}</div>
{% endblock %}"""

DESCONOCIDOS = r"""{% extends "base.html" %}{% block title %}Dominios sin cliente{% endblock %}{% block body %}
<h1>Dominios sin cliente</h1>
<p class="muted">Dominios de los que llegan informes al buzón pero que no están asignados a ningún cliente. Asígnalos o déjalos (p. ej. dominios propios o de pruebas).</p>
<div class="card"><table><tr><th>Dominio</th><th>Informes</th><th>Mensajes</th><th>Último</th><th>Asignar a</th></tr>
{% for r in rows %}<tr><td><b>{{ r.dominio }}</b></td><td>{{ r.informes }}</td><td>{{ r.mensajes|miles }}</td><td>{{ r.ultimo|dia }}</td>
<td><form method="post" action="/desconocidos/asignar" class="row"><input type="hidden" name="domain" value="{{ r.dominio }}">
<select name="client_id" required style="max-width:260px"><option value="">— cliente —</option>{% for c in clientes %}<option value="{{ c.id }}">{{ c.name }}</option>{% endfor %}</select>
<button class="mini">Asignar</button></form></td></tr>
{% else %}<tr><td colspan="5" class="muted">Ninguno.</td></tr>{% endfor %}</table></div>{% endblock %}"""

AJ_GENERAL = r"""{% extends "base.html" %}{% block title %}Ajustes{% endblock %}{% block body %}
<h1>Ajustes</h1>{% set sub='general' %}""" + AJ_NAV + r"""
<div class="card"><form method="post" action="/ajustes/general">
<label>Nombre del MSP</label><input type="text" name="msp_name" value="{{ s.msp_name }}">
<label>Dirección que recibe los informes (rua)</label><input type="email" name="rua_address" value="{{ s.rua_address }}" placeholder="informes@dominio-neutro.es">
<div class="help">La que figura en <code>rua=mailto:…</code> del DMARC de los clientes. Se usa para avisar de los dominios que no la tienen y para comprobar la autorización <code>*._report._dmarc</code>.</div>
<label>Dominios que nunca se proponen como dominio de cliente</label><input type="text" name="exclude_domains" value="{{ s.exclude_domains }}" placeholder="mimsp.es, mimsp.com">
<div class="help">Separados por comas. Los correos gratuitos (gmail, hotmail…) ya se excluyen solos.</div>
<label>Leer el buzón cada (minutos)</label><input type="number" min="5" name="ingest_interval_min" value="{{ s.ingest_interval_min }}" style="max-width:120px">
<label>Dirección de las gráficas (Grafana)</label><input type="text" name="grafana_url" value="{{ s.grafana_url }}" placeholder="https://servidor:3443 (lleva al tablero DMARC)">
<label style="font-weight:500"><input type="checkbox" name="cw_auto_sync" value="1" {{ 'checked' if s.cw_auto_sync=='1' }}> Actualizar los clientes desde ConnectWise automáticamente cada día</label>
<p><button>Guardar</button></p></form></div>{% endblock %}"""

AJ_BUZON = r"""{% extends "base.html" %}{% block title %}Buzón de informes{% endblock %}{% block body %}
<h1>Ajustes</h1>{% set sub='buzon' %}""" + AJ_NAV + r"""
<div class="card"><form method="post" action="/ajustes/buzon">
<label>Tipo de conexión</label><select name="mail_protocol" id="proto" onchange="ver()">
<option value="">— elegir —</option>{% for k, t in PROTOCOLS.items() %}<option value="{{ k }}" {{ 'selected' if s.mail_protocol==k }}>{{ t }}</option>{% endfor %}</select>
<fieldset data-p="imap"><legend>IMAP</legend>
<label>Servidor</label><input type="text" name="imap_host" value="{{ s.imap_host }}" placeholder="mail.proveedor.com">
<label>Puerto</label><input type="number" name="imap_port" value="{{ s.imap_port }}" style="max-width:120px">
<label>Seguridad</label><select name="imap_security" style="max-width:260px">
{% for k, t in [('ssl','SSL/TLS (puerto 993)'),('starttls','STARTTLS (puerto 143)'),('none','Sin cifrar (no recomendado)')] %}<option value="{{ k }}" {{ 'selected' if s.imap_security==k }}>{{ t }}</option>{% endfor %}</select>
<label>Usuario</label><input type="text" name="imap_user" value="{{ s.imap_user }}" autocomplete="off">
<label>Contraseña</label><input type="password" name="imap_password" autocomplete="new-password" placeholder="{{ '•••••••• guardada (déjala vacía para no cambiarla)' if s.imap_password else '' }}"></fieldset>
<fieldset data-p="msgraph"><legend>Microsoft 365</legend>
<div class="help">Aplicación registrada en Entra ID con el permiso de aplicación <code>Mail.ReadWrite</code> (recomendado limitarla a este buzón con una directiva de acceso).</div>
<label>Id. de inquilino (tenant)</label><input type="text" name="graph_tenant_id" value="{{ s.graph_tenant_id }}">
<label>Id. de aplicación (client id)</label><input type="text" name="graph_client_id" value="{{ s.graph_client_id }}">
<label>Secreto de la aplicación</label><input type="password" name="graph_client_secret" autocomplete="new-password" placeholder="{{ '•••••••• guardado' if s.graph_client_secret else '' }}">
<label>Buzón</label><input type="text" name="graph_mailbox" value="{{ s.graph_mailbox }}" placeholder="informes@dominio.es"></fieldset>
<fieldset data-p="gmail"><legend>Google Workspace</legend>
<label>JSON de la cuenta de servicio</label><textarea name="gmail_credentials" placeholder="{{ 'Guardado (pega uno nuevo solo para cambiarlo)' if s.gmail_credentials else '{ … }' }}"></textarea>
<label>Buzón (usuario delegado)</label><input type="text" name="gmail_delegated_user" value="{{ s.gmail_delegated_user }}"></fieldset>
<label>Carpeta donde llegan los informes</label><input type="text" name="reports_folder" value="{{ s.reports_folder }}" style="max-width:260px">
<label>Carpeta a la que se mueven ya procesados</label><input type="text" name="archive_folder" value="{{ s.archive_folder }}" style="max-width:260px">
<div class="help">Los informes procesados no se borran: se mueven a esa carpeta.</div>
<p class="row"><button name="accion" value="guardar">Guardar</button><button class="sec" name="accion" value="probar">Guardar y probar la conexión</button></p>
</form>{% if run %}<p class="small muted">Última lectura: {{ run.started_at|fecha }} — {{ 'correcta' if run.ok else 'con error' }}. {{ (run.detail or '')[:300] }}</p>{% endif %}</div>
<script>function ver(){var p=document.getElementById('proto').value;document.querySelectorAll('fieldset[data-p]').forEach(function(f){f.style.display=f.dataset.p===p?'':'none'})}ver()</script>
{% endblock %}"""

AJ_CW = r"""{% extends "base.html" %}{% block title %}ConnectWise{% endblock %}{% block body %}
<h1>Ajustes</h1>{% set sub='cw' %}""" + AJ_NAV + r"""
<div class="card"><form method="post" action="/ajustes/connectwise">
<div class="help">Claves de un miembro de API de ConnectWise PSA. Para importar clientes basta con permisos de lectura de compañías, contactos y acuerdos.</div>
<label>Sitio</label><input type="text" name="cw_site" value="{{ s.cw_site }}" placeholder="eu.myconnectwise.net">
<label>Empresa (la que se usa para entrar en ConnectWise)</label><input type="text" name="cw_company" value="{{ s.cw_company }}">
<label>Clave pública</label><input type="password" name="cw_public_key" autocomplete="new-password" placeholder="{{ '•••••••• guardada' if s.cw_public_key else '' }}">
<label>Clave privada</label><input type="password" name="cw_private_key" autocomplete="new-password" placeholder="{{ '•••••••• guardada' if s.cw_private_key else '' }}">
<label>clientId (developer.connectwise.com)</label><input type="text" name="cw_client_id" value="{{ s.cw_client_id }}">
{% if error %}<div class="flash error" style="margin-top:14px">{{ error }}</div>{% endif %}
{% if tipos %}<input type="hidden" name="tipos_mostrados" value="1">
<label>¿Qué tipos de acuerdo cuentan como «cliente gestionado»?</label>
<div class="help">Se importan las empresas con al menos un acuerdo activo de los tipos marcados.</div>
<div class="checks">{% for t in tipos %}<label><input type="checkbox" name="tipo" value="{{ t.id }}" {{ 'checked' if t.id|string in sel }}> {{ t.name }}</label>{% endfor %}</div>{% endif %}
<p class="row"><button name="accion" value="guardar">Guardar</button><button class="sec" name="accion" value="probar">Guardar y probar la conexión</button></p>
</form></div>{% endblock %}"""

AJ_USUARIOS = r"""{% extends "base.html" %}{% block title %}Usuarios{% endblock %}{% block body %}
<h1>Ajustes</h1>{% set sub='usuarios' %}""" + AJ_NAV + r"""
<div class="card"><h2>Usuarios del panel</h2><table><tr><th>Usuario</th><th>Alta</th><th>Último acceso</th><th></th></tr>
{% for u in users %}<tr><td>{{ u.username }}{% if u.sso %} <span class="tag lv-ok" style="margin:0">Microsoft 365</span>{% endif %}</td><td>{{ u.created_at|dia }}</td><td>{{ u.last_login|fecha }}</td>
<td>{% if u.username != user and not me_sso %}<form class="inline" method="post" action="/ajustes/usuarios/borrar" onsubmit="return confirm('¿Eliminar {{ u.username }}?')"><input type="hidden" name="id" value="{{ u.id }}"><button class="mini danger">Eliminar</button></form>{% endif %}</td></tr>{% endfor %}</table></div>
{% if me_sso %}<p class="help">Entras con Microsoft 365: quién puede entrar se decide en Entra ID (grupo asignado a la aplicación). Para quitar a alguien, sácalo del grupo y después elimínalo aquí con la cuenta local de administración (así se cierra su sesión abierta). Los usuarios locales solo los gestiona la cuenta local.</p>{% else %}
<p class="help">Las cuentas marcadas «Microsoft 365» se crean solas al entrar. Para quitarle el acceso a alguien, sácalo del grupo en Entra ID y elimínalo aquí (se cierra su sesión abierta); si solo lo eliminas aquí, se vuelve a crear en su próxima entrada.</p>
<div class="card"><h2>Nuevo usuario</h2><form method="post" action="/ajustes/usuarios/nuevo">
<label>Usuario</label><input type="text" name="username" required><label>Contraseña (mínimo 12 caracteres)</label><input type="password" name="password" autocomplete="new-password" required>
<p><button>Crear</button></p></form></div>
<div class="card"><h2>Cambiar mi contraseña</h2><form method="post" action="/ajustes/usuarios/clave">
<label>Contraseña actual</label><input type="password" name="actual" autocomplete="current-password" required>
<label>Nueva (mínimo 12 caracteres)</label><input type="password" name="nueva" autocomplete="new-password" required>
<p><button>Cambiar</button></p></form></div>{% endif %}{% endblock %}"""

REGISTRO = r"""{% extends "base.html" %}{% block title %}Registro{% endblock %}{% block body %}
<h1>Registro</h1>
<div class="card"><h2>Ejecuciones</h2><table><tr><th>Inicio</th><th>Proceso</th><th>Resultado</th><th>Detalle</th></tr>
{% for r in runs %}<tr><td>{{ r.started_at|fecha }}</td><td>{{ r.kind }}</td><td>{% if r.ok is none %}en curso{% elif r.ok %}<span class="tag lv-ok">OK</span>{% else %}<span class="tag lv-critico">Error</span>{% endif %}</td>
<td class="small" style="white-space:pre-wrap">{{ (r.detail or '')[:500] }}</td></tr>{% endfor %}</table></div>
<div class="card"><h2>Cambios y accesos</h2><table><tr><th>Fecha</th><th>Usuario</th><th>Qué</th><th>Detalle</th></tr>
{% for a in audit %}<tr><td>{{ a.at|fecha }}</td><td>{{ a.username }}</td><td>{{ a.action }}</td><td class="small">{{ a.detail }}</td></tr>{% endfor %}</table></div>{% endblock %}"""

AVISOS = r"""{% extends "base.html" %}{% block title %}Avisos{% endblock %}{% block body %}
<div class="row"><h1>Avisos</h1><div class="right row">
<form class="inline" method="post" action="/acciones/avisos"><button class="sec">Revisar informes ahora</button></form>
<form class="inline" method="post" action="/acciones/dns"><button class="sec">Comprobar DNS ahora</button></form></div></div>
<p class="muted">Lo que ha empeorado: problemas nuevos en el DNS, cambios en los registros, remitentes nuevos y picos de fallos.
Tickets: <b>{{ {'apagado':'apagados','supervisado':'supervisados (pulsa «Crear ticket»)','automatico':'automáticos'}[s.alert_ticket_mode] }}</b>
{% if not listo %} · <a href="/ajustes/avisos">faltan los datos del ticket</a>{% endif %}.</p>
<div class="row" style="margin-bottom:14px">
<a class="btn {{ '' if ver=='abiertos' else 'sec' }}" href="/avisos?ver=abiertos">Nuevos ({{ cuenta.abiertos or 0 }})</a>
<a class="btn {{ '' if ver=='partida' else 'sec' }}" href="/avisos?ver=partida">Situación de partida ({{ cuenta.partida or 0 }})</a>
<a class="btn {{ '' if ver=='cerrados' else 'sec' }}" href="/avisos?ver=cerrados">Cerrados (30 días)</a></div>
{% if ver=='partida' %}<p class="help">Problemas que ya estaban la primera vez que se comprobó el dominio, o que describen su fase (p=none, MTA-STS…). No abren ticket solos: se resuelven con el plan de cada cliente.</p>{% endif %}
<div class="card"><table><tr><th>Nivel</th><th>Cliente</th><th>Dominio</th><th>Qué pasa y cómo resolverlo</th><th>Visto</th><th>Ticket</th><th></th></tr>
{% for a in rows %}<tr class="{{ 'off' if a.state!='abierto' }}"><td><span class="tag lv-{{ a.level }}">{{ LEVEL_LABEL[a.level] }}</span></td>
<td><a href="/clientes/{{ a.client_id }}">{{ a.cliente }}</a></td><td>{{ a.domain }}</td>
<td>{{ a.que }}<div class="como small muted">Cómo: {{ a.como }}</div></td>
<td class="small">{{ a.first_seen|fecha }}{% if a.state!='abierto' %}<div class="muted">{{ a.state }} {{ a.resolved_at|fecha }}</div>{% endif %}</td>
<td>{% if a.ticket_id %}<span class="tag lv-ok">#{{ a.ticket_id }}</span>{% if a.ticket_state=='cerrado' %} <span class="small muted">cerrado</span>{% endif %}{% elif a.ticket_state=='error' %}<span class="tag lv-critico" title="{{ a.ticket_detail }}">error</span><div class="small muted">{{ (a.ticket_detail or '')[:120] }}</div>{% elif a.candidato %}<span class="small muted">propuesto</span>{% else %}—{% endif %}</td>
<td style="white-space:nowrap">{% if a.state=='abierto' %}{% if not a.ticket_id and s.alert_ticket_mode!='apagado' and a.cw_company_id and listo %}<form class="inline" method="post" action="/avisos/{{ a.id }}/ticket"><button class="mini {{ '' if a.candidato else 'sec' }}">Crear ticket</button></form>{% endif %}
<form class="inline" method="post" action="/avisos/{{ a.id }}/descartar"><button class="mini sec">Descartar</button></form>
{% elif a.state=='descartado' %}<form class="inline" method="post" action="/avisos/{{ a.id }}/reabrir"><button class="mini sec">Reabrir</button></form>{% endif %}</td></tr>
{% else %}<tr><td colspan="7" class="muted">Nada por aquí.</td></tr>{% endfor %}</table></div>
{% if run %}<p class="small muted">Última revisión de informes: {{ run.started_at|fecha }} — {{ run.detail }}</p>{% endif %}
{% endblock %}"""

AJ_AVISOS = r"""{% extends "base.html" %}{% block title %}Avisos y tickets{% endblock %}{% block body %}
<h1>Ajustes</h1>{% set sub='avisos' %}""" + AJ_NAV + r"""
<div class="card"><form method="post" action="/ajustes/avisos">
<label>Tickets en ConnectWise</label><select name="alert_ticket_mode" style="max-width:420px">
{% for k, t in [('apagado','Apagados: los avisos solo se ven en el panel'),('supervisado','Supervisados: el panel los propone y una persona pulsa «Crear ticket»'),('automatico','Automáticos: se abren solos')] %}<option value="{{ k }}" {{ 'selected' if s.alert_ticket_mode==k }}>{{ t }}</option>{% endfor %}</select>
<label>Nivel mínimo para proponer ticket</label><select name="alert_min_level" style="max-width:260px">
<option value="aviso" {{ 'selected' if s.alert_min_level=='aviso' }}>Aviso y crítico</option><option value="critico" {{ 'selected' if s.alert_min_level=='critico' }}>Solo crítico</option></select>
<fieldset><legend>Cómo se abren los tickets</legend>
<select name="alert_ticket_via" style="max-width:520px">
<option value="cw" {{ 'selected' if s.alert_ticket_via!='n8n' }}>Directo: el panel llama a la API de ConnectWise (datos de abajo)</option>
<option value="n8n" {{ 'selected' if s.alert_ticket_via=='n8n' }}>Por n8n: el flujo de alertas del MSP abre, anota y cierra el ticket</option></select>
<div class="help">Por n8n, el tablero, el tipo y el estado los pone el flujo de n8n; si el problema vuelve con el ticket abierto se añade una nota, y cuando el aviso se resuelve el ticket se cierra solo.</div>
<label>Dirección del webhook de n8n</label><input type="text" name="n8n_alert_url" value="{{ s.n8n_alert_url }}" placeholder="https://…/webhook/alertas-cw">
<label>Clave del panel en n8n (cabecera X-Alert-Token)</label><input type="password" name="n8n_alert_token" autocomplete="new-password" placeholder="{{ '•••••••• guardada' if s.n8n_alert_token else '' }}"></fieldset>
<fieldset><legend>Datos del ticket en modo directo (números de ConnectWise)</legend>
<label>Tablero (board)</label><input type="text" name="cw_ticket_board_id" value="{{ s.cw_ticket_board_id }}" style="max-width:140px">
<label>Estado inicial</label><input type="text" name="cw_ticket_status_id" value="{{ s.cw_ticket_status_id }}" style="max-width:140px">
<label>Tipo</label><input type="text" name="cw_ticket_type_id" value="{{ s.cw_ticket_type_id }}" style="max-width:140px">
<label>Subtipo</label><input type="text" name="cw_ticket_subtype_id" value="{{ s.cw_ticket_subtype_id }}" style="max-width:140px">
<label>Prioridad para «crítico»</label><input type="text" name="cw_ticket_priority_critico" value="{{ s.cw_ticket_priority_critico }}" style="max-width:140px">
<label>Prioridad para «aviso»</label><input type="text" name="cw_ticket_priority_aviso" value="{{ s.cw_ticket_priority_aviso }}" style="max-width:140px"></fieldset>
<fieldset><legend>Claves de escritura (opcional)</legend>
<div class="help">Si las claves de la pestaña ConnectWise son de solo lectura, pon aquí las de un miembro de API con permiso para crear tickets en ese tablero. Si se dejan vacías se usan las de la pestaña ConnectWise.</div>
<label>Clave pública</label><input type="password" name="cw_write_public_key" autocomplete="new-password" placeholder="{{ '•••••••• guardada' if s.cw_write_public_key else '' }}">
<label>Clave privada</label><input type="password" name="cw_write_private_key" autocomplete="new-password" placeholder="{{ '•••••••• guardada' if s.cw_write_private_key else '' }}"></fieldset>
<fieldset><legend>Umbrales</legend>
<label>Remitente nuevo: avisar a partir de (correos en 7 días)</label><input type="number" name="sender_min_msgs" value="{{ s.sender_min_msgs }}" style="max-width:120px">
<label>Pico de fallos: mínimo de correos fallidos en 7 días</label><input type="number" name="fail_spike_min" value="{{ s.fail_spike_min }}" style="max-width:120px">
<label>Pico de fallos: porcentaje mínimo</label><input type="text" name="fail_spike_pct" value="{{ s.fail_spike_pct }}" style="max-width:120px"></fieldset>
<p><button>Guardar</button></p></form></div>{% endblock %}"""


TEMPLATES = {
    "base.html": BASE, "login.html": LOGIN, "estado.html": ESTADO, "clientes.html": CLIENTES,
    "cliente.html": CLIENTE, "desconocidos.html": DESCONOCIDOS, "ajustes_general.html": AJ_GENERAL,
    "ajustes_buzon.html": AJ_BUZON, "ajustes_cw.html": AJ_CW, "ajustes_usuarios.html": AJ_USUARIOS,
    "registro.html": REGISTRO, "avisos.html": AVISOS, "ajustes_avisos.html": AJ_AVISOS,
}
