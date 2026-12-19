# DMARC para MSP

Plataforma autoalojada para que un proveedor de servicios gestionados vigile el DMARC de todos sus clientes desde un solo sitio.

- **Ingesta:** lee los informes DMARC agregados de un buzón (IMAP, Microsoft 365 o Google Workspace) con [parsedmarc](https://github.com/domainaware/parsedmarc) 11.3.0 y los guarda en PostgreSQL.
- **Clientes desde el PSA:** importa de ConnectWise PSA las empresas con acuerdos activos de los tipos que marques como «gestionado». Propone sus dominios a partir de la web de la ficha y del correo de sus contactos.
- **Comprobación DNS diaria** de cada dominio: DMARC, SPF, MX, DKIM en selectores habituales y la autorización `*._report._dmarc`. Cada problema viene explicado y con los pasos para arreglarlo, pensados para un técnico de primer nivel.
- **Panel web:** estado, clientes, dominios que llegan sin cliente asignado, ajustes y registro de cambios. Todo se configura desde el panel.
- **Gráficas:** Grafana con el dashboard oficial de parsedmarc para PostgreSQL y un filtro por cliente añadido.

## Requisitos
- Un servidor Linux con Docker y Docker Compose v2, con 2 vCPU, 4 GB de RAM y 20 GB de disco.
- Un buzón que reciba los informes DMARC (`rua=mailto:...`).
- Opcional: un miembro de API de ConnectWise PSA con permiso de lectura de compañías, contactos y acuerdos.

## Instalación
```bash
git clone https://github.com/luismort/msp-dmarc-panel.git && cd msp-dmarc-panel
cp .env.example .env && chmod 600 .env
# rellena los secretos de .env (openssl rand -base64 36) y BIND_IP
docker compose up -d --build
```
Una vez arrancado:

1. Entra en `http://<BIND_IP>:8080` con `ADMIN_USER` y `ADMIN_PASSWORD`.
2. Configura **Ajustes**, en este orden:
   - **General:** nombre del MSP y dirección `rua`.
   - **Buzón de informes:** tipo de conexión, usuario y contraseña. Pulsa «Guardar y probar».
   - **ConnectWise:** sitio, empresa, claves y clientId. Prueba la conexión y marca los tipos de acuerdo.
3. En **Clientes**, pulsa «Importar» y confirma los dominios que queden «por revisar».

El dashboard de Grafana ([grafana/dashboards/dmarc-clientes.json](grafana/dashboards/dmarc-clientes.json)) es el oficial de parsedmarc para PostgreSQL (etiqueta 11.3.0), con la fuente de datos `dmarc-pg` y un filtro por cliente añadido.

### Acceso por nombre en la red interna
Para entrar con un nombre en lugar de la IP sin publicar el panel en Internet, crea en tu DNS público un registro A que apunte a la IP interna del servidor (p. ej. `dmarc.tudominio.com → 10.0.0.30`). Solo responde desde tu red o VPN. Algunos routers con «protección contra DNS rebinding» bloquean estas respuestas; en ese caso, añade una excepción para ese nombre.

## Seguridad
- **Secretos cifrados:** los del buzón y del PSA se guardan cifrados en la base de datos con `APP_SECRET_KEY`. Nunca se vuelven a mostrar en pantalla.
- **Puertos:** el panel y Grafana solo escuchan en `BIND_IP`. Para publicarlos fuera, ponlos detrás de un proxy con HTTPS y autenticación, y pon `COOKIE_SECURE=1`.
- **Grafana en solo lectura:** consulta la base de datos con el usuario `grafana_ro`, que no puede leer ajustes, usuarios ni registro.
- **Registro de cambios:** cada cambio de ajustes, acceso y tarea queda anotado en el registro.

## Licencia
[Apache 2.0](LICENSE) — la misma que parsedmarc. Atribuciones en [NOTICE](NOTICE).

## Avisos y tickets
- **Qué avisa:** problemas nuevos en el DNS (lo que ya estaba mal el primer día queda como «situación de partida»), cambios en los registros DMARC o SPF, remitentes nuevos, picos de fallos y suplantación con p=none.
- **Tickets en ConnectWise** con el qué pasa y el cómo resolverlo dentro. Tres escalones (Ajustes > Avisos y tickets): apagados, supervisados (una persona pulsa «Crear ticket», por defecto) o automáticos. Admite claves de escritura aparte de las de lectura.
- **Dos vías para abrir el ticket:** directa (el panel llama a la API de ConnectWise) o por un webhook de n8n del MSP. Por n8n, el panel envía `PROBLEM`/`RECOVERY` con la cabecera `X-Alert-Token`, la empresa de ConnectWise y la marca `DMARC-AVISO-<n>`; n8n abre el ticket, añade una nota si el problema se repite con el ticket abierto y lo cierra cuando el aviso se resuelve. El webhook responde `{ok, action, ticket_id}`.
- **Remitentes:** cada servicio que envía en nombre del cliente se marca como autorizado o no; con eso el panel calcula el semáforo «¿listo para subir de fase?» de cada dominio (14 días y 100 correos de datos, remitentes autorizados con un 98 % de DMARC correcto).
- **Comprobaciones DNS:** SPF con los include anidados (límite de 10 consultas y consultas vacías), longitud de las claves DKIM, selectores DKIM sacados de los propios informes, MTA-STS y TLS-RPT.

## Entrar con Microsoft 365 (panel y Grafana)

Opcional. Funciona aunque el servidor no esté publicado en Internet: el navegador va a Microsoft y vuelve; el servidor solo necesita salir por 443 a `login.microsoftonline.com`.

**Requisito: HTTPS delante.** Microsoft solo acepta direcciones de vuelta `https://`, y el panel no enseña el botón si `OIDC_REDIRECT_URI` no empieza por `https://`. Pon un proxy (Caddy, nginx) con un certificado en el que confíen los navegadores (CA interna o ACME con DNS-01):
- `https://<nombre>` → `panel:8080` y `https://<nombre>:3443` → `grafana:3000`, conservando la cabecera `Host` (el panel rechaza los formularios si `Host` y `Origin` no coinciden).
- `TRUSTED_PROXIES` en `.env` = IP o red del proxy, para que el panel vea la IP real de cada usuario.
- Publica los puertos 8080 y 3000 solo en `127.0.0.1` o en la red del proxy (`BIND_IP`), no en la LAN.
- `<nombre>` es solo el nombre del servidor, sin puerto.

**Pasos:**
1. Entra ID → Registros de aplicaciones → Nueva: «Solo este directorio organizativo», plataforma **Web** con dos direcciones de vuelta: `https://<nombre>/auth/callback` y `https://<nombre>:3443/login/azuread`. Copia el «Id. de directorio (inquilino)» (el GUID) y el «Id. de aplicación». En «Certificados y secretos» crea un secreto y copia su **Valor** (solo se ve una vez). En «Permisos de API» deja `openid`, `profile`, `email` y `User.Read` (delegados) y pulsa «Conceder consentimiento de administrador».
2. Aplicaciones empresariales → la aplicación → Propiedades: «¿Se requiere asignación?» = **Sí**; en «Usuarios y grupos» asigna quién entra (asignar un grupo exige Entra ID P1/P2; sin esa licencia, asigna personas una a una).
3. En `.env`: `OIDC_TENANT_ID`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URI=https://<nombre>/auth/callback`, `COOKIE_SECURE=1`; para Grafana además `GRAFANA_AZUREAD=true` y `GRAFANA_ROOT_URL=https://<nombre>:3443/`.
4. `docker compose up -d --build` (o `docker compose up -d` si solo cambias `.env`). En «Ajustes > General», pon la dirección de las gráficas en `https://<nombre>:3443`.
5. Prueba en este orden: el usuario local por HTTPS; una persona asignada; una no asignada (Microsoft la para).

**Qué puede hacer cada uno.** En el panel no hay roles: quien entra con Microsoft 365 puede cambiar ajustes y claves, así que asigna solo a quien deba administrarlo. Los usuarios del panel (crear cuentas locales, borrar) solo los gestiona la cuenta local de administración, que queda como acceso de emergencia y no se puede borrar si es la última local. En Grafana entran como «Viewer»; el rol se puede subir a mano en Grafana y no se pisa en la siguiente entrada. Se rechazan los invitados de otras organizaciones en el panel; en Grafana los frena la asignación de Entra.

**Bajas.** Saca a la persona del grupo en Entra (ya no puede volver a entrar) y después: en el panel, elimínala en «Ajustes > Usuarios» con la cuenta local (cierra su sesión abierta, que dura hasta 8 h); en Grafana, en Administración > Usuarios.

**Caducidad del secreto.** Los secretos de Entra caducan (máximo 24 meses) y, al caducar, el panel y Grafana dejan de dejar entrar a la vez («Microsoft rechazó el canje (401)»; el usuario local sigue funcionando). Antes de la fecha: crea uno nuevo en Entra, cámbialo en `OIDC_CLIENT_SECRET`, `docker compose up -d`, prueba una entrada en cada uno y borra el viejo. Apunta la fecha en tu calendario o en tu PSA.

**Apagarlo.** Vacía `OIDC_REDIRECT_URI` (el botón desaparece) y pon `GRAFANA_AZUREAD=false`; `docker compose up -d`. Las cuentas que se crearon con Microsoft 365 no tienen contraseña utilizable: bórralas en «Ajustes > Usuarios».

**Si algo falla:**
- No sale el botón: falta una de las cuatro variables `OIDC_*` o la dirección no es `https://`.
- Microsoft muestra AADSTS50011: la dirección de vuelta no coincide exactamente (nombre, puerto y ruta). AADSTS50105: la persona no está asignada. AADSTS65001: falta el consentimiento de administrador.
- «La sesión de acceso ha caducado»: tardó más de 10 minutos o entró por otra dirección (IP en vez del nombre).
- «Ya existe un usuario …»: hay un usuario local con ese correo; bórralo (no crees usuarios locales con nombre de correo).
- «Token no válido»: `OIDC_TENANT_ID` debe ser el GUID, no el dominio.
- Cada rechazo queda en «Registro» como «Entrada con Microsoft 365 rechazada».
- Si el proxy o el certificado fallan, el usuario local solo entra por HTTPS con `COOKIE_SECURE=1`: pon `COOKIE_SECURE=0`, `docker compose up -d` y entra por `http://<IP>:8080`.

## Hoja de ruta
- **Informe mensual en PDF** por cliente.
- **DMARC alojado por CNAME** en un dominio del MSP.
- **Otros PSA** (Autotask, HaloPSA).

