import html
import json
import logging
from odoo import SUPERUSER_ID, api, fields

_logger = logging.getLogger(__name__)

SNAPSHOT_SKIP_FIELDS = frozenset({
    "id",
    "create_uid",
    "create_date",
    "write_uid",
    "write_date",
    "__last_update",
    "display_name",
})

FORBIDDEN_MODELS = frozenset({
    "audit.log",
    "audit.log.line",
    "audit.record",
    "audit.rule",
    "ir.logging",
    "bus.bus",
    "bus.presence",
    "ir.cron.trigger",
})

IMPACT_EXCLUDED_MODELS = frozenset({
    "audit.log",
    "audit.log.line",
    "audit.record",
    "audit.rule",
    "mail.message",
    "mail.followers",
    "mail.notification",
    "mail.tracking.value",
    "ir.attachment",
    "ir.logging",
    "bus.bus",
    "bus.presence",
    "ir.model.data",
    "ir.cron.trigger",
})

AUTO_SYNC_INCLUDED_MODELS = frozenset({
    "ir.rule",
    "base.automation",
    "ir.actions.server",
})

AUTO_SYNC_EXCLUDED_PREFIXES = (
    "ir.",
    "bus.",
    "base.",
    "web_",
    "website.visitor",
    "website.track",
    "mail.",
    "discuss.",
    "rating.",
    "report.",
    "auth_",
    "iap.",
    "snailmail.",
    "sms.",
    "digest.",
    "onboarding.",
    "utm.",
    "fetchmail.",
    "res.users.log",
    "res.users.settings",
    "res.device",
    "spreadsheet.",
    "gamification.",
    "im_livechat.",
    "chatbot.",
    "html_editor.",
    "link.tracker",
    "theme.",
    "audit.",
)

AUTO_SYNC_EXCLUDED_MODELS = FORBIDDEN_MODELS | frozenset({
    "res.partner.autocomplete.sync",
    "calendar.alarm",
    "calendar.alarm_manager",
    "payment.token",
    "ir.cron",
    "ir.attachment",
})


def is_auditable_business_model(env, ir_model_rec):
    """Indica si un ir.model corresponde a un modelo de negocio auditable automáticamente."""
    if ir_model_rec.transient:
        return False
    mname = ir_model_rec.model
    if not mname or mname in AUTO_SYNC_EXCLUDED_MODELS:
        return False
    if mname not in AUTO_SYNC_INCLUDED_MODELS and mname.startswith(AUTO_SYNC_EXCLUDED_PREFIXES):
        return False
    if mname not in env:
        return False
    try:
        model_cls = env[mname]
    except Exception:
        return False
    if getattr(model_cls, "_abstract", False) or not getattr(model_cls, "_auto", True):
        return False
    return True

KEY_IMPACT_FIELDS = frozenset({
    "active",
    "state",
    "stage_id",
    "partner_id",
    "company_id",
    "location_id",
    "location_dest_id",
    "product_id",
    "parent_id",
    "user_id",
    "currency_id",
    "pricelist_id",
})

DEFAULT_EXCLUDED_FIELDS = frozenset({
    "create_date",
    "create_uid",
    "write_date",
    "write_uid",
    "__last_update",
})

TECHNICAL_NOISE_FIELDS = frozenset({
    "id",
    "display_name",
    "complete_name",
    "create_date",
    "create_uid",
    "write_date",
    "write_uid",
    "__last_update",
    "message_bounce",
    "message_follower_ids",
    "message_ids",
    "message_partner_ids",
    "website_message_ids",
    "activity_ids",
    "rating_ids",
    "properties",
    "properties_definition",
    "partner_share",
    "commercial_partner_id",
    "commercial_company_name",
    "color",
    "tz",
    "lang",
    "access_token",
    "signup_token",
    "signup_type",
    "signup_expiration",
    "has_message",
    "avatar_128",
    "image_1920",
    "image_1024",
    "image_512",
    "image_256",
    "image_128",
})

_TECHNICAL_NOISE_PREFIXES = (
    "message_",
    "activity_",
    "website_message_",
    "image_",
    "avatar_",
)

_EMPTY_DISPLAY_VALUES = frozenset({"", "False", "None", "#False", "0", "0.0", "No", "vacío"})

_PRIORITY_DISPLAY_FIELDS = (
    "name",
    "display_name",
    "ref",
    "code",
    "state",
    "partner_id",
    "user_id",
    "phone",
    "mobile",
    "email",
    "vat",
    "amount_total",
    "date",
    "date_order",
    "invoice_date",
    "company_id",
    "comment",
)

_MAX_M2M_ITEMS = 25


def is_technical_noise_field(fname, field_type=None):
    """Indica si un campo es técnico/ruidoso y debe omitirse en resúmenes de creación/eliminación."""
    if not fname:
        return True
    if fname in TECHNICAL_NOISE_FIELDS:
        return True
    if fname.startswith(_TECHNICAL_NOISE_PREFIXES):
        return True
    if field_type in ("properties", "properties_definition", "binary", "one2many"):
        return True
    return False


def is_meaningful_display_value(val_txt):
    """Indica si un texto de valor formateado aporta información útil."""
    if not val_txt:
        return False
    txt = str(val_txt).strip()
    if txt in _EMPTY_DISPLAY_VALUES:
        return False
    if txt.startswith("<odoo."):
        return False
    return True


def extract_http_metadata():
    """Devuelve (http_method, http_path, remote_ip) si hay petición HTTP activa."""
    try:
        from odoo.http import request

        httprequest = getattr(request, "httprequest", None)
        if not httprequest:
            return False, False, False
        forwarded = httprequest.headers.get("X-Forwarded-For", "")
        remote_ip = forwarded.split(",")[0].strip() if forwarded else httprequest.remote_addr
        return httprequest.method or False, httprequest.path or False, remote_ip or False
    except Exception:
        return False, False, False


def format_field_value(record, field, value):
    """Convierte un valor ORM en una representación de texto legible para auditoría."""
    ftype = field.type
    if ftype == "boolean":
        return "Sí" if value else "No"
    if ftype in ("properties", "properties_definition"):
        return ""
    if value is False or value is None:
        return ""
    if ftype == "binary":
        size = len(value) if hasattr(value, "__len__") else 0
        return f"<Binario ({size} bytes)>"
    if ftype == "many2one":
        if not value:
            return ""
        if hasattr(value, "id"):
            if not value.id:
                return ""
            name = value.display_name or ""
            return f"{name} (#{value.id})" if name else f"#{value.id}"
        return str(value)
    if ftype in ("many2many", "one2many"):
        if not value:
            return ""
        items = value[:_MAX_M2M_ITEMS]
        labels = [
            f"{rec.display_name or ('#' + str(rec.id))} (#{rec.id})"
            for rec in items
        ]
        suffix = f" (+{len(value) - _MAX_M2M_ITEMS} más)" if len(value) > _MAX_M2M_ITEMS else ""
        return ", ".join(labels) + suffix
    if ftype == "selection":
        try:
            selection = field._description_selection(record.env)
            mapping = dict(selection)
            return f"{mapping.get(value, value)} ({value})"
        except Exception:
            return str(value)
    if ftype == "datetime":
        return fields.Datetime.to_string(value) if not isinstance(value, str) else value
    if ftype == "date":
        return fields.Date.to_string(value) if not isinstance(value, str) else value
    if ftype in ("integer", "float", "monetary"):
        return str(value) if value is not None and value is not False else ""
    return str(value)


def serialize_record_snapshot(record):
    """Serializa los campos almacenados escribibles del registro en JSON para restauración."""
    snapshot = {}
    for fname, field in record._fields.items():
        if fname in SNAPSHOT_SKIP_FIELDS or not field.store:
            continue
        if field.type in ("one2many", "binary"):
            continue
        if field.compute and not field.inverse:
            continue
        try:
            val = record[fname]
        except Exception:
            continue
        ftype = field.type
        if ftype == "many2one":
            snapshot[fname] = val.id if val else False
        elif ftype == "many2many":
            snapshot[fname] = val.ids
        elif ftype == "date":
            snapshot[fname] = fields.Date.to_string(val) if val else False
        elif ftype == "datetime":
            snapshot[fname] = fields.Datetime.to_string(val) if val else False
        elif ftype == "reference":
            if not val:
                snapshot[fname] = False
            elif hasattr(val, "_name") and hasattr(val, "id"):
                snapshot[fname] = f"{val._name},{val.id}"
            else:
                snapshot[fname] = str(val)
        elif ftype in ("boolean", "integer", "float", "monetary", "json"):
            snapshot[fname] = val if val is not None else False
        elif ftype in ("char", "text", "html", "selection"):
            snapshot[fname] = str(val) if val not in (False, None) else False
    return json.dumps(snapshot, ensure_ascii=False)


def _format_cause_label(origin, user_name, automation_name=None, http_method=None, http_path=None, is_restoring=False):
    actor = user_name or "Sistema"
    if is_restoring:
        return f"{actor} mediante restauración desde Audit Trail Pro"
    if origin == "automation":
        rule_txt = automation_name or "Regla de automatización"
        return f"la regla de automatización «{rule_txt}» (ejecutada bajo el usuario {actor})"
    if http_method and http_path:
        return f"{actor} desde petición {http_method} {http_path}"
    return f"{actor} mediante proceso interno / servidor"


def build_narrative_summary(
    operation,
    origin,
    user_name,
    model_name,
    res_id,
    res_name,
    lines=None,
    automation_name=None,
    transaction_state="committed",
    error_type=None,
    error_message=None,
    http_method=None,
    http_path=None,
    is_restoring=False,
    duration_ms=0.0,
    affected_count=1,
):
    """Genera una descripción explícita en español de qué pasó, quién/qué lo causó y su detalle."""
    cause = _format_cause_label(
        origin,
        user_name,
        automation_name=automation_name,
        http_method=http_method,
        http_path=http_path,
        is_restoring=is_restoring,
    )
    target = f"{res_name or 'Sin nombre'} ({model_name} #{res_id})"
    parts = []

    if origin == "automation":
        parts.append(
            f"Se disparó {cause} sobre {affected_count} registro(s), principal: {target} "
            f"(duración: {duration_ms} ms)."
        )
    elif operation == "create":
        action_txt = "Se restauró" if is_restoring else "Se creó"
        parts.append(f"{action_txt} el registro {target}, ejecutado por {cause}.")
        if lines:
            preview = [
                f"• {ln.get('field_description') or ln['field_name']}: {ln.get('new_value') or '—'}"
                for ln in lines[:12]
                if ln.get("new_value")
            ]
            if preview:
                parts.append("Valores iniciales:\n" + "\n".join(preview))
                if len(lines) > 12:
                    parts.append(f"... y {len(lines) - 12} campo(s) adicional(es).")
    elif operation == "write":
        parts.append(f"Se modificó el registro {target}, ejecutado por {cause}.")
        if lines:
            changes = [
                f"• {ln.get('field_description') or ln['field_name']}: "
                f"«{ln.get('old_value') or 'vacío'}» → «{ln.get('new_value') or 'vacío'}»"
                for ln in lines[:20]
            ]
            parts.append("Cambios realizados:\n" + "\n".join(changes))
            if len(lines) > 20:
                parts.append(f"... y {len(lines) - 20} campo(s) adicional(es).")
    elif operation == "unlink":
        parts.append(f"Se eliminó permanentemente el registro {target}, ejecutado por {cause}.")
        if lines:
            snapshot_lines = [
                f"• {ln.get('field_description') or ln['field_name']}: {ln.get('old_value')}"
                for ln in lines[:12]
                if ln.get("old_value")
            ]
            if snapshot_lines:
                parts.append("Datos previos a la eliminación:\n" + "\n".join(snapshot_lines))
    else:
        parts.append(f"Operación '{operation}' sobre {target}, ejecutada por {cause}.")

    if transaction_state == "error":
        err_head = error_type or "Error"
        err_detail = (error_message or "").splitlines()[0] if error_message else ""
        parts.append(
            f"⚠️ La ejecución falló ({err_head}) y la transacción SQL fue revertida: {err_detail}".strip()
        )
    elif transaction_state == "rolled_back":
        parts.append("⚠️ Transacción revertida (ROLLBACK): los cambios no se guardaron en base de datos.")

    return "\n\n".join(parts)


def detect_relational_impact(record, operation, changed_fields=None):
    """Detecta si otros registros relacionados se ven afectados por una eliminación o cambio clave."""
    if operation == "unlink":
        pass
    elif operation == "write":
        if not changed_fields or not (set(changed_fields) & KEY_IMPACT_FIELDS):
            return False
    else:
        return False

    try:
        ref_fields = record.env["audit.rule"].sudo()._get_referencing_m2o_fields(record._name)
    except Exception:
        return False

    if not ref_fields:
        return False

    findings = []
    for ref_model_name, fname, fdesc, on_delete in ref_fields[:20]:
        if ref_model_name not in record.env:
            continue
        try:
            ref_model = record.env[ref_model_name].sudo()
            if ref_model.is_transient():
                continue
            count = ref_model.search_count([(fname, "=", record.id)])
            if not count:
                continue
            samples = ref_model.search([(fname, "=", record.id)], limit=5)
            sample_names = ", ".join(s.display_name or f"#{s.id}" for s in samples)
            if count > 5:
                sample_names += f" (+{count - 5} más)"
            model_label = ref_model._description or ref_model_name
            if operation == "unlink":
                if on_delete == "cascade":
                    effect = "se eliminarán en cascada"
                elif on_delete == "restrict":
                    effect = "bloquean la eliminación mientras existan"
                else:
                    effect = "perderán la referencia (campo quedará vacío)"
            else:
                changed_txt = ", ".join(sorted(set(changed_fields) & KEY_IMPACT_FIELDS))
                effect = f"dependen de este registro y pueden verse afectados por el cambio en ({changed_txt})"
            findings.append(
                f"• {count} registro(s) en «{model_label}» ({ref_model_name}.{fname} / {fdesc}) "
                f"{effect}: {sample_names}."
            )
        except Exception:
            continue

    if not findings:
        return False
    return "Registros relacionados afectados:\n" + "\n".join(findings)


_SPANISH_WEEKDAYS = (
    "lunes",
    "martes",
    "miércoles",
    "jueves",
    "viernes",
    "sábado",
    "domingo",
)
_SPANISH_MONTHS = (
    "",
    "enero",
    "febrero",
    "marzo",
    "abril",
    "mayo",
    "junio",
    "julio",
    "agosto",
    "septiembre",
    "octubre",
    "noviembre",
    "diciembre",
)

_CRITICAL_MODELS = frozenset({
    "account.move",
    "account.payment",
    "res.users",
    "res.groups",
    "ir.rule",
    "stock.quant",
})
_HIGH_MODELS = frozenset({
    "sale.order",
    "purchase.order",
    "stock.picking",
    "hr.employee",
    "pos.order",
})
_CRITICAL_FIELDS = frozenset({
    "state",
    "payment_state",
    "amount_total",
    "amount_untaxed",
    "price_unit",
    "price_subtotal",
    "credit_limit",
    "debit",
    "credit",
    "balance",
    "account_id",
    "journal_id",
    "group_ids",
    "active",
})
_MONETARY_KEYWORDS = (
    "amount",
    "price",
    "cost",
    "total",
    "subtotal",
    "credit",
    "debit",
    "balance",
    "tax",
    "discount",
    "salary",
    "wage",
)


def classify_functional_area(model_name):
    """Clasifica el modelo técnico en un área funcional legible en español."""
    m = model_name or ""
    if m.startswith("account."):
        return "Contabilidad y Finanzas"
    if m.startswith(("sale.", "crm.")):
        return "Ventas y CRM"
    if m.startswith("purchase."):
        return "Compras"
    if m.startswith(("stock.", "mrp.")):
        return "Inventario y Logística"
    if m.startswith("pos."):
        return "Punto de Venta"
    if m.startswith("hr."):
        return "Recursos Humanos"
    if m in ("res.users", "res.groups", "base.automation") or m.startswith("ir."):
        return "Configuración y Seguridad"
    if m == "res.partner":
        return "Contactos y Relaciones Comerciales"
    if m.startswith("x_consignment"):
        return "Consignación y Operaciones"
    return "Operaciones Generales"


def classify_severity(operation, model_name, transaction_state="committed", changed_fields=None):
    """Determina la severidad (low, medium, high, critical) del evento de auditoría."""
    m = model_name or ""
    fields_set = set(changed_fields or [])
    if (
        operation == "unlink"
        or transaction_state in ("rolled_back", "error")
        or m in _CRITICAL_MODELS
        or bool(fields_set & _CRITICAL_FIELDS)
    ):
        return "critical"
    if operation == "automation" or m in _HIGH_MODELS or m.startswith("x_consignment"):
        return "high"
    if operation == "write":
        return "medium"
    return "low"


def detect_monetary_fields(lines):
    """Devuelve las etiquetas de campos monetarios o de precios/importes modificados."""
    monetary = []
    for line in lines or []:
        if isinstance(line, dict):
            fname = line.get("field_name") or ""
            ftype = line.get("field_type") or ""
            fdesc = line.get("field_description") or fname
        else:
            fname = line.field_name or ""
            ftype = line.field_type or ""
            fdesc = line.field_description or fname
        low = fname.lower()
        if ftype == "monetary" or any(kw in low for kw in _MONETARY_KEYWORDS):
            monetary.append(f"{fdesc} ({fname})")
    return monetary


def format_spanish_full_datetime(dt):
    """Devuelve (fecha_larga, hora_utc, fecha_corta_utc) sin depender de locale del SO."""
    if not dt:
        dt = fields.Datetime.now()
    if isinstance(dt, str):
        dt = fields.Datetime.to_datetime(dt)
    weekday = _SPANISH_WEEKDAYS[dt.weekday()]
    month = _SPANISH_MONTHS[dt.month]
    long_date = f"{weekday} {dt.day} de {month} de {dt.year}"
    time_utc = dt.strftime("%H:%M:%S horas (UTC)")
    short_utc = dt.strftime("%d/%m/%Y %H:%M:%S UTC")
    return long_date, time_utc, short_utc


def _filter_report_lines(lines, operation):
    """Filtra líneas técnicas/vacías y prioriza los campos de negocio para el informe."""
    if not lines:
        return [], 0
    priority_map = {fname: idx for idx, fname in enumerate(_PRIORITY_DISPLAY_FIELDS)}
    filtered = []
    for ln in lines:
        if operation in ("create", "unlink"):
            if is_technical_noise_field(ln.field_name, ln.field_type):
                continue
            val = ln.new_value if operation == "create" else ln.old_value
            if not is_meaningful_display_value(val):
                continue
        filtered.append(ln)
    if not filtered and lines:
        filtered = [ln for ln in lines if not is_technical_noise_field(ln.field_name, ln.field_type)]
    filtered.sort(key=lambda ln: (priority_map.get(ln.field_name, 999), ln.id))
    limit = 12 if operation == "write" else 8
    total = len(filtered)
    return filtered[:limit], max(0, total - limit)


def render_formal_audit_report_html(log, live_exists=False, model_label=None):
    """Genera el HTML estructurado de 4 secciones del Informe Formal de Auditoría."""
    esc = html.escape
    long_date, time_utc, short_utc = format_spanish_full_datetime(log.event_date)

    op_meta = {
        "create": ("Creación de Registro", "creación", "text-bg-success"),
        "write": ("Modificación de Registro", "modificación", "text-bg-warning"),
        "unlink": ("Eliminación de Registro", "eliminación", "text-bg-danger"),
        "automation": ("Ejecución de Automatización", "automatización", "text-bg-info"),
    }
    op_badge_lbl, op_verb, op_badge_cls = op_meta.get(
        log.operation, ("Operación Auditada", log.operation or "operación", "text-bg-secondary")
    )

    sev_meta = {
        "critical": ("Crítica", "text-bg-danger"),
        "high": ("Alta", "text-bg-warning"),
        "medium": ("Media", "text-bg-info"),
        "low": ("Baja", "text-bg-secondary"),
    }
    sev_lbl, sev_badge_cls = sev_meta.get(log.severity or "medium", ("Media", "text-bg-info"))

    user_name = esc(log.user_id.name if log.user_id else "Sistema")
    user_login = esc(log.user_id.login if log.user_id and log.user_id.login else "system")
    company_name = esc(log.company_id.name if log.company_id else "Compañía principal")
    res_name = esc(log.res_name or f"#{log.res_id}")
    model_tech = esc(log.model_name or "")
    model_lbl = esc(model_label or log.model_id.name or log.model_name or "Registro")
    area = esc(log.functional_area or classify_functional_area(log.model_name))

    trigger_note = ""
    if log.origin == "automation":
        auto_name = esc(log.automation_name or (log.automation_id.name if log.automation_id else "Regla"))
        trigger_note = (
            f" mediante la regla de automatización «<strong>{auto_name}</strong>» "
            f"(duración: {log.duration_ms:.2f} ms)"
        )

    tx_badge_html = ""
    if log.transaction_state == "rolled_back":
        tx_badge_html = '<span class="badge rounded-pill text-bg-warning">Transacción Revertida (ROLLBACK)</span>'
    elif log.transaction_state == "error":
        tx_badge_html = '<span class="badge rounded-pill text-bg-danger">Error / Rollback SQL</span>'

    # Sección 1
    sec1 = (
        f"<p class=\"mb-3\"><strong>1. Constancia del evento y responsable:</strong> "
        f"Se deja constancia formal de que el día <strong>{esc(long_date)}</strong>, a las <strong>{esc(time_utc)}</strong>, "
        f"el usuario <strong>{user_name}</strong> (identificado en el sistema con el acceso "
        f"<strong>{user_login}</strong>), actuando dentro de la compañía <strong>{company_name}</strong>, "
        f"ejecutó una operación de <strong>{esc(op_verb)}</strong> sobre el registro «<strong>{res_name}</strong>» "
        f"(identificador interno <strong>#{log.res_id}</strong>), perteneciente al modelo "
        f"<strong>{model_lbl}</strong> ({model_tech}), clasificado dentro del área funcional de "
        f"<strong>{area}</strong>{trigger_note}.</p>"
    )

    # Sección 2
    if log.operation == "unlink":
        if log.is_restored and log.restored_res_id:
            status_txt = (
                f"El registro original «<strong>{res_name}</strong>» (ID #{log.res_id}) fue eliminado en este evento "
                f"y posteriormente restaurado con el identificador interno <strong>#{log.restored_res_id}</strong>."
            )
        else:
            status_txt = (
                f"Al momento de consultar este informe, el registro original «<strong>{res_name}</strong>» "
                f"(ID #{log.res_id}) ya no se encuentra presente en la base de datos, producto de la eliminación "
                f"registrada en este evento."
            )
    elif live_exists:
        status_txt = (
            f"Al momento de consultar este informe, el registro «<strong>{res_name}</strong>» "
            f"(ID #{log.res_id}) continúa vigente y presente en la base de datos."
        )
    else:
        status_txt = (
            f"Al momento de consultar este informe, el registro original «<strong>{res_name}</strong>» "
            f"(ID #{log.res_id}) ya no se encuentra presente en la base de datos, lo cual indica que fue eliminado "
            f"en una operación posterior a la fecha de este evento."
        )
    sec2 = f"<p class=\"mb-3\"><strong>2. Situación y contexto del registro afectado:</strong> {status_txt}</p>"

    # Sección 3
    all_lines = log.line_ids
    shown_lines, omitted_count = _filter_report_lines(all_lines, log.operation)
    if log.origin == "automation":
        affected = esc(log.res_ids_text or str(log.res_id))
        err_html = ""
        if log.error_message:
            first_line = esc((log.error_message or "").splitlines()[0])
            err_html = (
                f"<li class=\"text-danger\">Error capturado ({esc(log.error_type or 'Error')}): "
                f"{first_line}</li>"
            )
        sec3 = (
            f"<div class=\"mb-3\"><strong>3. Relación detallada de las acciones y cambios realizados:</strong> "
            f"Se ejecutó la automatización «<strong>{esc(log.automation_name or 'Automatización')}</strong>» "
            f"sobre los IDs afectados ({affected}), completando la llamada en "
            f"<strong>{log.duration_ms:.2f} ms</strong>."
            f"<ol class=\"mt-2 mb-0 ps-4\">"
            f"<li>Estado final de la transacción SQL: <strong>{esc(dict(log._fields['transaction_state'].selection).get(log.transaction_state, log.transaction_state))}</strong>.</li>"
            f"{err_html}</ol></div>"
        )
    elif shown_lines:
        items_html = []
        for ln in shown_lines:
            lbl = esc(ln.field_description or ln.field_name)
            fname = esc(ln.field_name)
            old_v = esc(ln.old_value or "vacío")
            new_v = esc(ln.new_value or "vacío")
            if log.operation == "write":
                items_html.append(
                    f"<li class=\"mb-1\">En el campo <strong>{lbl}</strong> ({fname}), "
                    f"el usuario cambió el valor anterior «<strong>{old_v}</strong>» por el nuevo valor "
                    f"«<strong>{new_v}</strong>».</li>"
                )
            elif log.operation == "create":
                items_html.append(
                    f"<li class=\"mb-1\">En el campo <strong>{lbl}</strong> ({fname}), "
                    f"el usuario registró el valor inicial «<strong>{new_v}</strong>».</li>"
                )
            else:
                items_html.append(
                    f"<li class=\"mb-1\">En el campo <strong>{lbl}</strong> ({fname}), "
                    f"el registro conservaba el valor «<strong>{old_v}</strong>» antes de su eliminación.</li>"
                )
        extra_note = ""
        if omitted_count:
            extra_note = (
                f"<div class=\"small text-muted mt-1 ps-3\">… y {omitted_count} campo(s) adicional(es) "
                f"disponibles en la pestaña <strong>Detalle de Cambios</strong>.</div>"
            )
        total_n = len(shown_lines)
        count_txt = "1 campo" if total_n == 1 else f"{total_n} campos"
        sec3 = (
            f"<div class=\"mb-3\"><strong>3. Relación detallada de las acciones y cambios realizados:</strong> "
            f"Durante la ejecución de esta operación el usuario afectó un total de "
            f"<strong>{count_txt}</strong> del registro, efectuando puntualmente lo siguiente:"
            f"<ol class=\"mt-2 mb-0 ps-4\">{''.join(items_html)}</ol>{extra_note}</div>"
        )
    else:
        sec3 = (
            f"<p class=\"mb-3\"><strong>3. Relación detallada de las acciones y cambios realizados:</strong> "
            f"Durante la ejecución de esta operación el usuario afectó un total de <strong>0 campos</strong> "
            f"principales rastreados.</p>"
        )

    # Sección 4
    sev_rationales = {
        "critical": "por tratarse de una acción de alto impacto sobre la integridad contable, operativa o de seguridad del sistema que requiere revisión prioritaria",
        "high": "por involucrar un proceso operativo sensible o una regla de automatización que amerita verificación oportuna",
        "medium": "por corresponder a una modificación operativa estándar dentro del flujo normal del sistema",
        "low": "por tratarse de un movimiento operativo rutinario de bajo riesgo",
    }
    sev_rationale = sev_rationales.get(log.severity or "medium", sev_rationales["medium"])

    monetary_list = detect_monetary_fields(shown_lines)
    if monetary_list:
        mon_txt = (
            f"Se identificaron alteraciones directas sobre campos catalogados de precio o importe monetario "
            f"(<strong>{esc(', '.join(monetary_list))}</strong>) durante la ejecución de este evento."
        )
    else:
        mon_txt = (
            "No se identificaron alteraciones directas sobre campos catalogados de precio o importe monetario "
            "durante la ejecución de este evento."
        )

    dt_obj = log.event_date
    if isinstance(dt_obj, str):
        dt_obj = fields.Datetime.to_datetime(dt_obj)
    local_dt = dt_obj
    if dt_obj:
        try:
            local_dt = fields.Datetime.context_timestamp(log, dt_obj)
        except Exception:
            local_dt = dt_obj
    if local_dt and 8 <= local_dt.hour < 18:
        schedule_txt = "La actividad fue realizada dentro del horario laboral ordinario configurado en el sistema."
    else:
        schedule_txt = "La actividad fue realizada fuera del horario laboral ordinario configurado en el sistema."

    impact_extra = ""
    if log.impact_summary:
        impact_lines = esc(log.impact_summary).replace("\n", "<br/>")
        impact_extra = f"<div class=\"mt-2 p-2 border rounded bg-body-tertiary small\">{impact_lines}</div>"

    rollback_extra = ""
    if log.transaction_state in ("rolled_back", "error"):
        rollback_extra = (
            " <strong>Nota de transacción:</strong> la transacción SQL principal fue revertida (ROLLBACK), "
            "por lo que este evento se conservó mediante el mecanismo de auditoría autónoma."
        )

    sec4 = (
        f"<div class=\"mb-0\"><strong>4. Evaluación de impacto y control interno:</strong> "
        f"De acuerdo con las reglas de auditoría vigentes, este evento ha sido clasificado con un nivel de severidad "
        f"<strong>{esc(sev_lbl)}</strong>, {esc(sev_rationale)}. {mon_txt} {schedule_txt}"
        f"{rollback_extra}{impact_extra}</div>"
    )

    return (
        f"<div class=\"mb-2 d-flex justify-content-between align-items-center\">"
        f"<span class=\"fw-semibold text-body\">Informe formal de auditoría &middot; Folio #{log.id} "
        f"<span class=\"text-muted fw-normal small ms-1\">4 secciones</span></span>"
        f"</div>"
        f"<div class=\"o_audit_formal_report border rounded-3 p-4 bg-view text-body\" "
        f"style=\"border-top: 4px solid #714B67 !important; font-size: 13.5px; line-height: 1.65;\">"
        f"<div class=\"text-uppercase fw-bold small text-muted mb-2\" style=\"letter-spacing: 0.4px;\">"
        f"INFORME FORMAL DE AUDITORÍA DE ACTIVIDAD &middot; FOLIO #{log.id} &middot; {esc(short_utc)}"
        f"</div>"
        f"<div class=\"d-flex flex-wrap gap-2 mb-3\">"
        f"<span class=\"badge rounded-pill {op_badge_cls}\">{esc(op_badge_lbl)}</span>"
        f"<span class=\"badge rounded-pill {sev_badge_cls}\">Severidad: {esc(sev_lbl)}</span>"
        f"{tx_badge_html}"
        f"</div>"
        f"{sec1}{sec2}{sec3}{sec4}"
        f"</div>"
    )


def _flush_buffer(registry, payloads, rolled_back=False):
    """Vuelca el buffer de auditoría en un cursor autónomo de PostgreSQL."""
    if not payloads:
        return
    batch = list(payloads)
    payloads.clear()

    if rolled_back:
        rollback_note = "La transacción SQL principal fue revertida (ROLLBACK)."
        for item in batch:
            if item.get("transaction_state") == "committed":
                item["transaction_state"] = "rolled_back"
                prev_msg = item.get("error_message") or ""
                item["error_message"] = f"{rollback_note}\n{prev_msg}".strip()
                prev_narr = item.get("narrative_summary") or ""
                rb_line = "⚠️ Transacción revertida (ROLLBACK): los cambios no se guardaron en base de datos."
                if rb_line not in prev_narr:
                    item["narrative_summary"] = f"{prev_narr}\n\n{rb_line}".strip()

    try:
        with registry.cursor() as audit_cr:
            audit_env = api.Environment(
                audit_cr,
                SUPERUSER_ID,
                {"audit_internal_write": True, "skip_audit": True},
            )
            audit_env["audit.log"].create(batch)
            audit_cr.commit()
    except Exception:
        _logger.exception("Error al persistir registros de auditoría en cursor autónomo.")


def enqueue_autonomous_log(env, payload):
    """Encola un payload para persistirse en postcommit o postrollback en cursor propio."""
    postcommit = env.cr.postcommit
    buffer = postcommit.data.setdefault("audit_trail_pro_buffer", [])
    buffer.append(payload)

    if not postcommit.data.get("audit_trail_pro_hooks_registered"):
        postcommit.data["audit_trail_pro_hooks_registered"] = True
        registry = env.registry
        postcommit.add(lambda: _flush_buffer(registry, buffer, rolled_back=False))
        env.cr.postrollback.add(lambda: _flush_buffer(registry, buffer, rolled_back=True))
