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

_MAX_M2M_ITEMS = 25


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
    if value is False or value is None:
        return ""
    ftype = field.type
    if ftype == "boolean":
        return "Sí" if value else "No"
    if ftype == "binary":
        size = len(value) if hasattr(value, "__len__") else 0
        return f"<Binario ({size} bytes)>"
    if ftype == "many2one":
        if hasattr(value, "id"):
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
