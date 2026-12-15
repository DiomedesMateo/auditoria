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
    "audit.rule",
    "ir.logging",
    "bus.bus",
    "bus.presence",
    "ir.cron.trigger",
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
