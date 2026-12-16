import logging

from odoo import SUPERUSER_ID, Command, api, models

from .audit_transaction import (
    FORBIDDEN_MODELS,
    build_narrative_summary,
    classify_functional_area,
    classify_severity,
    detect_relational_impact,
    enqueue_autonomous_log,
    extract_http_metadata,
    format_field_value,
    is_meaningful_display_value,
    is_technical_noise_field,
    serialize_record_snapshot,
)

_logger = logging.getLogger(__name__)


class BaseModelAuditHook(models.AbstractModel):
    """Hook global sobre 'base' para auditar operaciones CRUD configuradas en audit.rule."""

    _inherit = "base"

    def _audit_get_active_rule(self, operation):
        """Devuelve la regla activa si corresponde auditar esta operación; si no, None."""
        if (
            self._name in FORBIDDEN_MODELS
            or self.env.context.get("skip_audit")
            or self.env.context.get("install_mode")
            or "audit.rule" not in self.env.registry
        ):
            return None
        rule = self.env["audit.rule"].sudo()._get_rule_for_model(self._name)
        if not rule:
            return None
        if rule["ignore_superuser"] and self.env.uid == SUPERUSER_ID:
            return None
        if not rule.get(f"log_{operation}"):
            return None
        return rule

    def _audit_build_base_payload(
        self, rule, operation, res_id, res_name, lines, impact_summary=False
    ):
        method, path, remote_ip = extract_http_metadata()
        op_labels = {"create": "Creación", "write": "Modificación", "unlink": "Eliminación"}
        label = op_labels.get(operation, operation)
        display = res_name or f"#{res_id}"
        user_name = self.env.user.name or self.env.user.login
        is_restoring = bool(self.env.context.get("audit_restoring"))
        narrative = build_narrative_summary(
            operation=operation,
            origin="crud",
            user_name=user_name,
            model_name=self._name,
            res_id=res_id,
            res_name=res_name,
            lines=lines,
            http_method=method,
            http_path=path,
            is_restoring=is_restoring,
        )
        return {
            "name": f"{label} en {self._name}: {display}",
            "user_id": self.env.uid,
            "company_id": self.env.company.id if self.env.company else False,
            "origin": "crud",
            "operation": operation,
            "transaction_state": "committed",
            "model_name": self._name,
            "model_id": rule["model_id"],
            "res_id": res_id,
            "res_name": res_name or False,
            "res_ids_text": str(res_id) if res_id else False,
            "rule_id": rule["id"],
            "http_method": method,
            "http_path": path,
            "remote_ip": remote_ip,
            "narrative_summary": narrative,
            "impact_summary": impact_summary or False,
            "functional_area": classify_functional_area(self._name),
            "severity": classify_severity(
                operation,
                self._name,
                transaction_state="committed",
                changed_fields=[ln["field_name"] for ln in lines],
            ),
            "line_ids": [Command.create(line) for line in lines],
        }

    def _audit_dispatch_payloads(self, rule, payloads):
        if not payloads:
            return
        if rule["persist_on_rollback"]:
            for payload in payloads:
                enqueue_autonomous_log(self.env, payload)
        else:
            self.env["audit.log"].sudo().with_context(
                skip_audit=True, audit_internal_write=True
            ).create(payloads)

    @api.model_create_multi
    def create(self, vals_list):
        rule = self._audit_get_active_rule("create")
        records = super().create(vals_list)
        if not rule or not records:
            return records
        try:
            with self.env.cr.savepoint():
                excluded = rule["excluded_fields"]
                payloads = []
                pairs = (
                    zip(records, vals_list)
                    if len(records) == len(vals_list)
                    else ((rec, vals_list[0] if vals_list else {}) for rec in records)
                )
                for rec, vals in pairs:
                    lines = []
                    for fname in vals:
                        if fname in excluded or fname not in rec._fields:
                            continue
                        field = rec._fields[fname]
                        if not field.store:
                            continue
                        new_txt = format_field_value(rec, field, rec[fname])
                        lines.append({
                            "field_name": fname,
                            "field_description": field.string or fname,
                            "field_type": field.type,
                            "old_value": "",
                            "new_value": new_txt,
                        })
                    payloads.append(
                        self._audit_build_base_payload(
                            rule, "create", rec.id, rec.display_name, lines
                        )
                    )
                self._audit_dispatch_payloads(rule, payloads)
        except Exception:
            _logger.exception("Error auditando create() en modelo %s.", self._name)
        return records

    def write(self, vals):
        rule = self._audit_get_active_rule("write")
        if not rule or not self or not vals:
            return super().write(vals)

        excluded = rule["excluded_fields"]
        tracked_fields = [
            fname
            for fname in vals
            if fname not in excluded and fname in self._fields and self._fields[fname].store
        ]
        if not tracked_fields:
            return super().write(vals)

        snapshots = {}
        try:
            with self.env.cr.savepoint():
                for rec in self:
                    snapshots[rec.id] = {
                        fname: format_field_value(rec, rec._fields[fname], rec[fname])
                        for fname in tracked_fields
                    }
        except Exception:
            _logger.exception("Error tomando snapshot previo en write() de %s.", self._name)
            snapshots = {}

        res = super().write(vals)
        if not snapshots:
            return res

        try:
            with self.env.cr.savepoint():
                payloads = []
                for rec in self:
                    before = snapshots.get(rec.id, {})
                    lines = []
                    for fname in tracked_fields:
                        field = rec._fields[fname]
                        old_txt = before.get(fname, "")
                        new_txt = format_field_value(rec, field, rec[fname])
                        if old_txt != new_txt:
                            lines.append({
                                "field_name": fname,
                                "field_description": field.string or fname,
                                "field_type": field.type,
                                "old_value": old_txt,
                                "new_value": new_txt,
                            })
                    if lines:
                        changed_fnames = [ln["field_name"] for ln in lines]
                        impact = detect_relational_impact(rec, "write", changed_fields=changed_fnames)
                        payloads.append(
                            self._audit_build_base_payload(
                                rule, "write", rec.id, rec.display_name, lines, impact_summary=impact
                            )
                        )
                self._audit_dispatch_payloads(rule, payloads)
        except Exception:
            _logger.exception("Error auditando write() en modelo %s.", self._name)
        return res

    def unlink(self):
        rule = self._audit_get_active_rule("unlink")
        if not rule or not self:
            return super().unlink()

        snapshots = []
        try:
            with self.env.cr.savepoint():
                excluded = rule["excluded_fields"]
                stored_fields = [
                    (fname, field)
                    for fname, field in self._fields.items()
                    if fname not in excluded
                    and field.store
                    and not is_technical_noise_field(fname, field.type)
                ]
                for rec in self:
                    lines = []
                    for fname, field in stored_fields:
                        val_txt = format_field_value(rec, field, rec[fname])
                        if is_meaningful_display_value(val_txt):
                            lines.append({
                                "field_name": fname,
                                "field_description": field.string or fname,
                                "field_type": field.type,
                                "old_value": val_txt,
                                "new_value": "",
                            })
                    impact = detect_relational_impact(rec, "unlink")
                    snapshots.append(
                        (rec.id, rec.display_name, lines, serialize_record_snapshot(rec), impact)
                    )
        except Exception:
            _logger.exception("Error tomando snapshot previo en unlink() de %s.", self._name)
            snapshots = []

        res = super().unlink()

        if snapshots:
            try:
                with self.env.cr.savepoint():
                    payloads = []
                    for rec_id, res_name, lines, snapshot_json, impact in snapshots:
                        payload = self._audit_build_base_payload(
                            rule, "unlink", rec_id, res_name, lines, impact_summary=impact
                        )
                        payload["snapshot_json"] = snapshot_json
                        payloads.append(payload)
                    self._audit_dispatch_payloads(rule, payloads)
            except Exception:
                _logger.exception("Error auditando unlink() en modelo %s.", self._name)
        return res
