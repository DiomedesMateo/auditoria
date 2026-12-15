import time
import traceback

from odoo import fields, models

from .audit_transaction import (
    build_narrative_summary,
    classify_functional_area,
    classify_severity,
    enqueue_autonomous_log,
    extract_http_metadata,
)


class BaseAutomationAudit(models.Model):
    """Permite seleccionar qué reglas de automatización auditar con persistencia ante rollback."""

    _inherit = "base.automation"

    audit_enabled = fields.Boolean(
        string="Auditar ejecución",
        default=False,
        help=(
            "Si está activo, cada ejecución de esta automatización se registrará en "
            "Audit Trail Pro usando persistencia autónoma (sobrevive a ROLLBACK SQL)."
        ),
    )
    audit_log_count = fields.Integer(
        string="Registros de auditoría",
        compute="_compute_audit_log_count",
    )

    def _compute_audit_log_count(self):
        counts = dict(
            self.env["audit.log"].sudo()._read_group(
                [("automation_id", "in", self.ids)],
                ["automation_id"],
                ["__count"],
            )
        )
        for rule in self:
            rule.audit_log_count = counts.get(rule, 0)

    def action_view_audit_logs(self):
        self.ensure_one()
        return {
            "type": "ir.actions.act_window",
            "name": f"Auditoría: {self.name}",
            "res_model": "audit.log",
            "view_mode": "list,form",
            "domain": [("automation_id", "=", self.id)],
        }

    def _build_automation_payload(self, records, start_ts, state, error_type=False, error_msg=False):
        elapsed_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
        method, path, remote_ip = extract_http_metadata()
        rec_ids = records.ids if records else []
        first_id = rec_ids[0] if rec_ids else 0
        if records and len(records) == 1:
            res_name = records.display_name
        elif rec_ids:
            res_name = f"{len(rec_ids)} registros ({records[0].display_name}...)"
        else:
            res_name = False
        model_name = self.model_id.model or (records._name if records else False)
        user_name = self.env.user.name or self.env.user.login
        narrative = build_narrative_summary(
            operation="automation",
            origin="automation",
            user_name=user_name,
            model_name=model_name or "",
            res_id=first_id,
            res_name=res_name,
            automation_name=self.name,
            transaction_state=state,
            error_type=error_type,
            error_message=error_msg,
            http_method=method,
            http_path=path,
            duration_ms=elapsed_ms,
            affected_count=len(rec_ids),
        )
        return {
            "name": f"Automatización: {self.name}",
            "user_id": self.env.uid,
            "company_id": self.env.company.id if self.env.company else False,
            "origin": "automation",
            "operation": "automation",
            "transaction_state": state,
            "model_name": model_name,
            "model_id": self.model_id.id or False,
            "res_id": first_id,
            "res_name": res_name,
            "res_ids_text": ", ".join(str(i) for i in rec_ids[:50]) if rec_ids else False,
            "automation_id": self.id,
            "automation_name": self.name,
            "duration_ms": elapsed_ms,
            "error_type": error_type,
            "error_message": error_msg,
            "http_method": method,
            "http_path": path,
            "remote_ip": remote_ip,
            "narrative_summary": narrative,
            "functional_area": classify_functional_area(model_name),
            "severity": classify_severity("automation", model_name, transaction_state=state),
        }

    def _process(self, records, domain_post=None):
        if not self.audit_enabled or self.env.context.get("skip_audit"):
            return super()._process(records, domain_post=domain_post)

        start_ts = time.monotonic()
        try:
            result = super()._process(records, domain_post=domain_post)
        except Exception as exc:
            tb = traceback.format_exc()
            payload = self._build_automation_payload(
                records,
                start_ts,
                state="error",
                error_type=type(exc).__name__,
                error_msg=f"{exc}\n\n{tb}".strip(),
            )
            enqueue_autonomous_log(self.env, payload)
            raise

        payload = self._build_automation_payload(records, start_ts, state="committed")
        enqueue_autonomous_log(self.env, payload)
        return result
