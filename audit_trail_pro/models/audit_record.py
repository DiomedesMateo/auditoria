from odoo import api, fields, models
from odoo.exceptions import UserError

from .audit_transaction import classify_functional_area, classify_severity


class AuditRecord(models.Model):
    """Expediente único de auditoría por registro (agrupa todos sus movimientos)."""

    _name = "audit.record"
    _description = "Expediente de Auditoría"
    _order = "last_event_date desc, id desc"

    name = fields.Char(string="Expediente", required=True, index=True)
    model_name = fields.Char(string="Modelo técnico", required=True, index=True, readonly=True)
    model_id = fields.Many2one(
        comodel_name="ir.model",
        string="Modelo",
        ondelete="set null",
        index=True,
        readonly=True,
    )
    res_id = fields.Integer(string="ID Actual", index=True, readonly=True)
    previous_res_ids = fields.Char(string="IDs Anteriores", readonly=True)
    res_name = fields.Char(string="Nombre del Registro", readonly=True)
    record_state = fields.Selection(
        selection=[
            ("active", "Activo"),
            ("deleted", "Eliminado"),
            ("restored", "Restaurado"),
        ],
        string="Estado del Registro",
        default="active",
        required=True,
        index=True,
        readonly=True,
    )
    first_event_date = fields.Datetime(string="Primer Evento", readonly=True)
    last_event_date = fields.Datetime(string="Último Evento", index=True, readonly=True)
    last_user_id = fields.Many2one(
        comodel_name="res.users",
        string="Último Usuario",
        ondelete="set null",
        readonly=True,
    )
    last_operation = fields.Selection(
        selection=[
            ("create", "Crear"),
            ("write", "Modificar"),
            ("unlink", "Eliminar"),
            ("automation", "Automatización"),
        ],
        string="Última Operación",
        readonly=True,
    )
    last_transaction_state = fields.Selection(
        selection=[
            ("committed", "Confirmado"),
            ("rolled_back", "Revertido (Rollback)"),
            ("error", "Error / Rollback"),
        ],
        string="Último Estado",
        readonly=True,
    )
    last_narrative = fields.Text(string="Resumen del Último Evento", readonly=True)
    last_impact = fields.Text(string="Último Impacto Detectado", readonly=True)
    last_severity = fields.Selection(
        selection=[
            ("low", "Baja"),
            ("medium", "Media"),
            ("high", "Alta"),
            ("critical", "Crítica"),
        ],
        string="Severidad",
        readonly=True,
        index=True,
    )
    last_log_id = fields.Many2one(
        comodel_name="audit.log",
        string="Último Evento",
        ondelete="set null",
        readonly=True,
    )
    formal_report_html = fields.Html(
        string="Informe formal del último evento",
        compute="_compute_formal_report_html",
        sanitize=False,
    )
    log_ids = fields.One2many(
        comodel_name="audit.log",
        inverse_name="record_id",
        string="Línea de Tiempo de Eventos",
        readonly=True,
    )
    last_unlink_log_id = fields.Many2one(
        comodel_name="audit.log",
        string="Última Eliminación",
        ondelete="set null",
        readonly=True,
    )
    can_restore = fields.Boolean(
        string="Puede Restaurarse",
        compute="_compute_can_restore",
    )

    event_count = fields.Integer(string="Eventos", compute="_compute_event_counts")
    create_count = fields.Integer(string="Creaciones", compute="_compute_event_counts")
    write_count = fields.Integer(string="Modificaciones", compute="_compute_event_counts")
    unlink_count = fields.Integer(string="Eliminaciones", compute="_compute_event_counts")
    automation_count = fields.Integer(string="Automatizaciones", compute="_compute_event_counts")
    rollback_error_count = fields.Integer(string="Rollbacks / Errores", compute="_compute_event_counts")

    def _compute_can_restore(self):
        for rec in self:
            unlink_log = rec.last_unlink_log_id
            rec.can_restore = bool(
                rec.record_state == "deleted"
                and unlink_log
                and unlink_log.snapshot_json
                and not unlink_log.is_restored
            )

    def _compute_formal_report_html(self):
        for rec in self:
            rec.formal_report_html = rec.last_log_id.formal_report_html if rec.last_log_id else False

    def _compute_event_counts(self):
        for rec in self:
            rec.event_count = 0
            rec.create_count = 0
            rec.write_count = 0
            rec.unlink_count = 0
            rec.automation_count = 0
            rec.rollback_error_count = 0
        if not self.ids:
            return
        groups = self.env["audit.log"].sudo()._read_group(
            [("record_id", "in", self.ids)],
            ["record_id", "operation", "origin", "transaction_state"],
            ["__count"],
        )
        for dossier, op, origin, tx_state, count in groups:
            if not dossier:
                continue
            dossier.event_count += count
            if op == "create":
                dossier.create_count += count
            elif op == "write":
                dossier.write_count += count
            elif op == "unlink":
                dossier.unlink_count += count
            if origin == "automation":
                dossier.automation_count += count
            if tx_state in ("rolled_back", "error"):
                dossier.rollback_error_count += count

    def write(self, vals):
        if not self.env.context.get("audit_internal_write"):
            raise UserError("Los expedientes de auditoría son inmutables y no pueden modificarse.")
        return super().write(vals)

    def unlink(self):
        if not self.env.context.get("audit_allow_purge"):
            raise UserError("Los expedientes de auditoría son inmutables y no pueden eliminarse manualmente.")
        return super().unlink()

    @api.model
    def _build_dossier_title(self, model_name, res_id, res_name):
        label = res_name or f"#{res_id}"
        return f"[{model_name} #{res_id}] {label}"

    @api.model
    def _find_or_create_for_log(self, vals):
        if vals.get("record_id"):
            dossier = self.browse(vals["record_id"]).exists()
            if dossier:
                return dossier
        target_id = self.env.context.get("audit_target_record_id")
        if target_id:
            dossier = self.browse(target_id).exists()
            if dossier:
                return dossier

        model_name = vals.get("model_name")
        res_id = vals.get("res_id") or 0
        if not model_name or not res_id:
            return self.browse()

        dossier = self.sudo().search(
            [("model_name", "=", model_name), ("res_id", "=", res_id)],
            limit=1,
        )
        if dossier:
            return dossier

        res_name = vals.get("res_name") or f"#{res_id}"
        return self.sudo().with_context(audit_internal_write=True, skip_audit=True).create({
            "name": self._build_dossier_title(model_name, res_id, res_name),
            "model_name": model_name,
            "model_id": vals.get("model_id") or False,
            "res_id": res_id,
            "res_name": res_name,
            "record_state": "active",
            "first_event_date": vals.get("event_date") or fields.Datetime.now(),
            "last_event_date": vals.get("event_date") or fields.Datetime.now(),
        })

    def _sync_from_log(self, log):
        self.ensure_one()
        display_name = log.res_name or self.res_name or f"#{self.res_id}"
        vals = {
            "res_name": display_name,
            "name": self._build_dossier_title(self.model_name, self.res_id, display_name),
            "last_event_date": log.event_date or fields.Datetime.now(),
            "last_user_id": log.user_id.id or False,
            "last_operation": log.operation,
            "last_transaction_state": log.transaction_state,
            "last_narrative": log.narrative_summary or log.name,
            "last_log_id": log.id,
            "last_severity": log.severity,
        }
        if not self.first_event_date:
            vals["first_event_date"] = log.event_date or fields.Datetime.now()
        if log.impact_summary:
            vals["last_impact"] = log.impact_summary
        if log.operation == "unlink" and log.transaction_state == "committed":
            vals["record_state"] = "deleted"
            vals["last_unlink_log_id"] = log.id
        elif log.operation == "create":
            if self.record_state == "deleted":
                vals["record_state"] = "restored"
            elif not self.first_event_date:
                vals["record_state"] = "active"
        self.sudo().with_context(audit_internal_write=True, skip_audit=True).write(vals)

    def _register_restored_id(self, new_res_id):
        self.ensure_one()
        prev_list = [p.strip() for p in (self.previous_res_ids or "").split(",") if p.strip()]
        if self.res_id and str(self.res_id) not in prev_list and self.res_id != new_res_id:
            prev_list.append(str(self.res_id))
        self.sudo().with_context(audit_internal_write=True, skip_audit=True).write({
            "previous_res_ids": ", ".join(prev_list) if prev_list else False,
            "res_id": new_res_id,
            "record_state": "restored",
            "name": self._build_dossier_title(self.model_name, new_res_id, self.res_name),
        })

    def action_open_source_record(self):
        self.ensure_one()
        if not self.model_name or self.model_name not in self.env or not self.res_id:
            raise UserError("El registro origen no está disponible.")
        target = self.env[self.model_name].browse(self.res_id).exists()
        if not target:
            raise UserError("El registro origen ya no existe en la base de datos (fue eliminado).")
        return {
            "type": "ir.actions.act_window",
            "name": target.display_name or self.model_name,
            "res_model": self.model_name,
            "res_id": target.id,
            "view_mode": "form",
            "target": "current",
        }

    def _action_open_filtered_logs(self, title, extra_domain=None):
        self.ensure_one()
        domain = [("record_id", "=", self.id)]
        if extra_domain:
            domain.extend(extra_domain)
        return {
            "type": "ir.actions.act_window",
            "name": f"{title} — {self.res_name or self.model_name}",
            "res_model": "audit.log",
            "view_mode": "list,form",
            "domain": domain,
        }

    def action_view_all_events(self):
        return self._action_open_filtered_logs("Todos los eventos")

    def action_view_writes(self):
        return self._action_open_filtered_logs("Modificaciones", [("operation", "=", "write")])

    def action_view_unlinks(self):
        return self._action_open_filtered_logs("Eliminaciones", [("operation", "=", "unlink")])

    def action_view_automations(self):
        return self._action_open_filtered_logs("Automatizaciones", [("origin", "=", "automation")])

    def action_view_rollbacks_errors(self):
        return self._action_open_filtered_logs(
            "Rollbacks y Errores",
            [("transaction_state", "in", ("rolled_back", "error"))],
        )

    def action_restore_record(self):
        self.ensure_one()
        if not self.last_unlink_log_id:
            raise UserError("No hay ningún evento de eliminación restaurable en este expediente.")
        return self.last_unlink_log_id.action_restore_record()

    def action_print_formal_report(self):
        self.ensure_one()
        if not self.last_log_id:
            raise UserError("Este expediente aún no tiene eventos registrados.")
        return self.last_log_id.action_print_formal_report()

    @api.model
    def _backfill_orphan_logs(self):
        all_missing_area = self.env["audit.log"].sudo().search(
            [("functional_area", "=", False)]
        )
        for log in all_missing_area:
            changed = log.line_ids.mapped("field_name")
            log.sudo().with_context(audit_internal_write=True, skip_audit=True).write({
                "functional_area": classify_functional_area(log.model_name),
                "severity": classify_severity(
                    log.operation,
                    log.model_name,
                    transaction_state=log.transaction_state,
                    changed_fields=changed,
                ),
            })

        orphans = self.env["audit.log"].sudo().search(
            [("record_id", "=", False), ("model_name", "!=", False), ("res_id", ">", 0)],
            order="event_date asc, id asc",
        )
        for log in orphans:
            dossier = self._find_or_create_for_log({
                "model_name": log.model_name,
                "model_id": log.model_id.id,
                "res_id": log.res_id,
                "res_name": log.res_name,
                "event_date": log.event_date,
            })
            if dossier:
                log.sudo().with_context(audit_internal_write=True, skip_audit=True).write({
                    "record_id": dossier.id,
                })
                dossier._sync_from_log(log)
                if log.is_restored and log.restored_res_id:
                    dossier._register_restored_id(log.restored_res_id)

        dossiers_without_last = self.sudo().search([("last_log_id", "=", False)])
        for dossier in dossiers_without_last:
            latest = self.env["audit.log"].sudo().search(
                [("record_id", "=", dossier.id)],
                order="event_date desc, id desc",
                limit=1,
            )
            if latest:
                dossier._sync_from_log(latest)
