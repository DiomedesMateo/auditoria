import json
from datetime import timedelta

from odoo import Command, api, fields, models
from odoo.exceptions import AccessError, UserError, ValidationError

from .audit_transaction import (
    SNAPSHOT_SKIP_FIELDS,
    classify_functional_area,
    classify_severity,
    render_formal_audit_report_html,
)


class AuditLog(models.Model):
    """Cabecera inmutable de eventos de auditoría."""

    _name = "audit.log"
    _description = "Registro de Auditoría"
    _order = "event_date desc, id desc"

    name = fields.Char(string="Resumen", required=True, index=True)
    event_date = fields.Datetime(
        string="Fecha y hora",
        default=fields.Datetime.now,
        required=True,
        index=True,
    )
    user_id = fields.Many2one(
        comodel_name="res.users",
        string="Usuario",
        ondelete="set null",
        index=True,
    )
    company_id = fields.Many2one(
        comodel_name="res.company",
        string="Compañía",
        ondelete="set null",
        index=True,
    )
    origin = fields.Selection(
        selection=[
            ("crud", "Operación CRUD"),
            ("automation", "Regla de Automatización"),
        ],
        string="Origen",
        required=True,
        default="crud",
        index=True,
    )
    operation = fields.Selection(
        selection=[
            ("create", "Crear"),
            ("write", "Modificar"),
            ("unlink", "Eliminar"),
            ("automation", "Automatización"),
        ],
        string="Operación",
        required=True,
        index=True,
    )
    transaction_state = fields.Selection(
        selection=[
            ("committed", "Confirmado"),
            ("rolled_back", "Revertido (Rollback)"),
            ("error", "Error / Rollback"),
        ],
        string="Estado de transacción",
        default="committed",
        required=True,
        index=True,
    )
    model_name = fields.Char(string="Modelo técnico", index=True)
    model_id = fields.Many2one(
        comodel_name="ir.model",
        string="Modelo",
        ondelete="set null",
        index=True,
    )
    res_id = fields.Integer(string="ID de registro", index=True)
    res_name = fields.Char(string="Registro")
    res_ids_text = fields.Char(string="IDs afectados")
    rule_id = fields.Many2one(
        comodel_name="audit.rule",
        string="Regla CRUD",
        ondelete="set null",
        index=True,
    )
    automation_id = fields.Many2one(
        comodel_name="base.automation",
        string="Regla de automatización",
        ondelete="set null",
        index=True,
    )
    automation_name = fields.Char(string="Nombre de automatización")
    duration_ms = fields.Float(string="Duración (ms)", digits=(12, 2))
    error_type = fields.Char(string="Tipo de error")
    error_message = fields.Text(string="Detalle de error / Rollback")
    http_method = fields.Char(string="Método HTTP")
    http_path = fields.Char(string="Ruta HTTP")
    remote_ip = fields.Char(string="IP origen")
    line_ids = fields.One2many(
        comodel_name="audit.log.line",
        inverse_name="log_id",
        string="Detalle de campos",
    )
    snapshot_json = fields.Text(string="Snapshot de restauración (JSON)", readonly=True)
    is_restored = fields.Boolean(string="Restaurado", default=False, readonly=True, index=True)
    restored_res_id = fields.Integer(string="ID restaurado", readonly=True)
    restored_date = fields.Datetime(string="Fecha de restauración", readonly=True)
    restored_by_id = fields.Many2one(
        comodel_name="res.users",
        string="Restaurado por",
        readonly=True,
        ondelete="set null",
    )
    record_id = fields.Many2one(
        comodel_name="audit.record",
        string="Expediente",
        ondelete="cascade",
        index=True,
        readonly=True,
    )
    narrative_summary = fields.Text(
        string="Descripción detallada del evento",
        readonly=True,
    )
    impact_summary = fields.Text(
        string="Impacto en otros registros",
        readonly=True,
    )
    severity = fields.Selection(
        selection=[
            ("low", "Baja"),
            ("medium", "Media"),
            ("high", "Alta"),
            ("critical", "Crítica"),
        ],
        string="Severidad",
        default="medium",
        required=True,
        index=True,
        readonly=True,
    )
    functional_area = fields.Char(
        string="Área funcional",
        readonly=True,
    )
    formal_report_html = fields.Html(
        string="Informe formal de auditoría",
        compute="_compute_formal_report_html",
        sanitize=False,
    )

    def _compute_formal_report_html(self):
        for log in self:
            live_exists = False
            model_label = log.model_id.name or log.model_name
            if log.model_name and log.model_name in self.env:
                model_obj = self.env[log.model_name].sudo()
                model_label = log.model_id.name or model_obj._description or log.model_name
                if log.res_id:
                    try:
                        live_exists = bool(model_obj.browse(log.res_id).exists())
                    except Exception:
                        live_exists = False
            log.formal_report_html = render_formal_audit_report_html(
                log,
                live_exists=live_exists,
                model_label=model_label,
            )

    @api.model_create_multi
    def create(self, vals_list):
        RecordModel = self.env["audit.record"].sudo()
        for vals in vals_list:
            if not vals.get("functional_area"):
                vals["functional_area"] = classify_functional_area(vals.get("model_name"))
            if not vals.get("severity"):
                changed = [
                    cmd[2]["field_name"]
                    for cmd in (vals.get("line_ids") or [])
                    if isinstance(cmd, (list, tuple)) and len(cmd) == 3 and isinstance(cmd[2], dict)
                ]
                vals["severity"] = classify_severity(
                    vals.get("operation"),
                    vals.get("model_name"),
                    transaction_state=vals.get("transaction_state") or "committed",
                    changed_fields=changed,
                )
            if not vals.get("record_id") and vals.get("model_name") and vals.get("res_id"):
                dossier = RecordModel._find_or_create_for_log(vals)
                if dossier:
                    vals["record_id"] = dossier.id
        logs = super().create(vals_list)
        for log in logs:
            if log.record_id:
                log.record_id.sudo()._sync_from_log(log)
        return logs

    def write(self, vals):
        if not self.env.context.get("audit_internal_write"):
            raise UserError("Los registros de auditoría son inmutables y no pueden modificarse.")
        return super().write(vals)

    def unlink(self):
        if not self.env.context.get("audit_allow_purge"):
            raise UserError("Los registros de auditoría son inmutables y no pueden eliminarse manualmente.")
        return super().unlink()

    @api.model
    def _cron_purge_old_logs(self):
        raw_days = self.env["ir.config_parameter"].sudo().get_param(
            "audit_trail_pro.retention_days", default="0"
        )
        try:
            days = int(raw_days or 0)
        except ValueError:
            days = 0
        if days <= 0:
            return
        cutoff = fields.Datetime.now() - timedelta(days=days)
        old_logs = self.sudo().search([("event_date", "<", cutoff)])
        if old_logs:
            old_logs.with_context(audit_allow_purge=True).unlink()

    def _resolve_restored_parent_id(self, comodel_name, old_id):
        if not comodel_name or comodel_name not in self.env or not old_id:
            return False
        comodel = self.env[comodel_name].sudo()
        if comodel.browse(old_id).exists():
            return old_id
        restored_log = self.env["audit.log"].sudo().search(
            [
                ("model_name", "=", comodel_name),
                ("res_id", "=", old_id),
                ("operation", "=", "unlink"),
                ("is_restored", "=", True),
                ("restored_res_id", ">", 0),
            ],
            order="id desc",
            limit=1,
        )
        if restored_log and comodel.browse(restored_log.restored_res_id).exists():
            return restored_log.restored_res_id
        return False

    def _prepare_restore_values(self, target_model, raw_vals):
        create_vals = {}
        missing_required_parents = []
        for fname, val in raw_vals.items():
            if fname in SNAPSHOT_SKIP_FIELDS or fname not in target_model._fields:
                continue
            field = target_model._fields[fname]
            if not field.store or field.type in ("one2many", "binary"):
                continue
            if field.compute and not field.inverse:
                continue
            if field.type == "many2one":
                if val and isinstance(val, int):
                    resolved_id = self._resolve_restored_parent_id(field.comodel_name, val)
                    if resolved_id:
                        create_vals[fname] = resolved_id
                    elif field.required:
                        missing_required_parents.append(
                            (field.string or fname, field.comodel_name, val)
                        )
                elif not val:
                    create_vals[fname] = False
            elif field.type == "many2many":
                if isinstance(val, list) and val:
                    resolved_ids = []
                    for rel_id in val:
                        if isinstance(rel_id, int):
                            rid = self._resolve_restored_parent_id(field.comodel_name, rel_id)
                            if rid and rid not in resolved_ids:
                                resolved_ids.append(rid)
                    create_vals[fname] = [Command.set(resolved_ids)] if resolved_ids else [Command.clear()]
                else:
                    create_vals[fname] = [Command.clear()]
            else:
                create_vals[fname] = val
        return create_vals, missing_required_parents

    def _build_draft_fallback_vals(self, target_model, create_vals):
        draft_vals = dict(create_vals)
        changed = False
        for sfield in ("state", "x_state"):
            if sfield not in draft_vals or draft_vals.get(sfield) == "draft":
                continue
            field = target_model._fields.get(sfield)
            if not field or field.type != "selection":
                continue
            sel_vals = (
                field.get_values(self.env)
                if hasattr(field, "get_values")
                else [
                    k
                    for k, _ in (
                        field.selection(target_model)
                        if callable(field.selection)
                        else (field.selection or [])
                    )
                ]
            )
            if "draft" in sel_vals:
                draft_vals[sfield] = "draft"
                changed = True
        return draft_vals if changed else None

    def action_restore_record(self):
        self.ensure_one()
        if not self.env.user.has_group("audit_trail_pro.group_audit_manager"):
            raise AccessError(
                "Solo los Administradores de Auditoría pueden restaurar registros eliminados."
            )
        if self.operation != "unlink":
            raise UserError("Solo se pueden restaurar registros provenientes de una eliminación.")
        if not self.snapshot_json:
            raise UserError("Este evento no contiene un snapshot de restauración disponible.")
        if self.is_restored:
            raise UserError("Este registro eliminado ya fue restaurado anteriormente.")
        if not self.model_name or self.model_name not in self.env:
            raise UserError(f"El modelo '{self.model_name}' no está disponible en este entorno.")

        try:
            raw_vals = json.loads(self.snapshot_json)
        except ValueError as exc:
            raise UserError("El snapshot guardado no tiene un formato JSON válido.") from exc

        target_model = self.env[self.model_name]
        create_vals, missing_required_parents = self._prepare_restore_values(target_model, raw_vals)
        if missing_required_parents:
            missing_desc = ", ".join(
                f"«{lbl}» ({comodel} #{old_id})"
                for lbl, comodel, old_id in missing_required_parents
            )
            raise UserError(
                "No se puede restaurar este registro de forma aislada porque depende de registros "
                f"padre que también fueron eliminados y aún no existen: {missing_desc}.\n\n"
                "Restaure primero el registro padre correspondiente e intente nuevamente."
            )

        restore_ctx = {
            "audit_restoring": True,
            "audit_target_record_id": self.record_id.id if self.record_id else False,
            "skip_x_cons_sync": True,
            "tracking_disable": True,
            "mail_create_nolog": True,
            "mail_create_nosubscribe": True,
        }
        restored = None
        try:
            with self.env.cr.savepoint():
                restored = target_model.with_context(**restore_ctx).create(create_vals)
        except (UserError, ValidationError) as first_exc:
            draft_vals = self._build_draft_fallback_vals(target_model, create_vals)
            if not draft_vals:
                raise UserError(
                    f"Odoo bloqueó la restauración del registro ({self.model_name}): {first_exc}"
                ) from first_exc
            try:
                with self.env.cr.savepoint():
                    restored = target_model.with_context(**restore_ctx).create(draft_vals)
            except Exception as second_exc:
                raise UserError(
                    f"No se pudo restaurar el registro ({self.model_name}) ni siquiera en estado Borrador: {second_exc}"
                ) from second_exc
        except Exception as exc:
            raise UserError(
                f"No se pudo restaurar el registro ({self.model_name}): {exc}"
            ) from exc

        self.sudo().with_context(audit_internal_write=True).write({
            "is_restored": True,
            "restored_res_id": restored.id,
            "restored_date": fields.Datetime.now(),
            "restored_by_id": self.env.uid,
        })
        if self.record_id:
            self.record_id.sudo()._register_restored_id(restored.id)
        return {
            "type": "ir.actions.act_window",
            "name": f"Registro restaurado ({self.model_name})",
            "res_model": self.model_name,
            "res_id": restored.id,
            "view_mode": "form",
            "target": "current",
        }

    def action_open_restored_record(self):
        self.ensure_one()
        if not self.is_restored or not self.restored_res_id:
            raise UserError("Este registro aún no ha sido restaurado.")
        if not self.model_name or self.model_name not in self.env:
            raise UserError(f"El modelo '{self.model_name}' no está disponible.")
        record = self.env[self.model_name].browse(self.restored_res_id).exists()
        if not record:
            raise UserError("El registro restaurado fue eliminado nuevamente y ya no existe.")
        return {
            "type": "ir.actions.act_window",
            "name": record.display_name or self.model_name,
            "res_model": self.model_name,
            "res_id": record.id,
            "view_mode": "form",
            "target": "current",
        }

    def action_print_formal_report(self):
        self.ensure_one()
        return self.env.ref("audit_trail_pro.action_report_audit_log_formal").report_action(self)
