from datetime import timedelta

from odoo import api, fields, models
from odoo.exceptions import UserError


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
