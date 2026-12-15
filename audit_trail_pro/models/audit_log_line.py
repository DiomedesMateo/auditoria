from odoo import fields, models
from odoo.exceptions import UserError


class AuditLogLine(models.Model):
    """Detalle campo a campo de un evento de auditoría."""

    _name = "audit.log.line"
    _description = "Detalle de Registro de Auditoría"
    _order = "id asc"

    log_id = fields.Many2one(
        comodel_name="audit.log",
        string="Registro de auditoría",
        required=True,
        ondelete="cascade",
        index=True,
    )
    field_name = fields.Char(string="Campo técnico", required=True, index=True)
    field_description = fields.Char(string="Etiqueta")
    field_type = fields.Char(string="Tipo")
    old_value = fields.Text(string="Valor anterior")
    new_value = fields.Text(string="Valor nuevo")

    def write(self, vals):
        if not self.env.context.get("audit_internal_write"):
            raise UserError("Las líneas de auditoría son inmutables y no pueden modificarse.")
        return super().write(vals)

    def unlink(self):
        if not self.env.context.get("audit_allow_purge"):
            raise UserError("Las líneas de auditoría son inmutables y no pueden eliminarse manualmente.")
        return super().unlink()
