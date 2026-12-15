from odoo import api, fields, models, tools
from odoo.exceptions import ValidationError

from .audit_transaction import (
    DEFAULT_EXCLUDED_FIELDS,
    FORBIDDEN_MODELS,
    IMPACT_EXCLUDED_MODELS,
)


class AuditRule(models.Model):
    """Regla de configuración de auditoría CRUD por modelo."""

    _name = "audit.rule"
    _description = "Regla de Auditoría CRUD"
    _order = "name, id"

    name = fields.Char(string="Nombre", required=True)
    active = fields.Boolean(string="Activo", default=True)
    state = fields.Selection(
        selection=[
            ("draft", "Borrador"),
            ("subscribed", "Activa"),
        ],
        string="Estado",
        default="draft",
        required=True,
        index=True,
    )
    model_id = fields.Many2one(
        comodel_name="ir.model",
        string="Modelo",
        required=True,
        ondelete="cascade",
        index=True,
    )
    model_name = fields.Char(
        string="Nombre técnico del modelo",
        related="model_id.model",
        store=True,
        readonly=True,
        index=True,
    )
    log_create = fields.Boolean(string="Auditar Creación", default=True)
    log_write = fields.Boolean(string="Auditar Modificación", default=True)
    log_unlink = fields.Boolean(string="Auditar Eliminación", default=True)
    persist_on_rollback = fields.Boolean(
        string="Persistir ante Rollback",
        default=False,
        help=(
            "Si está activo, guarda los eventos CRUD en un cursor independiente "
            "para conservarlos incluso si la transacción principal hace ROLLBACK."
        ),
    )
    ignore_superuser = fields.Boolean(
        string="Ignorar Superusuario (OdooBot)",
        default=False,
        help="Si está activo, no audita operaciones ejecutadas directamente como SUPERUSER_ID.",
    )
    excluded_field_ids = fields.Many2many(
        comodel_name="ir.model.fields",
        string="Campos excluidos",
        domain="[('model_id', '=', model_id)]",
        help="Campos que no generarán líneas de detalle aunque cambien.",
    )
    log_count = fields.Integer(
        string="Registros generados",
        compute="_compute_log_count",
    )

    def _compute_log_count(self):
        counts = dict(
            self.env["audit.log"]._read_group(
                [("rule_id", "in", self.ids)],
                ["rule_id"],
                ["__count"],
            )
        )
        for rule in self:
            rule.log_count = counts.get(rule, 0)

    @api.onchange("model_id")
    def _onchange_model_id(self):
        for rule in self:
            if rule.model_id and not rule.name:
                rule.name = f"Auditoría: {rule.model_id.name}"

    @api.constrains("model_id")
    def _check_model_id(self):
        for rule in self:
            if rule.model_id.model in FORBIDDEN_MODELS:
                raise ValidationError(
                    f"El modelo '{rule.model_id.model}' no puede ser auditado para evitar recursión."
                )
            duplicate = self.search(
                [("model_id", "=", rule.model_id.id), ("id", "!=", rule.id)],
                limit=1,
            )
            if duplicate:
                raise ValidationError(
                    f"Ya existe una regla de auditoría para el modelo '{rule.model_id.model}'."
                )

    def action_subscribe(self):
        self.write({"state": "subscribed"})

    def action_unsubscribe(self):
        self.write({"state": "draft"})

    def action_view_logs(self):
        self.ensure_one()
        return {
            "type": "ir.actions.act_window",
            "name": f"Auditoría: {self.model_id.name}",
            "res_model": "audit.log",
            "view_mode": "list,form",
            "domain": [("rule_id", "=", self.id)],
        }

    @tools.ormcache()
    def _get_active_rules_map(self):
        """Devuelve un mapa cacheado con estructuras Python puras por model_name."""
        rules = self.sudo().search([("state", "=", "subscribed"), ("active", "=", True)])
        rules_map = {}
        for rule in rules:
            excluded = frozenset(rule.excluded_field_ids.mapped("name")) | DEFAULT_EXCLUDED_FIELDS
            rules_map[rule.model_name] = {
                "id": rule.id,
                "model_id": rule.model_id.id,
                "log_create": rule.log_create,
                "log_write": rule.log_write,
                "log_unlink": rule.log_unlink,
                "persist_on_rollback": rule.persist_on_rollback,
                "ignore_superuser": rule.ignore_superuser,
                "excluded_fields": excluded,
            }
        return rules_map

    @api.model
    def _get_rule_for_model(self, model_name):
        return self._get_active_rules_map().get(model_name)

    @tools.ormcache("model_name")
    def _get_referencing_m2o_fields(self, model_name):
        """Devuelve tuplas (modelo_origen, campo, etiqueta, on_delete) que apuntan a model_name."""
        ir_fields = self.env["ir.model.fields"].sudo().search([
            ("ttype", "=", "many2one"),
            ("relation", "=", model_name),
            ("store", "=", True),
        ])
        result = []
        for fld in ir_fields:
            if fld.model in IMPACT_EXCLUDED_MODELS:
                continue
            result.append((
                fld.model,
                fld.name,
                fld.field_description or fld.name,
                fld.on_delete or "set null",
            ))
        return tuple(result)

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        self.env.registry.clear_cache()
        return records

    def write(self, vals):
        res = super().write(vals)
        self.env.registry.clear_cache()
        return res

    def unlink(self):
        res = super().unlink()
        self.env.registry.clear_cache()
        return res
