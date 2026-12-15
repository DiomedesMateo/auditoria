from odoo import api, models

from .audit_context import set_sql_audit_context


class BaseAuditContext(models.AbstractModel):
    _inherit = 'base'

    def _sh_inject_sql_audit_context(self):
        """Inject Odoo uid/login/origin before ORM write operations (cron, RPC, shell, UI)."""
        if self._name == 'sh.sql.audit.log':
            return
        try:
            env = self.env
            uid = env.uid
            login = env.user.sudo().login if uid else ''
            last = getattr(env.cr, '_sh_audit_last', None)
            if env.context.get('ir_cron_id'):
                origin = 'cron'
            elif last and last[0] == (str(int(uid)) if uid else '') and last[2] in ('http', 'pos', 'rpc'):
                origin = last[2]
            else:
                origin = 'orm'
            set_sql_audit_context(env.cr, uid=uid, login=login, origin=origin)
        except Exception:
            pass

    @api.model_create_multi
    def create(self, vals_list):
        self._sh_inject_sql_audit_context()
        return super().create(vals_list)

    def write(self, vals):
        self._sh_inject_sql_audit_context()
        return super().write(vals)

    def unlink(self):
        self._sh_inject_sql_audit_context()
        return super().unlink()
