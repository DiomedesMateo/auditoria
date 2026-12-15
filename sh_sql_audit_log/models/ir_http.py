from odoo import models
from odoo.http import request

from .audit_context import set_sql_audit_context


class IrHttp(models.AbstractModel):
    _inherit = 'ir.http'

    @classmethod
    def _pre_dispatch(cls, rule, args):
        super()._pre_dispatch(rule, args)
        try:
            if request and request.env and request.env.cr:
                uid = request.env.uid
                login = ''
                if uid:
                    login = request.env.user.sudo().login or ''
                path = (request.httprequest.path or '') if request.httprequest else ''
                if path.startswith('/pos'):
                    origin = 'pos'
                elif path.startswith(('/jsonrpc', '/xmlrpc', '/json/')):
                    origin = 'rpc'
                else:
                    origin = 'http'
                set_sql_audit_context(request.env.cr, uid=uid, login=login, origin=origin)
        except Exception:
            pass
