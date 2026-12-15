from odoo.exceptions import UserError
from odoo.tests.common import TransactionCase


class TestShSqlAuditLog(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.rule_model = cls.env['sh.sql.audit.rule'].sudo()
        cls.log_model = cls.env['sh.sql.audit.log'].sudo()
        cls.partner_model_rec = cls.env['ir.model'].sudo().search([('model', '=', 'res.partner')], limit=1)
        cls.rule = cls.rule_model.search([('model_id', '=', cls.partner_model_rec.id)], limit=1)
        if not cls.rule:
            cls.rule = cls.rule_model.create({
                'model_id': cls.partner_model_rec.id,
                'active': True,
                'track_insert': True,
                'track_update': True,
                'track_delete': True,
            })

    def test_01_orm_insert_update_delete_and_immutability(self):
        partner = self.env['res.partner'].create({'name': 'Audit SQL Test Partner', 'email': 'a@test.com'})
        insert_logs = self.log_model.mcp_query_logs(model_name='res.partner', res_id=partner.id, operation='INSERT')
        self.assertTrue(insert_logs)
        self.assertEqual(insert_logs[0]['user_id'], self.env.uid)

        partner.write({'email': 'b@test.com'})
        update_logs = self.log_model.mcp_query_logs(model_name='res.partner', res_id=partner.id, operation='UPDATE')
        self.assertTrue(update_logs)
        self.assertEqual(update_logs[0]['old_values'].get('email'), 'a@test.com')
        self.assertEqual(update_logs[0]['new_values'].get('email'), 'b@test.com')

        # Immutability check
        log_rec = self.log_model.browse(update_logs[0]['id'])
        with self.assertRaises(UserError):
            log_rec.write({'summary': 'tampered'})
        with self.assertRaises(UserError):
            log_rec.unlink()

        pid = partner.id
        partner.unlink()
        del_logs = self.log_model.mcp_get_deleted_records(model_name='res.partner', limit=20)
        self.assertTrue(any(d['res_id'] == pid for d in del_logs))

    def test_02_direct_sql_delete_captured(self):
        partner = self.env['res.partner'].create({'name': 'Direct SQL Delete Target'})
        pid = partner.id
        self.env.cr.execute("DELETE FROM res_partner WHERE id = %s", (pid,))
        timeline = self.log_model.mcp_get_record_timeline('res.partner', pid)
        self.assertTrue(any(ev['operation'] == 'DELETE' for ev in timeline))

    def test_03_readonly_sql_security_guard(self):
        res = self.log_model.mcp_readonly_sql("SELECT COUNT(*) AS total FROM sh_sql_audit_log")
        self.assertIn('total', res['columns'])

        for bad_sql in (
            "DELETE FROM sh_sql_audit_log",
            "DROP TABLE res_partner",
            "SELECT 1; DELETE FROM res_partner",
            "SELECT pg_read_file('/etc/passwd')",
        ):
            with self.assertRaises(UserError):
                self.log_model.mcp_readonly_sql(bad_sql)
