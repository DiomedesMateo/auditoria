from odoo.exceptions import UserError, ValidationError
from odoo.tests.common import TransactionCase


class TestAuditTrailPro(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.partner_model = cls.env["ir.model"]._get("res.partner")
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")],
            limit=1,
        )
        existing_rule = cls.env["audit.rule"].search(
            [("model_id", "=", cls.partner_model.id)],
            limit=1,
        )
        vals = {
            "name": "Auditoría Partner Test",
            "model_id": cls.partner_model.id,
            "log_create": True,
            "log_write": True,
            "log_unlink": True,
            "persist_on_rollback": False,
            "excluded_field_ids": [(6, 0, cls.email_field.ids)],
        }
        if existing_rule:
            existing_rule.write(vals)
            cls.rule = existing_rule
        else:
            cls.rule = cls.env["audit.rule"].create(vals)
        cls.rule.action_subscribe()

    def test_01_crud_create_write_unlink(self):
        partner = self.env["res.partner"].create({
            "name": "Cliente Prueba Auditoría",
            "phone": "555-0100",
        })
        create_log = self.env["audit.log"].search(
            [
                ("model_name", "=", "res.partner"),
                ("res_id", "=", partner.id),
                ("operation", "=", "create"),
            ],
            limit=1,
        )
        self.assertTrue(create_log, "Debe registrarse el evento create.")
        self.assertEqual(create_log.origin, "crud")

        # Campo excluido no debe generar log si solo cambia ese campo
        partner.write({"email": "ignorado@example.com"})
        write_logs_before = self.env["audit.log"].search_count([
            ("model_name", "=", "res.partner"),
            ("res_id", "=", partner.id),
            ("operation", "=", "write"),
        ])
        self.assertEqual(write_logs_before, 0)

        # Escritura con mismo valor tampoco genera log
        partner.write({"phone": "555-0100"})
        write_logs_same = self.env["audit.log"].search_count([
            ("model_name", "=", "res.partner"),
            ("res_id", "=", partner.id),
            ("operation", "=", "write"),
        ])
        self.assertEqual(write_logs_same, 0)

        # Modificación real de campo auditado
        partner.write({"phone": "555-0200"})
        write_log = self.env["audit.log"].search(
            [
                ("model_name", "=", "res.partner"),
                ("res_id", "=", partner.id),
                ("operation", "=", "write"),
            ],
            limit=1,
        )
        self.assertTrue(write_log, "Debe registrarse el evento write.")
        phone_line = write_log.line_ids.filtered(lambda l: l.field_name == "phone")
        self.assertEqual(phone_line.old_value, "555-0100")
        self.assertEqual(phone_line.new_value, "555-0200")

        partner_id = partner.id
        partner.unlink()
        unlink_log = self.env["audit.log"].search(
            [
                ("model_name", "=", "res.partner"),
                ("res_id", "=", partner_id),
                ("operation", "=", "unlink"),
            ],
            limit=1,
        )
        self.assertTrue(unlink_log, "Debe registrarse el evento unlink.")

    def test_02_logs_are_immutable(self):
        partner = self.env["res.partner"].create({"name": "Inmutable Test"})
        log = self.env["audit.log"].search(
            [("model_name", "=", "res.partner"), ("res_id", "=", partner.id)],
            limit=1,
        )
        self.assertTrue(log)
        with self.assertRaises(UserError):
            log.write({"name": "Alterado"})
        with self.assertRaises(UserError):
            log.unlink()
        if log.line_ids:
            with self.assertRaises(UserError):
                log.line_ids[0].write({"new_value": "Alterado"})
            with self.assertRaises(UserError):
                log.line_ids[0].unlink()

    def test_03_forbidden_model_constraint(self):
        audit_log_model = self.env["ir.model"]._get("audit.log")
        with self.assertRaises(ValidationError):
            self.env["audit.rule"].create({
                "name": "Regla Inválida",
                "model_id": audit_log_model.id,
            })

    def test_04_automation_audit_enqueue_and_error(self):
        server_action_ok = self.env["ir.actions.server"].create({
            "name": "Acción OK Test",
            "model_id": self.partner_model.id,
            "state": "code",
            "code": "records.write({'comment': 'Ejecutado'})",
        })
        automation = self.env["base.automation"].create({
            "name": "Auto Vigilada Test",
            "model_id": self.partner_model.id,
            "trigger": "on_create_or_write",
            "audit_enabled": True,
            "action_server_ids": [(6, 0, server_action_ok.ids)],
        })
        partner = self.env["res.partner"].create({"name": "Partner Auto"})
        buffer = self.env.cr.postcommit.data.get("audit_trail_pro_buffer", [])
        auto_entries = [p for p in buffer if p.get("automation_id") == automation.id]
        self.assertTrue(auto_entries, "La automatización vigilada debe encolar log autónomo.")
        self.assertEqual(auto_entries[-1]["transaction_state"], "committed")

        server_action_fail = self.env["ir.actions.server"].create({
            "name": "Acción Error Test",
            "model_id": self.partner_model.id,
            "state": "code",
            "code": "raise UserError('Fallo forzado para probar rollback')",
        })
        automation.write({"action_server_ids": [(6, 0, server_action_fail.ids)]})
        with self.assertRaises(UserError):
            automation._process(partner)
        buffer = self.env.cr.postcommit.data.get("audit_trail_pro_buffer", [])
        error_entries = [
            p
            for p in buffer
            if p.get("automation_id") == automation.id and p.get("transaction_state") == "error"
        ]
        self.assertTrue(error_entries, "Debe encolar el error de la automatización.")
        self.assertEqual(error_entries[-1]["error_type"], "UserError")

    def test_05_restore_deleted_record(self):
        manager_group = self.env.ref("audit_trail_pro.group_audit_manager")
        self.env.user.write({"group_ids": [(4, manager_group.id)]})

        partner = self.env["res.partner"].create({
            "name": "Cliente Para Restaurar",
            "phone": "555-9988",
            "comment": "Nota importante antes de borrar",
        })
        partner_id = partner.id
        partner.unlink()

        unlink_log = self.env["audit.log"].search(
            [
                ("model_name", "=", "res.partner"),
                ("res_id", "=", partner_id),
                ("operation", "=", "unlink"),
            ],
            limit=1,
        )
        self.assertTrue(unlink_log)
        self.assertTrue(unlink_log.snapshot_json, "Debe guardar el snapshot JSON al eliminar.")
        self.assertFalse(unlink_log.is_restored)

        action = unlink_log.action_restore_record()
        self.assertTrue(unlink_log.is_restored)
        self.assertTrue(unlink_log.restored_res_id)
        self.assertEqual(action["res_id"], unlink_log.restored_res_id)

        restored_partner = self.env["res.partner"].browse(unlink_log.restored_res_id)
        self.assertTrue(restored_partner.exists())
        self.assertEqual(restored_partner.name, "Cliente Para Restaurar")
        self.assertEqual(restored_partner.phone, "555-9988")
        self.assertIn("Nota importante antes de borrar", restored_partner.comment or "")

        with self.assertRaises(UserError):
            unlink_log.action_restore_record()

    def test_06_dossier_grouping_narrative_and_restore_link(self):
        manager_group = self.env.ref("audit_trail_pro.group_audit_manager")
        self.env.user.write({"group_ids": [(4, manager_group.id)]})

        partner = self.env["res.partner"].create({
            "name": "Expediente Único Test",
            "phone": "555-1111",
        })
        old_id = partner.id
        partner.write({"phone": "555-2222"})
        partner.write({"phone": "555-3333"})
        partner.unlink()

        dossier = self.env["audit.record"].search(
            [("model_name", "=", "res.partner"), ("res_id", "=", old_id)],
            limit=1,
        )
        self.assertTrue(dossier, "Debe existir un expediente único para el registro.")
        self.assertEqual(dossier.record_state, "deleted")
        self.assertEqual(dossier.create_count, 1)
        self.assertEqual(dossier.write_count, 2)
        self.assertEqual(dossier.unlink_count, 1)
        self.assertTrue(dossier.can_restore)
        for log in dossier.log_ids:
            self.assertTrue(log.narrative_summary, "Cada evento debe tener narrativa explícita.")
            self.assertTrue(log.functional_area, "Debe clasificar el área funcional.")
            self.assertTrue(log.severity, "Debe clasificar la severidad.")
            report_html = log.formal_report_html or ""
            self.assertIn("1. Constancia del evento y responsable:", report_html)
            self.assertIn("2. Situación y contexto del registro afectado:", report_html)
            self.assertIn("3. Relación detallada de las acciones y cambios realizados:", report_html)
            self.assertIn("4. Evaluación de impacto y control interno:", report_html)

        self.assertEqual(dossier.last_severity, "critical")
        self.assertIn("INFORME FORMAL DE AUDITORÍA DE ACTIVIDAD", dossier.formal_report_html or "")

        dossier.action_restore_record()
        self.assertEqual(dossier.record_state, "restored")
        self.assertNotEqual(dossier.res_id, old_id)
        self.assertIn(str(old_id), dossier.previous_res_ids or "")
        self.assertEqual(dossier.create_count, 2)
        self.assertEqual(dossier.event_count, 5)

    def test_07_sync_all_models(self):
        self.env["audit.rule"]._sync_all_database_models(activate=True)
        partner_rule = self.env["audit.rule"].search(
            [("model_name", "=", "res.partner"), ("state", "=", "subscribed")],
            limit=1,
        )
        user_rule = self.env["audit.rule"].search(
            [("model_name", "=", "res.users"), ("state", "=", "subscribed")],
            limit=1,
        )
        self.assertTrue(partner_rule, "Debe existir regla activa para res.partner.")
        self.assertTrue(user_rule, "Debe existir regla activa para res.users.")

        forbidden_count = self.env["audit.rule"].search_count([
            ("model_name", "in", ("audit.log", "ir.logging", "bus.bus")),
        ])
        self.assertEqual(forbidden_count, 0, "No debe crear reglas para modelos técnicos excluidos.")
