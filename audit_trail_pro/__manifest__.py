{
    "name": "Audit Trail Pro",
    "version": "19.0.1.3.1",
    "category": "Technical",
    "summary": "Auditoría CRUD y de reglas de automatización con persistencia ante rollback SQL",
    "description": """
Audit Trail Pro
===============

Módulo de auditoría integral para Odoo 19.0+e (Odoo.sh / On-Premise):

- Registra creaciones (create), modificaciones campo a campo (write) y eliminaciones (unlink)
  sobre los modelos configurados en Reglas de Auditoría.
- Permite seleccionar qué reglas de automatización (base.automation) deben auditarse.
- Persiste registros de auditoría mediante cursor autónomo (postcommit / postrollback)
  para conservar el rastro aunque la transacción SQL principal haga ROLLBACK.
- Logs inmutables desde interfaz y ORM, con tarea programada opcional de retención.
    """,
    "author": "Custom",
    "license": "LGPL-3",
    "depends": [
        "base",
        "base_automation",
    ],
    "data": [
        "security/audit_security.xml",
        "security/ir.model.access.csv",
        "data/ir_cron.xml",
        "views/audit_rule_views.xml",
        "views/audit_record_views.xml",
        "views/audit_log_views.xml",
        "views/base_automation_views.xml",
        "views/audit_menus.xml",
        "report/audit_formal_report.xml",
        "data/audit_migration.xml",
    ],
    "installable": True,
    "application": True,
    "auto_install": False,
}
