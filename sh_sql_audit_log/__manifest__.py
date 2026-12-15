{
    'name': 'SQL Audit Log (Odoo.sh)',
    'version': '19.0.1.0.0',
    'category': 'Technical',
    'summary': 'Auditoría a nivel SQL (PostgreSQL triggers) de INSERT, UPDATE y DELETE consultable desde Odoo y MCP.',
    'description': """
Auditoría SQL nativa para Odoo.sh (19.0+e)
==========================================
- Captura INSERT, UPDATE y DELETE directamente en PostgreSQL mediante triggers PL/pgSQL.
- Propaga el usuario de Odoo (app.audit_uid, app.audit_login, app.audit_origin) por transacción.
- Almacena diffs exactos en JSONB con redacción de credenciales y exclusión de binarios pesados.
- Tabla append-only protegida contra edición/borrado manual y con purga automática por retención.
- Métodos RPC seguros de solo lectura para consulta directa desde Antigravity / MCP.
    """,
    'author': 'Diomedes Mateo',
    'license': 'LGPL-3',
    'depends': ['base', 'web'],
    'data': [
        'security/sql_audit_security.xml',
        'security/ir.model.access.csv',
        'data/ir_cron.xml',
        'views/sql_audit_log_views.xml',
        'views/sql_audit_rule_views.xml',
        'views/menus.xml',
    ],
    'post_init_hook': 'post_init_hook',
    'uninstall_hook': 'uninstall_hook',
    'installable': True,
    'application': True,
    'auto_install': False,
}
