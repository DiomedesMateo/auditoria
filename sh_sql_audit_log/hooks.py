import logging

_logger = logging.getLogger(__name__)

DEFAULT_AUDITED_MODELS = [
    'account.move',
    'account.move.line',
    'account.payment',
    'pos.order',
    'pos.payment',
    'sale.order',
    'stock.picking',
    'res.users',
    'ir.ui.view',
    'base.automation',
    'product.template',
    'res.partner',
]


def post_init_hook(env):
    """Install PL/pgSQL trigger function, seed default rules for installed models, and sync triggers."""
    rule_model = env['sh.sql.audit.rule'].sudo()
    rule_model._ensure_trigger_function()

    existing_models = set(rule_model.search([]).mapped('model_name'))
    ir_models = env['ir.model'].sudo().search([
        ('model', 'in', DEFAULT_AUDITED_MODELS),
        ('transient', '=', False),
    ])

    vals_list = []
    for ir_m in ir_models:
        if ir_m.model in existing_models:
            continue
        if ir_m.model not in env or not getattr(env[ir_m.model], '_auto', True):
            continue
        vals_list.append({
            'model_id': ir_m.id,
            'active': True,
            'track_insert': True,
            'track_update': True,
            'track_delete': True,
            'retention_days': 90,
        })

    if vals_list:
        rule_model.create(vals_list)
        _logger.info("sh_sql_audit_log: seeded %s default audit rules.", len(vals_list))

    rule_model.sync_all_triggers()


def uninstall_hook(env):
    """Remove all trg_sh_sql_audit_* triggers and the capture function cleanly on uninstall."""
    cr = env.cr
    cr.execute("""
        SELECT t.tgname, c.relname
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND NOT t.tgisinternal
          AND t.tgname LIKE 'trg_sh_sql_audit_%'
    """)
    rows = cr.fetchall()
    from psycopg2 import sql

    for tgname, relname in rows:
        cr.execute(
            sql.SQL("DROP TRIGGER IF EXISTS {} ON {}").format(
                sql.Identifier(tgname),
                sql.Identifier(relname),
            )
        )
    cr.execute("DROP FUNCTION IF EXISTS fn_sh_sql_audit_capture() CASCADE")
    _logger.info("sh_sql_audit_log: removed %s audit triggers and capture function.", len(rows))
