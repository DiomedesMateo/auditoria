import logging
from psycopg2 import sql

from odoo import _, api, fields, models
from odoo.exceptions import UserError, ValidationError

_logger = logging.getLogger(__name__)

FORBIDDEN_MODELS = {
    'sh.sql.audit.log',
    'sh.sql.audit.rule',
    'bus.bus',
    'ir.logging',
    'ir.attachment',
    'mail.notification',
    'mail.tracking.value',
    'ir.sessions',
}

FORBIDDEN_TABLES = {
    'sh_sql_audit_log',
    'sh_sql_audit_rule',
    'bus_bus',
    'ir_logging',
    'ir_attachment',
    'mail_notification',
    'mail_tracking_value',
    'ir_sessions',
}

TRIGGER_FUNCTION_SQL = r"""
CREATE OR REPLACE FUNCTION fn_sh_sql_audit_capture()
RETURNS TRIGGER AS $$
DECLARE
    v_model_name TEXT;
    v_uid_txt TEXT;
    v_uid INTEGER;
    v_login TEXT;
    v_origin TEXT;
    v_old JSONB;
    v_new JSONB;
    v_old_out JSONB;
    v_new_out JSONB;
    v_ref_row JSONB;
    v_res_id INTEGER;
    v_record_ref TEXT;
    v_changed TEXT[];
    v_key TEXT;
    v_old_val JSONB;
    v_new_val JSONB;
    v_summary TEXT;
    v_sensitive_cols TEXT[] := ARRAY[
        'password', 'password_crypt', 'totp_secret', 'apikey', 'api_key',
        'access_token', 'refresh_token', 'secret', 'private_key', 'oauth_access_token'
    ];
    v_ignored_cols TEXT[] := ARRAY[
        'write_date', 'create_date', '__last_update',
        'datas', 'db_datas', 'raw',
        'avatar_1920', 'avatar_1024', 'avatar_512', 'avatar_256', 'avatar_128',
        'image_1920', 'image_1024', 'image_512', 'image_256', 'image_128'
    ];
BEGIN
    v_model_name := COALESCE(NULLIF(TG_ARGV[0], ''), TG_TABLE_NAME);

    v_uid_txt := NULLIF(current_setting('app.audit_uid', true), '');
    IF v_uid_txt ~ '^[0-9]+$' THEN
        v_uid := v_uid_txt::integer;
    ELSE
        v_uid := NULL;
    END IF;

    v_login := NULLIF(current_setting('app.audit_login', true), '');
    v_origin := COALESCE(NULLIF(current_setting('app.audit_origin', true), ''), 'direct_sql');

    IF TG_OP = 'INSERT' THEN
        v_new := to_jsonb(NEW);
        v_ref_row := v_new;

        IF v_uid IS NULL AND (v_new ? 'write_uid') AND (v_new->>'write_uid') ~ '^[0-9]+$' THEN
            v_uid := (v_new->>'write_uid')::integer;
        END IF;

        v_new_out := '{}'::jsonb;
        v_changed := ARRAY[]::text[];
        FOR v_key, v_new_val IN SELECT key, value FROM jsonb_each(v_new) LOOP
            IF v_key = ANY(v_ignored_cols) THEN
                CONTINUE;
            END IF;
            IF v_key = ANY(v_sensitive_cols) AND v_new_val IS NOT NULL AND v_new_val <> 'null'::jsonb THEN
                v_new_out := v_new_out || jsonb_build_object(v_key, to_jsonb('[REDACTED]'::text));
            ELSE
                v_new_out := v_new_out || jsonb_build_object(v_key, v_new_val);
            END IF;
            v_changed := array_append(v_changed, v_key);
        END LOOP;
        v_old_out := NULL;

    ELSIF TG_OP = 'UPDATE' THEN
        v_old := to_jsonb(OLD);
        v_new := to_jsonb(NEW);
        v_ref_row := v_new;

        IF v_uid IS NULL AND (v_new ? 'write_uid') AND (v_new->>'write_uid') ~ '^[0-9]+$' THEN
            v_uid := (v_new->>'write_uid')::integer;
        END IF;

        v_old_out := '{}'::jsonb;
        v_new_out := '{}'::jsonb;
        v_changed := ARRAY[]::text[];

        FOR v_key, v_new_val IN SELECT key, value FROM jsonb_each(v_new) LOOP
            IF v_key = ANY(v_ignored_cols) THEN
                CONTINUE;
            END IF;
            v_old_val := v_old -> v_key;
            IF v_old_val IS DISTINCT FROM v_new_val THEN
                IF v_key = ANY(v_sensitive_cols) THEN
                    v_old_out := v_old_out || jsonb_build_object(v_key, CASE WHEN v_old_val IS NULL OR v_old_val = 'null'::jsonb THEN v_old_val ELSE to_jsonb('[REDACTED]'::text) END);
                    v_new_out := v_new_out || jsonb_build_object(v_key, CASE WHEN v_new_val IS NULL OR v_new_val = 'null'::jsonb THEN v_new_val ELSE to_jsonb('[REDACTED]'::text) END);
                ELSE
                    v_old_out := v_old_out || jsonb_build_object(v_key, v_old_val);
                    v_new_out := v_new_out || jsonb_build_object(v_key, v_new_val);
                END IF;
                v_changed := array_append(v_changed, v_key);
            END IF;
        END LOOP;

        IF COALESCE(array_length(v_changed, 1), 0) = 0 THEN
            RETURN NEW;
        END IF;

    ELSIF TG_OP = 'DELETE' THEN
        v_old := to_jsonb(OLD);
        v_ref_row := v_old;
        -- Do NOT fall back to OLD.write_uid on DELETE to avoid attributing deletion to the previous editor
        v_old_out := '{}'::jsonb;
        FOR v_key, v_old_val IN SELECT key, value FROM jsonb_each(v_old) LOOP
            IF v_key = ANY(v_ignored_cols) THEN
                CONTINUE;
            END IF;
            IF v_key = ANY(v_sensitive_cols) AND v_old_val IS NOT NULL AND v_old_val <> 'null'::jsonb THEN
                v_old_out := v_old_out || jsonb_build_object(v_key, to_jsonb('[REDACTED]'::text));
            ELSE
                v_old_out := v_old_out || jsonb_build_object(v_key, v_old_val);
            END IF;
        END LOOP;
        v_new_out := NULL;
        v_changed := NULL;
    END IF;

    IF (v_ref_row ? 'id') AND (v_ref_row->>'id') ~ '^[0-9]+$' THEN
        v_res_id := (v_ref_row->>'id')::integer;
    ELSE
        v_res_id := NULL;
    END IF;

    v_record_ref := LEFT(
        COALESCE(
            NULLIF(v_ref_row->>'name', ''),
            NULLIF(v_ref_row->>'complete_name', ''),
            NULLIF(v_ref_row->>'display_name', ''),
            NULLIF(v_ref_row->>'ref', ''),
            NULLIF(v_ref_row->>'login', ''),
            NULLIF(v_ref_row->>'code', ''),
            ''
        ),
        200
    );

    v_summary := LEFT(
        '[' || TG_OP || '] ' || v_model_name
        || COALESCE(' #' || v_res_id::text, '')
        || CASE WHEN v_record_ref <> '' THEN ' (' || v_record_ref || ')' ELSE '' END,
        240
    );

    INSERT INTO sh_sql_audit_log (
        event_date,
        operation,
        table_name,
        model_name,
        res_id,
        record_ref,
        user_id,
        user_login,
        origin,
        tx_id,
        changed_fields,
        old_values,
        new_values,
        summary,
        create_date,
        write_date
    ) VALUES (
        NOW() AT TIME ZONE 'UTC',
        TG_OP,
        TG_TABLE_NAME,
        v_model_name,
        v_res_id,
        NULLIF(v_record_ref, ''),
        v_uid,
        v_login,
        v_origin,
        txid_current()::text,
        CASE WHEN v_changed IS NOT NULL THEN array_to_string(v_changed, ', ') ELSE NULL END,
        v_old_out,
        v_new_out,
        v_summary,
        NOW() AT TIME ZONE 'UTC',
        NOW() AT TIME ZONE 'UTC'
    );

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
"""


class ShSqlAuditRule(models.Model):
    _name = 'sh.sql.audit.rule'
    _description = 'Regla de Auditoría SQL por Tabla'
    _order = 'model_name asc'

    name = fields.Char(
        string='Nombre',
        compute='_compute_name',
        store=True,
    )
    model_id = fields.Many2one(
        'ir.model',
        string='Modelo',
        required=True,
        ondelete='cascade',
        domain=[('transient', '=', False)],
    )
    model_name = fields.Char(
        string='Nombre Técnico del Modelo',
        related='model_id.model',
        store=True,
        readonly=True,
    )
    table_name = fields.Char(
        string='Tabla PostgreSQL',
        compute='_compute_table_name',
        store=True,
        readonly=True,
    )
    active = fields.Boolean(string='Activo', default=True)
    track_insert = fields.Boolean(string='Registrar Creaciones (INSERT)', default=True)
    track_update = fields.Boolean(string='Registrar Modificaciones (UPDATE)', default=True)
    track_delete = fields.Boolean(string='Registrar Eliminaciones (DELETE)', default=True)
    retention_days = fields.Integer(
        string='Retención (días)',
        default=90,
        help='Días que se conservan los registros de este modelo. 0 = conservar indefinidamente.',
    )
    trigger_installed = fields.Boolean(
        string='Trigger SQL Activo',
        compute='_compute_trigger_installed',
    )
    log_count = fields.Integer(
        string='Eventos Registrados',
        compute='_compute_log_count',
    )

    @api.depends('model_id', 'model_id.name', 'model_name')
    def _compute_name(self):
        for rec in self:
            if rec.model_id:
                rec.name = f"{rec.model_id.name} ({rec.model_id.model})"
            else:
                rec.name = _('Nueva Regla SQL')

    @api.depends('model_id', 'model_id.model')
    def _compute_table_name(self):
        for rec in self:
            mname = rec.model_id.model
            if mname and mname in self.env:
                rec.table_name = self.env[mname]._table
            elif mname:
                rec.table_name = mname.replace('.', '_')
            else:
                rec.table_name = False

    def _compute_trigger_installed(self):
        self.env.cr.execute("""
            SELECT t.tgname
            FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND NOT t.tgisinternal
              AND t.tgname LIKE 'trg_sh_sql_audit_%'
        """)
        installed = {row[0] for row in self.env.cr.fetchall()}
        for rec in self:
            tname = f"trg_sh_sql_audit_{rec.table_name}" if rec.table_name else ''
            rec.trigger_installed = tname in installed

    def _compute_log_count(self):
        if not self.ids:
            return
        data = self.env['sh.sql.audit.log'].sudo()._read_group(
            [('model_name', 'in', self.mapped('model_name'))],
            groupby=['model_name'],
            aggregates=['__count'],
        )
        counts = {model_name: count for model_name, count in data}
        for rec in self:
            rec.log_count = counts.get(rec.model_name, 0)

    @api.constrains('model_id')
    def _check_model_allowed(self):
        for rec in self:
            mname = rec.model_id.model
            if mname in FORBIDDEN_MODELS or (rec.table_name in FORBIDDEN_TABLES):
                raise ValidationError(
                    _("El modelo '%s' está excluido de auditoría SQL por rendimiento o recursividad.") % mname
                )
            if mname not in self.env or not getattr(self.env[mname], '_auto', True):
                raise ValidationError(
                    _("El modelo '%s' no posee una tabla física en PostgreSQL.") % mname
                )
            dup = self.sudo().search_count([('model_id', '=', rec.model_id.id), ('id', '!=', rec.id)])
            if dup:
                raise ValidationError(_("Ya existe una regla de auditoría SQL para '%s'.") % mname)

    @api.constrains('retention_days')
    def _check_retention_days(self):
        for rec in self:
            if rec.retention_days < 0:
                raise ValidationError(_("Los días de retención no pueden ser negativos."))

    @api.model
    def _ensure_trigger_function(self):
        self.env.cr.execute(TRIGGER_FUNCTION_SQL)

    def _table_exists_in_pg(self, table_name):
        self.env.cr.execute(
            """
            SELECT 1
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = %s
              AND c.relkind IN ('r', 'p')
            """,
            (table_name,),
        )
        return bool(self.env.cr.fetchone())

    def _drop_trigger_for_table(self, table_name):
        if not table_name:
            return
        tg_name = f"trg_sh_sql_audit_{table_name}"
        if not self._table_exists_in_pg(table_name):
            return
        self.env.cr.execute(
            sql.SQL("DROP TRIGGER IF EXISTS {} ON {}").format(
                sql.Identifier(tg_name),
                sql.Identifier(table_name),
            )
        )

    def _sync_rule_trigger(self):
        self._ensure_trigger_function()
        for rec in self:
            table_name = rec.table_name
            if not table_name or table_name in FORBIDDEN_TABLES:
                continue
            if not self._table_exists_in_pg(table_name):
                continue

            tg_name = f"trg_sh_sql_audit_{table_name}"
            self._drop_trigger_for_table(table_name)

            events = []
            if rec.active:
                if rec.track_insert:
                    events.append('INSERT')
                if rec.track_update:
                    events.append('UPDATE')
                if rec.track_delete:
                    events.append('DELETE')

            if not events:
                continue

            events_sql = sql.SQL(' OR ').join(sql.SQL(ev) for ev in events)
            stmt = sql.SQL(
                "CREATE TRIGGER {} AFTER {} ON {} FOR EACH ROW EXECUTE FUNCTION fn_sh_sql_audit_capture({})"
            ).format(
                sql.Identifier(tg_name),
                events_sql,
                sql.Identifier(table_name),
                sql.Literal(rec.model_name or table_name),
            )
            self.env.cr.execute(stmt)

    @api.model
    def sync_all_triggers(self):
        self._ensure_trigger_function()
        rules = self.sudo().with_context(active_test=False).search([])
        rules._sync_rule_trigger()
        return True

    def action_sync_trigger(self):
        self.sudo()._sync_rule_trigger()
        return {
            'type': 'ir.actions.client',
            'tag': 'display_notification',
            'params': {
                'title': _('Triggers sincronizados'),
                'message': _('Los triggers PostgreSQL de las reglas seleccionadas fueron actualizados.'),
                'type': 'success',
                'sticky': False,
            },
        }

    def action_view_logs(self):
        self.ensure_one()
        return {
            'name': _('Logs SQL: %s') % self.model_name,
            'type': 'ir.actions.act_window',
            'res_model': 'sh.sql.audit.log',
            'view_mode': 'list,form',
            'domain': [('model_name', '=', self.model_name)],
            'context': {'create': False, 'edit': False, 'delete': False},
        }

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        records.sudo()._sync_rule_trigger()
        return records

    def write(self, vals):
        res = super().write(vals)
        if any(k in vals for k in ('active', 'track_insert', 'track_update', 'track_delete', 'model_id')):
            self.sudo()._sync_rule_trigger()
        return res

    def unlink(self):
        tables = [rec.table_name for rec in self if rec.table_name]
        res = super().unlink()
        for tname in tables:
            self.sudo()._drop_trigger_for_table(tname)
        return res
