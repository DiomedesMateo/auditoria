import datetime
import json
import re

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, UserError

FORBIDDEN_SQL_KEYWORDS = re.compile(
    r"\b("
    r"insert|update|delete|drop|alter|truncate|create|grant|revoke|copy|call|do|"
    r"execute|prepare|deallocate|set|reset|lock|vacuum|analyze|cluster|reindex|"
    r"comment|refresh|discard|listen|notify|unlisten|checkpoint|"
    r"pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|"
    r"lo_import|lo_export|lo_create|lo_unlink|dblink"
    r")\b",
    re.IGNORECASE,
)


class ShSqlAuditLog(models.Model):
    _name = 'sh.sql.audit.log'
    _description = 'Bitácora Inmutable de Auditoría SQL'
    _order = 'event_date desc, id desc'
    _rec_name = 'summary'

    event_date = fields.Datetime(string='Fecha (UTC)', readonly=True, index=True)
    operation = fields.Selection(
        [
            ('INSERT', 'Creación (INSERT)'),
            ('UPDATE', 'Modificación (UPDATE)'),
            ('DELETE', 'Eliminación (DELETE)'),
        ],
        string='Operación',
        readonly=True,
        index=True,
    )
    table_name = fields.Char(string='Tabla SQL', readonly=True, index=True)
    model_name = fields.Char(string='Modelo Odoo', readonly=True, index=True)
    res_id = fields.Integer(string='ID Registro', readonly=True, index=True)
    record_ref = fields.Char(string='Referencia', readonly=True)
    user_id = fields.Many2one(
        'res.users',
        string='Usuario',
        readonly=True,
        index=True,
        ondelete='set null',
    )
    user_login = fields.Char(string='Login', readonly=True, index=True)
    origin = fields.Char(string='Origen', readonly=True, index=True)
    tx_id = fields.Char(string='Transacción SQL', readonly=True, index=True)
    changed_fields = fields.Text(string='Campos Modificados', readonly=True)
    old_values = fields.Json(string='Valores Anteriores (JSONB)', readonly=True)
    new_values = fields.Json(string='Valores Nuevos (JSONB)', readonly=True)
    summary = fields.Char(string='Resumen', readonly=True)

    old_values_pretty = fields.Text(
        string='Valores Anteriores',
        compute='_compute_pretty_json',
    )
    new_values_pretty = fields.Text(
        string='Valores Nuevos',
        compute='_compute_pretty_json',
    )

    def init(self):
        cr = self.env.cr
        cr.execute("""
            CREATE INDEX IF NOT EXISTS sh_sql_audit_log_model_res_date_idx
            ON sh_sql_audit_log (model_name, res_id, event_date DESC)
        """)
        cr.execute("""
            CREATE INDEX IF NOT EXISTS sh_sql_audit_log_table_op_date_idx
            ON sh_sql_audit_log (table_name, operation, event_date DESC)
        """)
        cr.execute("""
            CREATE INDEX IF NOT EXISTS sh_sql_audit_log_tx_idx
            ON sh_sql_audit_log (tx_id)
        """)

    @api.depends('old_values', 'new_values')
    def _compute_pretty_json(self):
        for rec in self:
            rec.old_values_pretty = (
                json.dumps(rec.old_values, indent=2, ensure_ascii=False, sort_keys=True)
                if rec.old_values
                else ''
            )
            rec.new_values_pretty = (
                json.dumps(rec.new_values, indent=2, ensure_ascii=False, sort_keys=True)
                if rec.new_values
                else ''
            )

    def write(self, vals):
        if self.env.context.get('sh_sql_audit_allow_purge'):
            return super().write(vals)
        raise UserError(_("La bitácora SQL es inmutable y no puede modificarse."))

    def unlink(self):
        if self.env.context.get('sh_sql_audit_allow_purge'):
            return super().unlink()
        raise UserError(_("La bitácora SQL es inmutable y no puede eliminarse manualmente."))

    @api.model
    def _cron_purge_old_logs(self):
        """Purge expired SQL audit rows according to each rule's retention_days."""
        cr = self.env.cr
        rules = self.env['sh.sql.audit.rule'].sudo().with_context(active_test=False).search([])
        configured_tables = set()
        for rule in rules:
            if not rule.table_name:
                continue
            configured_tables.add(rule.table_name)
            if rule.retention_days and rule.retention_days > 0:
                cr.execute(
                    """
                    DELETE FROM sh_sql_audit_log
                    WHERE table_name = %s
                      AND event_date < (NOW() AT TIME ZONE 'UTC') - (%s || ' days')::interval
                    """,
                    (rule.table_name, int(rule.retention_days)),
                )
        if configured_tables:
            cr.execute(
                """
                DELETE FROM sh_sql_audit_log
                WHERE table_name <> ALL(%s)
                  AND event_date < (NOW() AT TIME ZONE 'UTC') - INTERVAL '90 days'
                """,
                (list(configured_tables),),
            )
        else:
            cr.execute("""
                DELETE FROM sh_sql_audit_log
                WHERE event_date < (NOW() AT TIME ZONE 'UTC') - INTERVAL '90 days'
            """)

    def _check_reader_access(self):
        if not (
            self.env.user.has_group('sh_sql_audit_log.group_sql_audit_reader')
            or self.env.user.has_group('base.group_system')
        ):
            raise AccessError(_("No tienes permisos de lectura sobre la Auditoría SQL."))

    def _check_admin_access(self):
        if not (
            self.env.user.has_group('sh_sql_audit_log.group_sql_audit_admin')
            or self.env.user.has_group('base.group_system')
        ):
            raise AccessError(_("Se requiere rol de Administrador de Auditoría SQL para ejecutar SQL directo."))

    @api.model
    def _serialize_log_rows(self, rows):
        result = []
        for r in rows:
            ev = r[1]
            result.append({
                'id': r[0],
                'event_date': ev.strftime('%Y-%m-%d %H:%M:%S') if isinstance(ev, datetime.datetime) else str(ev),
                'operation': r[2],
                'table_name': r[3],
                'model_name': r[4],
                'res_id': r[5],
                'record_ref': r[6],
                'user_id': r[7],
                'user_login': r[8],
                'origin': r[9],
                'tx_id': r[10],
                'changed_fields': r[11],
                'old_values': r[12],
                'new_values': r[13],
                'summary': r[14],
            })
        return result

    @api.model
    def mcp_query_logs(
        self,
        model_name=None,
        table_name=None,
        res_id=None,
        operation=None,
        user_login=None,
        date_from=None,
        date_to=None,
        field_name=None,
        search_text=None,
        tx_id=None,
        limit=100,
        offset=0,
    ):
        """Read-only parameterized SQL audit query designed for Antigravity / MCP."""
        self._check_reader_access()
        limit = max(1, min(int(limit or 100), 500))
        offset = max(0, int(offset or 0))

        where = ["1=1"]
        params = []
        if model_name:
            where.append("model_name = %s")
            params.append(model_name)
        if table_name:
            where.append("table_name = %s")
            params.append(table_name)
        if res_id is not None:
            where.append("res_id = %s")
            params.append(int(res_id))
        if operation:
            where.append("operation = %s")
            params.append(operation.upper())
        if user_login:
            where.append("user_login ILIKE %s")
            params.append(f"%{user_login}%")
        if date_from:
            where.append("event_date >= %s")
            params.append(date_from)
        if date_to:
            where.append("event_date <= %s")
            params.append(date_to)
        if field_name:
            where.append("(changed_fields ILIKE %s OR old_values ? %s OR new_values ? %s)")
            params.extend([f"%{field_name}%", field_name, field_name])
        if search_text:
            like = f"%{search_text}%"
            where.append("(summary ILIKE %s OR record_ref ILIKE %s OR old_values::text ILIKE %s OR new_values::text ILIKE %s)")
            params.extend([like, like, like, like])
        if tx_id:
            where.append("tx_id = %s")
            params.append(str(tx_id))

        sql_query = f"""
            SELECT id, event_date, operation, table_name, model_name, res_id,
                   record_ref, user_id, user_login, origin, tx_id,
                   changed_fields, old_values, new_values, summary
            FROM sh_sql_audit_log
            WHERE {' AND '.join(where)}
            ORDER BY event_date DESC, id DESC
            LIMIT %s OFFSET %s
        """
        params.extend([limit, offset])
        self.env.cr.execute(sql_query, tuple(params))
        return self._serialize_log_rows(self.env.cr.fetchall())

    @api.model
    def mcp_get_record_timeline(self, model_name, res_id, limit=200):
        """Return chronological SQL history of a single record (including if deleted)."""
        self._check_reader_access()
        limit = max(1, min(int(limit or 200), 500))
        self.env.cr.execute(
            """
            SELECT id, event_date, operation, table_name, model_name, res_id,
                   record_ref, user_id, user_login, origin, tx_id,
                   changed_fields, old_values, new_values, summary
            FROM sh_sql_audit_log
            WHERE model_name = %s AND res_id = %s
            ORDER BY event_date ASC, id ASC
            LIMIT %s
            """,
            (model_name, int(res_id), limit),
        )
        return self._serialize_log_rows(self.env.cr.fetchall())

    @api.model
    def mcp_get_deleted_records(self, model_name=None, date_from=None, date_to=None, user_login=None, limit=100):
        """Return deleted records with their full pre-deletion JSONB snapshot."""
        return self.mcp_query_logs(
            model_name=model_name,
            operation='DELETE',
            date_from=date_from,
            date_to=date_to,
            user_login=user_login,
            limit=limit,
        )

    @api.model
    def mcp_get_transaction_bundle(self, tx_id):
        """Return all SQL changes captured within the same PostgreSQL transaction."""
        self._check_reader_access()
        self.env.cr.execute(
            """
            SELECT id, event_date, operation, table_name, model_name, res_id,
                   record_ref, user_id, user_login, origin, tx_id,
                   changed_fields, old_values, new_values, summary
            FROM sh_sql_audit_log
            WHERE tx_id = %s
            ORDER BY id ASC
            LIMIT 500
            """,
            (str(tx_id),),
        )
        return self._serialize_log_rows(self.env.cr.fetchall())

    @api.model
    def mcp_audit_summary(self, date_from=None, date_to=None):
        """Aggregate SQL audit activity by model, operation, and user_login."""
        self._check_reader_access()
        where = ["1=1"]
        params = []
        if date_from:
            where.append("event_date >= %s")
            params.append(date_from)
        if date_to:
            where.append("event_date <= %s")
            params.append(date_to)

        self.env.cr.execute(
            f"""
            SELECT model_name, operation, COALESCE(user_login, 'direct_sql') AS actor, COUNT(*) AS total
            FROM sh_sql_audit_log
            WHERE {' AND '.join(where)}
            GROUP BY model_name, operation, COALESCE(user_login, 'direct_sql')
            ORDER BY total DESC, model_name ASC
            LIMIT 200
            """,
            tuple(params),
        )
        return [
            {
                'model_name': row[0],
                'operation': row[1],
                'user_login': row[2],
                'count': row[3],
            }
            for row in self.env.cr.fetchall()
        ]

    @api.model
    def _validate_readonly_sql(self, query):
        if not query or not isinstance(query, str):
            raise UserError(_("La consulta SQL no puede estar vacía."))
        cleaned = query.strip()
        # Strip a single harmless trailing semicolon
        if cleaned.endswith(';'):
            cleaned = cleaned[:-1].strip()
        if ';' in cleaned:
            raise UserError(_("No se permiten múltiples sentencias SQL ni punto y coma internos."))
        if '--' in cleaned or '/*' in cleaned or '*/' in cleaned:
            raise UserError(_("No se permiten comentarios SQL en consultas MCP."))
        if not re.match(r"^(select|with)\b", cleaned, re.IGNORECASE):
            raise UserError(_("Solo se permiten consultas de lectura que inicien con SELECT o WITH."))
        # Strip single-quoted string literals before keyword scanning so filters like operation = 'DELETE' work
        unquoted = re.sub(r"'(?:''|[^'])*'", "''", cleaned)
        match = FORBIDDEN_SQL_KEYWORDS.search(unquoted)
        if match:
            raise UserError(_("Palabra clave SQL prohibida en modo solo lectura: '%s'.") % match.group(1))
        return cleaned

    @api.model
    def _json_safe_value(self, val):
        if val is None or isinstance(val, (bool, int, float, str)):
            return val
        if isinstance(val, (datetime.datetime, datetime.date)):
            return val.isoformat()
        if isinstance(val, (list, tuple)):
            return [self._json_safe_value(v) for v in val]
        if isinstance(val, dict):
            return {str(k): self._json_safe_value(v) for k, v in val.items()}
        return str(val)

    @api.model
    def mcp_readonly_sql(self, query, params=None, limit=200):
        """Execute a strictly validated read-only SELECT/WITH SQL query inside a READ ONLY savepoint."""
        self._check_admin_access()
        cleaned = self._validate_readonly_sql(query)
        limit = max(1, min(int(limit or 200), 500))
        wrapped = f"SELECT * FROM ({cleaned}) AS _mcp_q LIMIT {limit}"

        cr = self.env.cr
        with cr.savepoint():
            cr.execute("SET LOCAL TRANSACTION READ ONLY")
            cr.execute("SET LOCAL statement_timeout = '5000ms'")
            cr.execute(wrapped, tuple(params) if params else None)
            columns = [desc[0] for desc in (cr.description or [])]
            rows = [
                {col: self._json_safe_value(val) for col, val in zip(columns, row)}
                for row in cr.fetchall()
            ]
        return {
            'columns': columns,
            'row_count': len(rows),
            'rows': rows,
        }
