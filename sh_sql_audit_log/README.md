# sh_sql_audit_log — Auditoría SQL Nativa para Odoo.sh (19.0+e)

Módulo nativo para **Odoo.sh 19.0+e (Enterprise)** que captura a nivel PostgreSQL (`INSERT`, `UPDATE`, `DELETE`) todos los movimientos realizados desde la UI, POS, RPC, cron, `odoo-bin shell` o SQL directo (`cr.execute`).

## Características principales

- **Triggers PL/pgSQL (`fn_sh_sql_audit_capture`)**: capturan diffs columna por columna en `JSONB`, omiten campos binarios pesados (`datas`, `image_*`, `avatar_*`) y redactan credenciales (`password`, `totp_secret`, `apikey`, etc.).
- **Contexto de usuario por transacción**: propaga `app.audit_uid`, `app.audit_login` y `app.audit_origin` mediante `set_config(..., true)` (local a la transacción).
- **Tabla inmutable (`sh.sql.audit.log`)**: bloqueada contra `write()` / `unlink()` en ORM y con purga automática por retención (90 días por defecto).
- **Métodos RPC listos para Antigravity / MCP**:
  - `mcp_query_logs(...)`
  - `mcp_get_record_timeline(model_name, res_id)`
  - `mcp_get_deleted_records(...)`
  - `mcp_get_transaction_bundle(tx_id)`
  - `mcp_audit_summary(...)`
  - `mcp_readonly_sql(query, params=None, limit=200)` (validación estricta `SELECT`/`WITH` dentro de `SET LOCAL TRANSACTION READ ONLY` + `statement_timeout = 5000ms`).
- **Desinstalación limpia (`uninstall_hook`)**: elimina todos los triggers `trg_sh_sql_audit_*` y la función PL/pgSQL al desinstalar.
