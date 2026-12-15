def _reset_cursor_audit_cache(cr):
    """Clear per-transaction audit cache on commit/rollback."""
    if hasattr(cr, '_sh_audit_last'):
        cr._sh_audit_last = None
    if hasattr(cr, '_sh_audit_hooks_registered'):
        cr._sh_audit_hooks_registered = False


def set_sql_audit_context(cr, uid=None, login=None, origin='orm'):
    """Propagate Odoo user and origin to PostgreSQL transaction-local settings (is_local=true)."""
    if cr is None:
        return
    try:
        uid_str = str(int(uid)) if uid else ''
        login_str = str(login or '')
        origin_str = str(origin or 'orm')

        last = getattr(cr, '_sh_audit_last', None)
        current = (uid_str, login_str, origin_str)
        if last == current:
            return

        if not getattr(cr, '_sh_audit_hooks_registered', False):
            cr.postcommit.add(lambda: _reset_cursor_audit_cache(cr))
            cr.postrollback.add(lambda: _reset_cursor_audit_cache(cr))
            cr._sh_audit_hooks_registered = True

        cr.execute(
            """
            SELECT
                set_config('app.audit_uid', %s, true),
                set_config('app.audit_login', %s, true),
                set_config('app.audit_origin', %s, true)
            """,
            (uid_str, login_str, origin_str),
        )
        cr._sh_audit_last = current
    except Exception:
        # Never break business transactions or aborted cursors during boot/error handling
        pass
