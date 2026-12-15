# Audit Trail Pro (Odoo 19.0+e — Odoo.sh / On-Premise)

Módulo de auditoría integral para registrar operaciones CRUD (`create`, `write`, `unlink`) y ejecuciones de reglas de automatización (`base.automation`), con soporte de persistencia autónoma ante `ROLLBACK` de PostgreSQL.

## Características principales

- **Auditoría CRUD configurable por modelo (`audit.rule`):**
  - Selección de modelo y operaciones a vigilar (`Crear`, `Modificar`, `Eliminar`).
  - Exclusión de campos ruidosos o pesados por regla.
  - Opción **Persistir ante Rollback** por regla para modelos críticos (sin penalizar el rendimiento en modelos de bajo riesgo).
  - Caché en memoria (`@tools.ormcache`) para evitar sobrecoste en modelos no auditados.
- **Vigilancia selectiva de reglas de automatización (`base.automation`):**
  - Interruptor **Auditar ejecución** (`audit_enabled`) por regla de automatización y vista centralizada para activar/desactivar en lote.
  - Persistencia ante `ROLLBACK` **siempre activa** para automatizaciones vigiladas mediante `cr.postcommit` / `cr.postrollback` y cursor independiente (`registry.cursor()`).
  - Captura de duración (ms), registros afectados, estado final de transacción (`Confirmado`, `Revertido (Rollback)`, `Error`) y traza de excepción.
- **Inmutabilidad y seguridad (Odoo 19.0+e):**
  - Privilegio dedicado (`res.groups.privilege`) con dos niveles: **Auditor (Solo lectura)** y **Administrador de Auditoría**.
  - Bloqueo de modificación y borrado manual sobre `audit.log` y `audit.log.line`.
  - Tarea programada opcional (`ir.cron`) controlada por el parámetro `audit_trail_pro.retention_days` (`0` = desactivado).

## Instalación y uso

1. Copiar la carpeta `audit_trail_pro` en la ruta de addons de Odoo.sh / On-Premise.
2. Actualizar la lista de aplicaciones e instalar **Audit Trail Pro**.
3. Asignar el grupo **Auditor (Solo lectura)** o **Administrador de Auditoría** a los usuarios correspondientes.
4. Configurar reglas en **Auditoría → Configuración → Reglas de Modelos CRUD** (y pulsar **Activar**) o habilitar automatizaciones en **Auditoría → Configuración → Automatizaciones Vigiladas**.
