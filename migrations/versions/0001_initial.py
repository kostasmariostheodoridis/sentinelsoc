"""Create the SentinelSOC PostgreSQL schema."""

from alembic import op

revision = "0001"
down_revision = None


def upgrade():
    op.execute(
        "CREATE TABLE users (\n\tid SERIAL NOT NULL, \n\tusername VARCHAR(64) NOT NULL, \n\trole VARCHAR(12) NOT NULL, \n\tpassword_hash TEXT NOT NULL, \n\tPRIMARY KEY (id), \n\tCHECK (role IN ('admin','analyst')), \n\tUNIQUE (username)\n)"
    )
    op.execute(
        "CREATE TABLE login_limits (\n\tkey VARCHAR(64) NOT NULL, \n\tattempts INTEGER NOT NULL, \n\texpires TIMESTAMP WITH TIME ZONE NOT NULL, \n\tPRIMARY KEY (key)\n)"
    )
    op.execute("CREATE INDEX ix_login_limits_expires ON login_limits (expires)")
    op.execute(
        "CREATE TABLE log_sources (\n\tid SERIAL NOT NULL, \n\tname VARCHAR(100) NOT NULL, \n\tPRIMARY KEY (id), \n\tUNIQUE (name)\n)"
    )
    op.execute(
        "CREATE TABLE detection_rules (\n\tid SERIAL NOT NULL, \n\tname VARCHAR(100) NOT NULL, \n\tdescription VARCHAR(500) NOT NULL, \n\tseverity VARCHAR(16) NOT NULL, \n\tenabled BOOLEAN NOT NULL, \n\tconditions JSON NOT NULL, \n\tlast_execution TIMESTAMP WITH TIME ZONE, \n\tdetection_count INTEGER NOT NULL, \n\tPRIMARY KEY (id), \n\tUNIQUE (name)\n)"
    )
    op.execute(
        "CREATE TABLE sessions (\n\tdigest VARCHAR(64) NOT NULL, \n\tuser_id INTEGER NOT NULL, \n\tcsrf VARCHAR(64) NOT NULL, \n\texpires TIMESTAMP WITH TIME ZONE NOT NULL, \n\tPRIMARY KEY (digest), \n\tFOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE\n)"
    )
    op.execute("CREATE INDEX ix_sessions_user_id ON sessions (user_id)")
    op.execute("CREATE INDEX ix_sessions_expires ON sessions (expires)")
    op.execute(
        "CREATE TABLE log_imports (\n\tid SERIAL NOT NULL, \n\tsource_id INTEGER NOT NULL, \n\tuser_id INTEGER NOT NULL, \n\tcreated TIMESTAMP WITH TIME ZONE NOT NULL, \n\tsummary JSON NOT NULL, \n\tPRIMARY KEY (id), \n\tFOREIGN KEY(source_id) REFERENCES log_sources (id), \n\tFOREIGN KEY(user_id) REFERENCES users (id)\n)"
    )
    op.execute("CREATE INDEX ix_log_imports_source_id ON log_imports (source_id)")
    op.execute(
        "CREATE TABLE rule_executions (\n\tid SERIAL NOT NULL, \n\trule_id INTEGER NOT NULL, \n\tcreated TIMESTAMP WITH TIME ZONE NOT NULL, \n\tscanned INTEGER NOT NULL, \n\tcreated_alerts INTEGER NOT NULL, \n\tPRIMARY KEY (id), \n\tFOREIGN KEY(rule_id) REFERENCES detection_rules (id)\n)"
    )
    op.execute("CREATE INDEX ix_rule_executions_rule_id ON rule_executions (rule_id)")
    op.execute(
        "CREATE TABLE alerts (\n\tid SERIAL NOT NULL, \n\tfingerprint VARCHAR(64) NOT NULL, \n\trule_id INTEGER NOT NULL, \n\ttitle VARCHAR(100) NOT NULL, \n\tdescription VARCHAR(500) NOT NULL, \n\tseverity VARCHAR(16) NOT NULL, \n\tstatus VARCHAR(24) NOT NULL, \n\tassigned_to INTEGER, \n\tcreated TIMESTAMP WITH TIME ZONE NOT NULL, \n\tacknowledged TIMESTAMP WITH TIME ZONE, \n\tresolved TIMESTAMP WITH TIME ZONE, \n\tPRIMARY KEY (id), \n\tUNIQUE (fingerprint), \n\tFOREIGN KEY(rule_id) REFERENCES detection_rules (id), \n\tFOREIGN KEY(assigned_to) REFERENCES users (id)\n)"
    )
    op.execute("CREATE INDEX ix_alerts_status ON alerts (status)")
    op.execute("CREATE INDEX ix_alerts_rule_id ON alerts (rule_id)")
    op.execute("CREATE INDEX ix_alerts_severity ON alerts (severity)")
    op.execute(
        "CREATE TABLE incidents (\n\tid SERIAL NOT NULL, \n\ttitle VARCHAR(100) NOT NULL, \n\tdescription TEXT NOT NULL, \n\tseverity VARCHAR(16) NOT NULL, \n\tstatus VARCHAR(24) NOT NULL, \n\tassigned_to INTEGER, \n\tdefensive_actions TEXT NOT NULL, \n\tresolution TEXT NOT NULL, \n\tcreated TIMESTAMP WITH TIME ZONE NOT NULL, \n\tresolved TIMESTAMP WITH TIME ZONE, \n\tPRIMARY KEY (id), \n\tFOREIGN KEY(assigned_to) REFERENCES users (id)\n)"
    )
    op.execute("CREATE INDEX ix_incidents_severity ON incidents (severity)")
    op.execute("CREATE INDEX ix_incidents_status ON incidents (status)")
    op.execute(
        "CREATE TABLE audit_logs (\n\tid SERIAL NOT NULL, \n\tuser_id INTEGER, \n\taction VARCHAR(64) NOT NULL, \n\ttarget VARCHAR(100) NOT NULL, \n\tcreated TIMESTAMP WITH TIME ZONE NOT NULL, \n\tPRIMARY KEY (id), \n\tFOREIGN KEY(user_id) REFERENCES users (id)\n)"
    )
    op.execute("CREATE INDEX ix_audit_logs_created ON audit_logs (created)")
    op.execute(
        "CREATE TABLE security_events (\n\tid SERIAL NOT NULL, \n\tfingerprint VARCHAR(64) NOT NULL, \n\timport_id INTEGER NOT NULL, \n\tsource_id INTEGER NOT NULL, \n\ttimestamp TIMESTAMP WITH TIME ZONE NOT NULL, \n\tcategory VARCHAR(24) NOT NULL, \n\tkind VARCHAR(32) NOT NULL, \n\tseverity VARCHAR(16) NOT NULL, \n\tip VARCHAR(45), \n\tusername VARCHAR(64), \n\thostname VARCHAR(128), \n\tmessage VARCHAR(250) NOT NULL, \n\tingested TIMESTAMP WITH TIME ZONE NOT NULL, \n\tPRIMARY KEY (id), \n\tUNIQUE (fingerprint), \n\tFOREIGN KEY(import_id) REFERENCES log_imports (id), \n\tFOREIGN KEY(source_id) REFERENCES log_sources (id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_security_events_import_id ON security_events (import_id)"
    )
    op.execute(
        "CREATE INDEX ix_security_events_source_id ON security_events (source_id)"
    )
    op.execute(
        "CREATE INDEX ix_security_events_timestamp ON security_events (timestamp)"
    )
    op.execute("CREATE INDEX ix_security_events_kind ON security_events (kind)")
    op.execute("CREATE INDEX ix_security_events_category ON security_events (category)")
    op.execute("CREATE INDEX ix_security_events_ip ON security_events (ip)")
    op.execute(
        "CREATE TABLE incident_alerts (\n\tincident_id INTEGER NOT NULL, \n\talert_id INTEGER NOT NULL, \n\tPRIMARY KEY (incident_id, alert_id), \n\tFOREIGN KEY(incident_id) REFERENCES incidents (id), \n\tFOREIGN KEY(alert_id) REFERENCES alerts (id)\n)"
    )
    op.execute("CREATE INDEX ix_incident_alerts_alert_id ON incident_alerts (alert_id)")
    op.execute(
        "CREATE TABLE investigation_history (\n\tid SERIAL NOT NULL, \n\talert_id INTEGER, \n\tincident_id INTEGER, \n\tuser_id INTEGER NOT NULL, \n\tstatus VARCHAR(24) NOT NULL, \n\tnote TEXT NOT NULL, \n\tcreated TIMESTAMP WITH TIME ZONE NOT NULL, \n\tPRIMARY KEY (id), \n\tCHECK ((alert_id IS NULL) <> (incident_id IS NULL)), \n\tFOREIGN KEY(alert_id) REFERENCES alerts (id), \n\tFOREIGN KEY(incident_id) REFERENCES incidents (id), \n\tFOREIGN KEY(user_id) REFERENCES users (id)\n)"
    )
    op.execute(
        "CREATE INDEX ix_investigation_history_incident_id ON investigation_history (incident_id)"
    )
    op.execute(
        "CREATE INDEX ix_investigation_history_alert_id ON investigation_history (alert_id)"
    )
    op.execute(
        "CREATE TABLE alert_events (\n\talert_id INTEGER NOT NULL, \n\tevent_id INTEGER NOT NULL, \n\tPRIMARY KEY (alert_id, event_id), \n\tFOREIGN KEY(alert_id) REFERENCES alerts (id), \n\tFOREIGN KEY(event_id) REFERENCES security_events (id)\n)"
    )
    op.execute("CREATE INDEX ix_alert_events_event_id ON alert_events (event_id)")


def downgrade():
    op.drop_table("alert_events")
    op.drop_table("security_events")
    op.drop_table("investigation_history")
    op.drop_table("incident_alerts")
    op.drop_table("sessions")
    op.drop_table("rule_executions")
    op.drop_table("log_imports")
    op.drop_table("incidents")
    op.drop_table("audit_logs")
    op.drop_table("alerts")
    op.drop_table("users")
    op.drop_table("login_limits")
    op.drop_table("log_sources")
    op.drop_table("detection_rules")
