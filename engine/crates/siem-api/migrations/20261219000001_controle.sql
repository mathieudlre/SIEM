-- Plan de contrôle (lot 6, ADR-0004) : état des alertes et journal d'audit.
-- Exécuté par le compte de migration (siem_migrate), propriétaire des tables.
-- Le compte applicatif (siem_api) n'a que les droits listés en fin de fichier.

-- État de travail d'une alerte. L'alerte elle-même (immuable) reste dans
-- OpenSearch ; alert_id = son identifiant déterministe (UUID v5).
CREATE TABLE alert_state (
    alert_id    uuid        PRIMARY KEY,
    os_index    text        NOT NULL,             -- index OpenSearch du document d'alerte
    alert_ts    timestamptz NOT NULL,
    rule_id     text        NOT NULL,
    rule_name   text        NOT NULL,
    level       text        NOT NULL,
    risk_score  real,
    host_name   text,
    source_ip   text,
    message     text        NOT NULL,
    status      text        NOT NULL DEFAULT 'new'
                CHECK (status IN ('new', 'acknowledged', 'in_progress', 'closed')),
    verdict     text        CHECK (verdict IN ('true_positive', 'false_positive', 'benign')),
    assignee    text,
    -- contrôle de concurrence optimiste : chaque modification l'incrémente
    version     integer     NOT NULL DEFAULT 1,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    -- une alerte close a toujours un verdict, et seulement elle
    CONSTRAINT verdict_si_close CHECK ((status = 'closed') = (verdict IS NOT NULL))
);
CREATE INDEX alert_state_status_ts ON alert_state (status, alert_ts DESC);
CREATE INDEX alert_state_ts ON alert_state (alert_ts DESC);

-- Journal d'audit (ADR-0008, étape 2) : un enregistrement par fait, chaîné par
-- SHA-256. « doc » est le JSON exact sur lequel l'empreinte a été calculée.
CREATE TABLE audit_log (
    seq         bigint      PRIMARY KEY CHECK (seq > 0),
    at          text        NOT NULL,
    actor       text        NOT NULL,
    action      text        NOT NULL,
    object_type text        NOT NULL,
    object_id   text        NOT NULL,
    hash        char(64)    NOT NULL UNIQUE,
    doc         text        NOT NULL
);
CREATE INDEX audit_log_object ON audit_log (object_type, object_id);

-- Ajout seul : UPDATE, DELETE et TRUNCATE sont refusés, quel que soit le compte
-- (seul un super-utilisateur pourrait désactiver le déclencheur).
CREATE FUNCTION audit_log_ajout_seul() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'journal d''audit en ajout seul : % refusé', TG_OP;
END
$$;
CREATE TRIGGER audit_log_pas_de_modification
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_ajout_seul();
CREATE TRIGGER audit_log_pas_de_vidage
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_ajout_seul();

-- Droits du compte applicatif (s'il existe : il est créé à l'initialisation du
-- serveur ; absent dans les bases éphémères des tests).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siem_api') THEN
        GRANT SELECT, INSERT, UPDATE ON alert_state TO siem_api;
        GRANT SELECT, INSERT ON audit_log TO siem_api;
    END IF;
END
$$;
