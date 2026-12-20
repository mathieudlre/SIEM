-- Lot 7 : gestion des incidents (ARCHITECTURE.md §7 et §8).
-- Un incident regroupe des alertes ; sa timeline, ses commentaires et ses preuves
-- sont en AJOUT SEUL (chaîne de conservation) ; ses tâches ont un statut.

CREATE TABLE incident (
    id            uuid        PRIMARY KEY,
    title         text        NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    description   text        NOT NULL DEFAULT '' CHECK (length(description) <= 4000),
    severity      text        NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status        text        NOT NULL DEFAULT 'open' CHECK (status IN
                  ('open', 'triage', 'investigating', 'containment', 'eradication',
                   'recovery', 'post_incident', 'closed')),
    assignee      text,
    created_by    text        NOT NULL,
    -- regroupement automatique : « règle:valeur » (ex. same-source-ip:10.0.0.5)
    grouping_key  text,
    opened_at     timestamptz NOT NULL DEFAULT now(),
    -- première prise en charge (sortie de « open ») : MTTA
    triaged_at    timestamptz,
    closed_at     timestamptz,
    -- motif de clôture (faux positif, leçons...) : obligatoire pour clore
    resolution    text        CHECK (resolution IS NULL OR length(resolution) <= 4000),
    last_alert_at timestamptz,
    version       integer     NOT NULL DEFAULT 1,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT resolution_si_close CHECK (status <> 'closed' OR resolution IS NOT NULL)
);
CREATE INDEX incident_status ON incident (status, opened_at DESC);
CREATE INDEX incident_grouping ON incident (grouping_key, last_alert_at) WHERE status <> 'closed';

-- Une alerte appartient à un incident au plus
CREATE TABLE incident_alert (
    alert_id    uuid        PRIMARY KEY REFERENCES alert_state (alert_id),
    incident_id uuid        NOT NULL REFERENCES incident (id),
    added_by    text        NOT NULL,
    added_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX incident_alert_incident ON incident_alert (incident_id);

-- Timeline : création, transitions, commentaires, rattachements, tâches, preuves
CREATE TABLE incident_event (
    seq         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id uuid        NOT NULL REFERENCES incident (id),
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text        NOT NULL,
    kind        text        NOT NULL,
    data        jsonb       NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX incident_event_incident ON incident_event (incident_id, seq);

CREATE TABLE incident_task (
    id          uuid        PRIMARY KEY,
    incident_id uuid        NOT NULL REFERENCES incident (id),
    title       text        NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    status      text        NOT NULL DEFAULT 'todo' CHECK (status IN ('todo', 'done')),
    assignee    text,
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    done_by     text,
    done_at     timestamptz
);
CREATE INDEX incident_task_incident ON incident_task (incident_id);

-- Preuves : contenu borné (1 Mio), empreinte calculée par siem-api
CREATE TABLE evidence (
    id           uuid        PRIMARY KEY,
    incident_id  uuid        NOT NULL REFERENCES incident (id),
    kind         text        NOT NULL CHECK (kind IN ('file', 'event')),
    name         text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    description  text        NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    -- fichier : contenu ; événement : index/_id du document OpenSearch
    location     text,
    content      bytea       CHECK (content IS NULL OR length(content) <= 1048576),
    size         integer     NOT NULL,
    sha256       char(64)    NOT NULL,
    collected_by text        NOT NULL,
    collected_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX evidence_incident ON evidence (incident_id);

-- Ajout seul pour la timeline et les preuves (même principe que audit_log)
CREATE FUNCTION incident_ajout_seul() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% en ajout seul : % refusé', TG_TABLE_NAME, TG_OP;
END
$$;
CREATE TRIGGER incident_event_ajout_seul BEFORE UPDATE OR DELETE ON incident_event
    FOR EACH ROW EXECUTE FUNCTION incident_ajout_seul();
CREATE TRIGGER incident_event_pas_de_vidage BEFORE TRUNCATE ON incident_event
    FOR EACH STATEMENT EXECUTE FUNCTION incident_ajout_seul();
CREATE TRIGGER evidence_ajout_seul BEFORE UPDATE OR DELETE ON evidence
    FOR EACH ROW EXECUTE FUNCTION incident_ajout_seul();
CREATE TRIGGER evidence_pas_de_vidage BEFORE TRUNCATE ON evidence
    FOR EACH STATEMENT EXECUTE FUNCTION incident_ajout_seul();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siem_api') THEN
        GRANT SELECT, INSERT, UPDATE ON incident, incident_task TO siem_api;
        -- détacher une alerte rattachée par erreur (tracé dans la timeline et l'audit)
        GRANT SELECT, INSERT, DELETE ON incident_alert TO siem_api;
        GRANT SELECT, INSERT ON incident_event, evidence TO siem_api;
        GRANT USAGE ON SEQUENCE incident_event_seq_seq TO siem_api;
    END IF;
END
$$;
