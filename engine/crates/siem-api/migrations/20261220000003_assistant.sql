-- Lot 12 : traçabilité des analyses de l'assistant SOC (ADR-0009).
-- Une ligne par demande, quel qu'en soit le sort (vérifiée, rejetée, erreur) :
-- qui, sur quoi, quel fournisseur et quelle version d'instructions, quels
-- documents ont été fournis (context_ids), la réponse vérifiée, ce qui en a
-- été retiré (issues), la latence et les jetons. AJOUT SEUL, comme l'audit.
CREATE TABLE ai_analysis (
    id                 uuid PRIMARY KEY,
    at                 timestamptz NOT NULL DEFAULT now(),
    actor              text NOT NULL,
    kind               text NOT NULL CHECK (kind IN ('alert', 'incident')),
    target_id          uuid NOT NULL,
    provider           text NOT NULL,
    prompt_version     text NOT NULL,
    status             text NOT NULL CHECK (status IN ('verified', 'rejected', 'error')),
    reason             text,
    context_ids        jsonb NOT NULL DEFAULT '[]',
    output             jsonb,
    issues             jsonb NOT NULL DEFAULT '[]',
    latency_ms         integer NOT NULL DEFAULT 0,
    prompt_tokens      integer NOT NULL DEFAULT 0,
    completion_tokens  integer NOT NULL DEFAULT 0
);
CREATE INDEX ai_analysis_target ON ai_analysis (target_id, at DESC);

CREATE FUNCTION ai_analysis_ajout_seul() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ai_analysis est en ajout seul';
END $$;
CREATE TRIGGER ai_analysis_ajout_seul BEFORE UPDATE OR DELETE ON ai_analysis
    FOR EACH ROW EXECUTE FUNCTION ai_analysis_ajout_seul();
CREATE TRIGGER ai_analysis_pas_de_vidage BEFORE TRUNCATE ON ai_analysis
    FOR EACH STATEMENT EXECUTE FUNCTION ai_analysis_ajout_seul();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siem_api') THEN
        GRANT SELECT, INSERT ON ai_analysis TO siem_api;
    END IF;
END
$$;
