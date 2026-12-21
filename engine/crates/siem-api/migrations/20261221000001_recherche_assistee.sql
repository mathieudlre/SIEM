-- Lot 12b : la recherche en langage naturel est tracée comme les analyses
-- (question, plan proposé, plan accepté ou refusé). Pas de cible : target_id
-- vaut l'UUID nul. La table reste en AJOUT SEUL.
ALTER TABLE ai_analysis DROP CONSTRAINT ai_analysis_kind_check;
ALTER TABLE ai_analysis ADD CONSTRAINT ai_analysis_kind_check
    CHECK (kind IN ('alert', 'incident', 'search'));
