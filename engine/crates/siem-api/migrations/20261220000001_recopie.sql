-- Lot 6b : suivi de la recopie du statut dans OpenSearch (siem.workflow).
-- os_synced_version = dernière version de alert_state recopiée avec succès.
-- La version 1 (alerte reçue, jamais triée) n'a rien à recopier : les tableaux
-- de bord lisent l'absence de siem.workflow comme « nouvelle ».
-- Les alertes déjà triées avant ce lot sont recopiées une fois par la tâche de
-- resynchronisation (opération idempotente).
ALTER TABLE alert_state ADD COLUMN os_synced_version integer NOT NULL DEFAULT 1;
CREATE INDEX alert_state_unsynced ON alert_state (updated_at) WHERE os_synced_version < version;
