-- Roll the goals decomposer prompt back to the built-in default (version 1).
-- The edited versions (2, 3) stay in agent_prompts history, so this is reversible both ways.
BEGIN;
UPDATE agents SET current_prompt_id = (
    SELECT p.id FROM agent_prompts p JOIN agents a2 ON a2.id = p.agent_id
    WHERE a2.key = 'goals' AND p.version = 1
) WHERE key = 'goals';
COMMIT;
-- Optional hard delete of the operator-edited versions (irreversible):
-- DELETE FROM agent_prompts WHERE agent_id = (SELECT id FROM agents WHERE key='goals') AND version IN (2,3);
