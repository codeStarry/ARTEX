-- Magpie, the local model gateway (a keyless OpenAI-compatible server on
-- http://127.0.0.1:3425/v1), becomes a selectable LLM profile format. The
-- idempotent schema supplies the DDL; this migration records the feature version.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','magpie','bedrock-gateway'));
