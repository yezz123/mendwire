# A central repository whose agents remember

This is [the usual example](../central) with a [team of agents](../../docs/team.md)
that keeps what it learned in a Postgres with pgvector.
It also remembers which pull requests people closed, and why.
[A memory in a database](../../docs/memory-database.md) explains every step. Keep the
repository private: the summary of a run can show facts about your projects. In short:

1. Copy `../central`, and put this workflow in the place of its `mendwire.yml` in
   `.github/workflows`.
2. Run [`memory.sql`](memory.sql) once in a database of its own, and give both users a
   password.
3. Save the secrets `MENDWIRE_MEMORY_READ_URL`, `MENDWIRE_MEMORY_WRITE_URL` and
   `LLM_GATEWAY_API_KEY`.
4. Turn the team on in `mendwire.yml`, and triage, because only that learns facts:

   ```yaml
   team:
     enabled: true
   triage:
     mode: watch
     model: llmgateway/glm-5.4
   ```
