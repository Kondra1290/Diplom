# Project context

## External conversation history

Previous ChatGPT discussion:
https://chatgpt.com/share/6a68bbab-daf0-83ea-ab59-ae2fee1c7c21

This conversation contains earlier analysis and architectural decisions
for the password manager project.

## Current authoritative sources

When information conflicts, use the following priority:

1. Current repository state and git diff
2. docs/deep-research-report.md
3. docs/НИР2_Кондрашов.pdf, Chapter 2, pages 10–25
4. AGENTS.md
5. Shared ChatGPT conversation

## Important correction

The user does NOT enter a username or password into the password manager.

Authentication/identity model:

client certificate
-> certificate validation
-> determine user identity
-> OpenLDAP lookup
-> obtain groups/attributes
-> OPA policy evaluation
-> Vault on allow
-> PostgreSQL audit

OpenLDAP is not used for password authentication of application users.