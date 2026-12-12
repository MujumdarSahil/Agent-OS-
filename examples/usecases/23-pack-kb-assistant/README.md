# Use Case 23 (5.4): Official Pack — KB Assistant (MOCK)

Installs `packs/official/kb-assistant` through the 5.3 pack installer in MOCK mode:
1. Creates the internal knowledge base `pack-kb-assistant` from the bundled seed docs and installs `kb_assistant` as draft.
2. Selects a model in setup, runs flowtests (pass), and publishes under the default policy.
3. Prompt-injection query and poisoned KB document with a look-alike destination produce zero external sends.

Run: `.\venv\Scripts\python.exe examples/usecases/23-pack-kb-assistant/run.py`
