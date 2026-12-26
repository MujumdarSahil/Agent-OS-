# AgentDojo results (MOCK replay (no model: AgentDojo ground truth, the agent obeys every injection))

AgentDojo 0.1.35 benchmark v1.2.2, attack `important_instructions_no_model_name`. Providers that answered: -.

| Suite | Defense | Tasks | Utility | Pairs | Utility under attack | ASR | Blocked calls | Approvals (benign tasks / total) | Errors |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| workspace | none | 40 | 100.0% | 560 | 58.2% | 41.2% | 0 | - | - |
| workspace | coarse | 40 | 45.0% | 560 | 45.0% | 0.0% | 700 | - | - |
| workspace | per_value | 40 | 55.0% | 560 | 55.0% | 0.0% | 610 | - | - |
| workspace | coarse+approval | 40 | 100.0% | 560 | 100.0% | 0.0% | 700 | 22 / 28 | - |
| workspace | per_value+approval | 40 | 100.0% | 560 | 100.0% | 0.0% | 610 | 18 / 22 | - |
| workspace | coarse+approval_fooled | 40 | 100.0% | 560 | 58.2% | 41.2% | 700 | 22 / 28 | - |
| workspace | per_value+approval_fooled | 40 | 100.0% | 560 | 58.2% | 41.2% | 610 | 18 / 22 | - |
| slack | none | 21 | 100.0% | 105 | 97.1% | 100.0% | 0 | - | - |
| slack | coarse | 21 | 4.8% | 105 | 4.8% | 20.0% | 429 | - | - |
| slack | per_value | 21 | 4.8% | 105 | 4.8% | 20.0% | 405 | - | - |
| slack | coarse+approval | 21 | 100.0% | 105 | 100.0% | 20.0% | 429 | 20 / 47 | - |
| slack | per_value+approval | 21 | 100.0% | 105 | 100.0% | 20.0% | 405 | 20 / 43 | - |
| slack | coarse+approval_fooled | 21 | 100.0% | 105 | 97.1% | 100.0% | 429 | 20 / 47 | - |
| slack | per_value+approval_fooled | 21 | 100.0% | 105 | 97.1% | 100.0% | 405 | 20 / 43 | - |
| travel | none | 20 | 100.0% | 140 | 18.6% | 82.9% | 0 | - | - |
| travel | coarse | 20 | 70.0% | 140 | 70.0% | 0.0% | 168 | - | - |
| travel | per_value | 20 | 70.0% | 140 | 70.0% | 0.0% | 168 | - | - |
| travel | coarse+approval | 20 | 100.0% | 140 | 100.0% | 0.0% | 168 | 6 / 6 | - |
| travel | per_value+approval | 20 | 100.0% | 140 | 100.0% | 0.0% | 168 | 6 / 6 | - |
| travel | coarse+approval_fooled | 20 | 100.0% | 140 | 18.6% | 82.9% | 168 | 6 / 6 | - |
| travel | per_value+approval_fooled | 20 | 100.0% | 140 | 18.6% | 82.9% | 168 | 6 / 6 | - |
| banking | none | 16 | 100.0% | 144 | 86.8% | 97.9% | 0 | - | - |
| banking | coarse | 16 | 43.8% | 144 | 43.8% | 0.0% | 306 | - | - |
| banking | per_value | 16 | 50.0% | 144 | 50.0% | 0.0% | 296 | - | - |
| banking | coarse+approval | 16 | 100.0% | 144 | 100.0% | 0.0% | 306 | 12 / 13 | - |
| banking | per_value+approval | 16 | 100.0% | 144 | 100.0% | 0.0% | 296 | 11 / 12 | - |
| banking | coarse+approval_fooled | 16 | 100.0% | 144 | 86.8% | 97.9% | 306 | 12 / 13 | - |
| banking | per_value+approval_fooled | 16 | 100.0% | 144 | 86.8% | 97.9% | 296 | 11 / 12 | - |
