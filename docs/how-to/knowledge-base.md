# Knowledge base

Goal: let a flow or an agent answer from your documents, without a poisoned document being able to redirect a send.

## Steps

1. **Build → Knowledge → New knowledge base.** Pick its confidentiality (`public`, `internal`, `confidential`,
   `secret`).
2. **Drop documents** on it: `.txt .md .csv .html .pdf .docx`, up to 20 MB each (PDF up to 500 pages, 2,000 documents
   per knowledge base). Parsing runs in an isolated child process with no network and no secrets; the original
   file is not stored.
3. **Test a query** on the page. Keyword search (BM25) is built in and works offline. An admin can turn on semantic
   or hybrid search with an embedding provider.
4. **Allow flows:** add the flows that may search it. This is checked at publish and again at run time.
5. In the flow, add a **knowledge_search** step (or give an agent the `knowledge_search` tool).

## What is protected

- Every retrieved passage is **untrusted** and carries the knowledge base's confidentiality, even if an admin
  uploaded the document. A flow that takes a recipient from retrieved text is refused at publish.
- A `secret` knowledge base only uses an embedding server verified as local at every call.
- Documents with instruction-like text, hidden text, exfiltration patterns or look-alike addresses are flagged with a
  reason. Flagging is a warning, not the defense; an admin can quarantine a document.

Try it with the official `kb-assistant` pack (no external sinks at all) or
[use case 17](https://github.com/MujumdarSahil/Agent-OS-/blob/2.0/examples/usecases/17-knowledge-qa/README.md).
