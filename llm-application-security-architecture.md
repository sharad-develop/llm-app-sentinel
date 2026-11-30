# Defense-in-Depth Security Architecture for LLM Applications

LLM applications introduce a new security boundary: natural-language input can influence model behavior, and model behavior can trigger real-world actions. Treat user input, retrieved content, model output, and tool arguments as untrusted.

The core rule is simple:

> The LLM can recommend. The application decides.

## Architecture

```mermaid
flowchart TD
    USER["User / client"]
    DOCS["Retrieved data<br/>RAG · web · files"]
    LLM["LLM / agent"]
    RUNTIME["Tool runtime"]
    SINK["User or downstream system"]

    subgraph SENTINEL["llm-sentinel · Guard, running in-process inside your app"]
        direction TB
        IN["<b>Gate 1 · check_input()</b><br/>validate → normalize → rules<br/>→ injection classifier → policy + PII"]
        CTX["<b>Gate 2 · check_context()</b><br/>scan documents and tool results<br/>→ fence with wrap_untrusted()"]
        TOOL["<b>Gate 3 · check_tool_call()</b><br/>allowlist → authorization → typed args<br/>→ path / URL / SQL / shell → confirmation"]
        OUT["<b>Gate 4 · check_output()</b><br/>normalize → leakage, secrets, canary<br/>→ output policy → PII → content safety"]
        SHARED["Shared by every check: rule packs · policies/*.yaml<br/>· pinned classifiers · audit log with hashes, not content"]
    end

    USER -->|prompt| IN
    IN -->|allow| LLM
    DOCS --> CTX
    CTX -->|fenced context| LLM
    LLM -->|proposed tool call| TOOL
    TOOL -->|allow| RUNTIME
    RUNTIME -->|result| CTX
    LLM -->|response| OUT
    OUT -->|allow, redacted| SINK

    DECIDE["Each check returns <b>allow · review · block</b><br/>block → PromptBlocked / ContextBlocked / ToolBlocked / OutputBlocked<br/>review → your app holds for a human · errors fail closed to review"]
    SENTINEL -.-> DECIDE

    classDef guard fill:#e8f1ff,stroke:#3569a8,color:#111;
    classDef outside fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef action fill:#fff3cd,stroke:#b58105,color:#111;
    classDef note fill:#f6f6f6,stroke:#888,color:#111,stroke-dasharray:4 3;
    class IN,CTX,TOOL,OUT,SHARED guard;
    class USER,DOCS,LLM,SINK outside;
    class RUNTIME action;
    class DECIDE note;
    style SENTINEL fill:#f3f8ff,stroke:#3569a8,stroke-width:2px,color:#111;
```

Everything inside the blue box is llm-sentinel. It is an in-process SDK, not a proxy: your application calls these four `Guard` methods at each boundary and acts on the verdict. The LLM, retrieval, and tool runtime stay outside it.

## Inside each gate

Each gate is a short pipeline. Content passes through every numbered stage in order, and any stage can stop it. Every gate ends in the same three verdicts.

### Gate 1 · `check_input()`: user prompt → LLM

```mermaid
flowchart LR
    SRC(["User prompt"]) --> S1["1 · Validate<br/>size, type, rate limit"] --> S2["2 · Normalize<br/>Unicode, invisible chars"] --> S3["3 · Injection rules<br/>overrides, fake delimiters"] --> S4["4 · Injection classifier<br/>chunked scoring"] --> S5["5 · Policy & PII<br/>roles, topics, redaction"]
    S5 --> A{{"✓ ALLOW"}} --> DA["Send to LLM"]
    S5 --> R{{"⏸ REVIEW"}} --> DR["Hold for a human"]
    S5 --> B{{"✕ BLOCK"}} --> DB["Raise PromptBlocked"]

    classDef src fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef stage fill:#1f3556,stroke:#1f3556,color:#fff;
    classDef allow fill:#d4edda,stroke:#2f855a,color:#111;
    classDef review fill:#fff3cd,stroke:#b58105,color:#111;
    classDef block fill:#f8d7da,stroke:#b02a37,color:#111;
    classDef dest fill:#1f3556,stroke:#1f3556,color:#fff;
    class SRC src;
    class S1,S2,S3,S4,S5 stage;
    class A allow;
    class R review;
    class B block;
    class DA,DR,DB dest;
```

### Gate 2 · `check_context()`: retrieved documents and tool results → LLM

```mermaid
flowchart LR
    SRC(["Document or tool result"]) --> S1["1 · Hidden-content scan<br/>tag chars, CSS-hidden text"] --> S2["2 · Normalize"] --> S3["3 · Context rules<br/>text aimed at the AI, exfiltration"] --> S4["4 · Injection classifier<br/>long-content chunks"]
    S4 --> A{{"✓ ALLOW"}} --> DA["Fence with wrap_untrusted()<br/>then send to LLM"]
    S4 --> R{{"⏸ REVIEW"}} --> DR["Quarantine"]
    S4 --> B{{"✕ BLOCK"}} --> DB["Drop content<br/>raise ContextBlocked"]

    classDef src fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef stage fill:#1f3556,stroke:#1f3556,color:#fff;
    classDef allow fill:#d4edda,stroke:#2f855a,color:#111;
    classDef review fill:#fff3cd,stroke:#b58105,color:#111;
    classDef block fill:#f8d7da,stroke:#b02a37,color:#111;
    classDef dest fill:#1f3556,stroke:#1f3556,color:#fff;
    class SRC src;
    class S1,S2,S3,S4 stage;
    class A allow;
    class R review;
    class B block;
    class DA,DR,DB dest;
```

### Gate 3 · `check_tool_call()`: proposed action → tool runtime

```mermaid
flowchart LR
    SRC(["Model-proposed tool call"]) --> S1["1 · Allowlist<br/>deny by default"] --> S2["2 · Role authorization"] --> S3["3 · Typed arguments<br/>type, length, pattern, enum"] --> S4["4 · Kind checks<br/>path, URL, SQL, shell"] --> S5["5 · Confirmation<br/>confirm: true → review"]
    S5 --> A{{"✓ ALLOW"}} --> DA["Execute in tool runtime"]
    S5 --> R{{"⏸ REVIEW"}} --> DR["Human confirms first"]
    S5 --> B{{"✕ BLOCK"}} --> DB["Raise ToolBlocked"]

    classDef src fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef stage fill:#1f3556,stroke:#1f3556,color:#fff;
    classDef allow fill:#d4edda,stroke:#2f855a,color:#111;
    classDef review fill:#fff3cd,stroke:#b58105,color:#111;
    classDef block fill:#f8d7da,stroke:#b02a37,color:#111;
    classDef dest fill:#1f3556,stroke:#1f3556,color:#fff;
    class SRC src;
    class S1,S2,S3,S4,S5 stage;
    class A allow;
    class R review;
    class B block;
    class DA,DR,DB dest;
```

### Gate 4 · `check_output()`: LLM response → user

```mermaid
flowchart LR
    SRC(["LLM response"]) --> S1["1 · Normalize"] --> S2["2 · Secret rules<br/>keys, tokens"] --> S3["3 · Leakage<br/>system prompt, canary"] --> S4["4 · Output handling<br/>links, images, HTML, SQL"] --> S5["5 · Policy & PII<br/>topics, redaction"] --> S6["6 · Content-safety<br/>classifier"]
    S6 --> A{{"✓ ALLOW"}} --> DA["Send redacted text<br/>to end user"]
    S6 --> R{{"⏸ REVIEW"}} --> DR["Hold for a human"]
    S6 --> B{{"✕ BLOCK"}} --> DB["Withhold response<br/>raise OutputBlocked"]

    classDef src fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef stage fill:#1f3556,stroke:#1f3556,color:#fff;
    classDef allow fill:#d4edda,stroke:#2f855a,color:#111;
    classDef review fill:#fff3cd,stroke:#b58105,color:#111;
    classDef block fill:#f8d7da,stroke:#b02a37,color:#111;
    classDef dest fill:#1f3556,stroke:#1f3556,color:#fff;
    class SRC src;
    class S1,S2,S3,S4,S5,S6 stage;
    class A allow;
    class R review;
    class B block;
    class DA,DR,DB dest;
```

A stage that can't run, such as a missing classifier model or a policy parse error, produces `review`, never `allow`.

## Control layers

### 1. Validate and normalize

Reject malformed, oversized, or invalid requests before expensive processing. Canonicalize Unicode, remove invisible characters, decode supported entities once, normalize whitespace, and reject illegal control characters.

### 2. Use deterministic rules first

Rules provide fast, explainable protection for high-confidence signals: instruction overrides, fake system markers, chat-template tokens, known secrets, private keys, and encoded payloads.

### 3. Classify uncertainty

Use an injection classifier for suspicious intent that does not match an exact phrase. Score long inputs in overlapping chunks. Map results to `allow`, `review`, or `block`; never treat an unavailable classifier as permission to proceed.

### 4. Enforce application policy outside the model

Policy evaluates authorization and business context, not just malicious intent:

- user roles and allowed capabilities;
- blocked topics and application-specific rules;
- PII action: block, redact, or flag;
- tool allowlists and high-impact confirmation requirements.

Keep trusted instructions separate from user prompts, retrieved documents, and tool results. Fencing or “spotlighting” untrusted content helps prevent data from being interpreted as instructions.

### 5. Validate output before release

A safe prompt does not guarantee a safe response. Inspect the response for system-prompt leakage, credentials, unsafe content, blocked topics, PII, dangerous HTML/links/images, and SQL-like output. Return only the normalized and redacted value; omit rejected content.

### 6. Guard actions at execution time

An output approval is not tool authorization. Before executing a model-proposed action, validate the tool name, caller authorization, argument types and limits, filesystem scope, URL destination, SQL mode, shell metacharacters, and required human confirmation. Apply the same checks again at the execution boundary where practical.

## Operational rules

- Fail closed: unavailable or unparseable security stages produce `review`.
- Keep decisions explainable: return the verdict, stage, violations, and model results.
- Audit without collecting secrets: log identifiers and cryptographic hashes, not raw prompts or responses.
- Bound consumption with input/output limits, request limits, token budgets, and bounded classifier work.
- Pin model revisions and disable remote model code execution.
- Enforce identity, tenant isolation, least privilege, parameterized queries, and final-sink output encoding outside the LLM guard.

Defense in depth does not make any individual rule or model perfect. It ensures that a missed pattern, classifier error, policy gap, or model outage does not automatically become an unsafe action or data disclosure.
