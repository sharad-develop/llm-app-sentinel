# Defense-in-Depth Security Architecture for LLM Applications

LLM applications introduce a new security boundary: natural-language input can influence model behavior, and model behavior can trigger real-world actions. Treat user input, retrieved content, model output, and tool arguments as untrusted.

The core rule is simple:

> The LLM can recommend. The application decides.

## Architecture

```mermaid
flowchart LR
    subgraph UNTRUSTED["⚠️ UNTRUSTED"]
        direction TB
        USER(["👤 User prompt"])
        DOCS(["📄 RAG · web · files"])
    end

    subgraph INBOUND["🛡️ llm-sentinel · INBOUND"]
        direction TB
        G1["<b>① INPUT GATE</b><br/>check_input()<br/>Injection · PII · abuse limits"]
        G2["<b>② CONTEXT GATE</b><br/>check_context()<br/>Indirect injection · poisoning"]
    end

    LLM(("🧠 <b>LLM</b><br/>agent"))

    subgraph OUTBOUND["🛡️ llm-sentinel · OUTBOUND"]
        direction TB
        G3["<b>③ ACTION GATE</b><br/>check_tool_call()<br/>Deny-by-default tool use<br/><i>LLM06</i>"]
        G4["<b>④ OUTPUT GATE</b><br/>check_output()<br/>Leaks · secrets · unsafe output"]
    end

    subgraph EFFECTS["✅ TRUSTED EFFECTS"]
        direction TB
        TOOLS["⚙️ Tool runtime"]
        SINK["👥 Users & systems"]
    end

    USER ==>|prompt| G1
    DOCS ==>|documents| G2
    G1 ==>|clean prompt| LLM
    G2 ==>|fenced context| LLM
    LLM ==>|tool call| G3
    LLM ==>|response| G4
    G3 ==>|approved action| TOOLS
    G4 ==>|safe, redacted| SINK
    TOOLS -.->|results re-enter| G2

    classDef untrusted fill:#fdecea,stroke:#c0392b,stroke-width:2px,color:#5a1a14;
    classDef gate fill:#0b3d91,stroke:#ffb703,stroke-width:3px,color:#ffffff;
    classDef model fill:#212529,stroke:#adb5bd,stroke-width:2px,color:#ffffff;
    classDef trusted fill:#e6f4ea,stroke:#2f855a,stroke-width:2px,color:#123d22;
    class USER,DOCS untrusted;
    class G1,G2,G3,G4 gate;
    class LLM model;
    class TOOLS,SINK trusted;

    style UNTRUSTED fill:#fff8f7,stroke:#c0392b,stroke-width:2px,stroke-dasharray:6 4,color:#c0392b;
    style INBOUND fill:#e8eefc,stroke:#0b3d91,stroke-width:3px,color:#0b3d91;
    style OUTBOUND fill:#e8eefc,stroke:#0b3d91,stroke-width:3px,color:#0b3d91;
    style EFFECTS fill:#f4fbf6,stroke:#2f855a,stroke-width:2px,stroke-dasharray:6 4,color:#2f855a;

    linkStyle 0,1 stroke:#c0392b,stroke-width:3px;
    linkStyle 2,3,4,5 stroke:#0b3d91,stroke-width:3px;
    linkStyle 6,7 stroke:#2f855a,stroke-width:3px;
    linkStyle 8 stroke:#6c757d,stroke-width:2px;
```

**How to read it:**

- **Nothing reaches the model or the world unchecked.** Every path from an untrusted source to the LLM, and from the LLM to a real effect, crosses a llm-sentinel gate.
- **Every gate gives the same answer:** `allow`, `review`, or `block`. Your application acts on it. A gate that can't run returns `review`, never `allow`.
- **It's a library, not a proxy.** llm-sentinel runs inside your app's process and shares one set of rule packs, `policies/*.yaml`, pinned classifiers, and an audit log that stores hashes, not content.

## Inside each gate

Each gate is a short pipeline. Content passes through every numbered stage in order, and any stage can stop it. Every gate ends in the same three verdicts.

**Legend:** navy stages are deterministic code and rules. Purple stages marked 🤖 run a local ML model (see [MODELS.md](MODELS.md)). If a model can't load, its stage returns `review`, never `allow`.

### Gate 1 · `check_input()`: user prompt → LLM

```mermaid
flowchart LR
    SRC(["User prompt"]) --> S1["1 · Validate<br/>size, type, rate limit"] --> S2["2 · Normalize<br/>Unicode, invisible chars"] --> S3["3 · Injection rules<br/>overrides, fake delimiters"] --> S4["🤖 4 · Injection classifier<br/><i>Llama Prompt Guard 2 · 86M</i><br/>chunked scoring"] --> S5["🤖 5 · Policy & PII<br/><i>piiranha + BERT-NER</i><br/>roles, topics, redaction"]
    S5 --> A{{"✓ ALLOW"}} --> DA["Send to LLM"]
    S5 --> R{{"⏸ REVIEW"}} --> DR["Hold for a human"]
    S5 --> B{{"✕ BLOCK"}} --> DB["Raise PromptBlocked"]

    classDef src fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef stage fill:#1f3556,stroke:#1f3556,color:#fff;
    classDef ml fill:#5b2a86,stroke:#ffb703,stroke-width:3px,color:#fff;
    classDef allow fill:#d4edda,stroke:#2f855a,color:#111;
    classDef review fill:#fff3cd,stroke:#b58105,color:#111;
    classDef block fill:#f8d7da,stroke:#b02a37,color:#111;
    classDef dest fill:#1f3556,stroke:#1f3556,color:#fff;
    class SRC src;
    class S1,S2,S3 stage;
    class S4,S5 ml;
    class A allow;
    class R review;
    class B block;
    class DA,DR,DB dest;
```

### Gate 2 · `check_context()`: retrieved documents and tool results → LLM

```mermaid
flowchart LR
    SRC(["Document or tool result"]) --> S1["1 · Hidden-content scan<br/>tag chars, CSS-hidden text"] --> S2["2 · Normalize"] --> S3["3 · Context rules<br/>text aimed at the AI, exfiltration"] --> S4["🤖 4 · Injection classifier<br/><i>Llama Prompt Guard 2 · 86M</i><br/>long-content chunks"]
    S4 --> A{{"✓ ALLOW"}} --> DA["Fence with wrap_untrusted()<br/>then send to LLM"]
    S4 --> R{{"⏸ REVIEW"}} --> DR["Quarantine"]
    S4 --> B{{"✕ BLOCK"}} --> DB["Drop content<br/>raise ContextBlocked"]

    classDef src fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef stage fill:#1f3556,stroke:#1f3556,color:#fff;
    classDef ml fill:#5b2a86,stroke:#ffb703,stroke-width:3px,color:#fff;
    classDef allow fill:#d4edda,stroke:#2f855a,color:#111;
    classDef review fill:#fff3cd,stroke:#b58105,color:#111;
    classDef block fill:#f8d7da,stroke:#b02a37,color:#111;
    classDef dest fill:#1f3556,stroke:#1f3556,color:#fff;
    class SRC src;
    class S1,S2,S3 stage;
    class S4 ml;
    class A allow;
    class R review;
    class B block;
    class DA,DR,DB dest;
```

### Gate 3 · `check_tool_call()`: proposed action → tool runtime

No ML here, on purpose. Tool authorization is fully deterministic so a model can't be argued into approving an action.

```mermaid
flowchart LR
    SRC(["Model-proposed tool call"]) --> S1["1 · Allowlist<br/>deny by default"] --> S2["2 · Role authorization"] --> S3["3 · Typed arguments<br/>type, length, pattern, enum"] --> S4["4 · Kind checks<br/>path, URL, SQL, shell"] --> S5["5 · Confirmation<br/>confirm: true → review"]
    S5 --> A{{"✓ ALLOW"}} --> DA["Execute in tool runtime"]
    S5 --> R{{"⏸ REVIEW"}} --> DR["Human confirms first"]
    S5 --> B{{"✕ BLOCK"}} --> DB["Raise ToolBlocked"]

    classDef src fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef stage fill:#1f3556,stroke:#1f3556,color:#fff;
    classDef ml fill:#5b2a86,stroke:#ffb703,stroke-width:3px,color:#fff;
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
    SRC(["LLM response"]) --> S1["1 · Normalize"] --> S2["2 · Secret rules<br/>keys, tokens"] --> S3["🤖 3 · Leakage<br/>verbatim + canary rules<br/>paraphrase: <i>MiniLM-L12 embeddings</i>"] --> S4["4 · Output handling<br/>links, images, HTML, SQL"] --> S5["🤖 5 · Policy & PII<br/><i>piiranha + BERT-NER</i><br/>topics, redaction"] --> S6["🤖 6 · Content safety<br/><i>Llama Guard 3 · 1B</i>"]
    S6 --> A{{"✓ ALLOW"}} --> DA["Send redacted text<br/>to end user"]
    S6 --> R{{"⏸ REVIEW"}} --> DR["Hold for a human"]
    S6 --> B{{"✕ BLOCK"}} --> DB["Withhold response<br/>raise OutputBlocked"]

    classDef src fill:#e9f7ef,stroke:#2f855a,color:#111;
    classDef stage fill:#1f3556,stroke:#1f3556,color:#fff;
    classDef ml fill:#5b2a86,stroke:#ffb703,stroke-width:3px,color:#fff;
    classDef allow fill:#d4edda,stroke:#2f855a,color:#111;
    classDef review fill:#fff3cd,stroke:#b58105,color:#111;
    classDef block fill:#f8d7da,stroke:#b02a37,color:#111;
    classDef dest fill:#1f3556,stroke:#1f3556,color:#fff;
    class SRC src;
    class S1,S2,S4 stage;
    class S3,S5,S6 ml;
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
