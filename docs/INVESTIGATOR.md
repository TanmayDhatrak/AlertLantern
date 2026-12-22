# AlertLantern investigator

## Using the investigator

Open an alert, select its investigation view and ask a short question such as “What triggered this?”, “Could this be legitimate?”, “What evidence is missing?”, “Which MITRE technique applies?” or “What should I check next?” Each request evaluates the selected alert and the current timeline independently. It does not read chat history. The investigator recognizes English question patterns for evidence, risk, sequence, ATT&CK mapping, next checks, possible false positives, scope and limitations. Other questions produce an evidence summary.

The evidence engine supplies the narrative and review steps. Optional language models prioritize **one** of those steps. No generated prose, commands, links, invented technique IDs or actions can be returned by a model. The same review options remain available if the model is unavailable. Analyst judgment is required, including whether to link events, dismiss an alert or take any remediation action.

### Privacy and routing

The application receives the typed question, limited to 500 characters. Do not put secrets in questions. The investigator reduces it to one predefined topic before invoking a model. It builds a strict versioned packet from a sample flag, heuristic risk score, allowlisted signal names, catalog technique IDs and aggregate counts. The packet excludes the typed question, identifiers, free-form logs, raw commands, signal details, hostnames, timestamps, account names, IPs, case notes and access tokens. Models see only these fields, predefined review text and fixed instructions. This is still security context, so only send it to an approved provider. Timeline counts describe the returned window. They do not establish that every event is related.

| Request mode | Behavior |
|---|---|
| `evidence` (default) | Rule-guided narrative and ordered checks. No model request. |
| `auto` | Tries a configured local model and otherwise uses the evidence summary. Never invokes hosted inference. |
| `local` | Uses the server's loopback adapter when configured. A remote server cannot use its own loopback interface to reach a model on the browser user's computer. Use the download workflow below. |
| `hosted` | Explicit opt-in to the configured HTTPS chat-completions endpoint. No automatic escalation from other modes. The provider may charge for requests. |

The settings check reports configuration presence only. A successful live request verifies connectivity. A request timeout (12 seconds), an invalid choice, redirect, oversize reply (32 KiB) or provider error falls back to an evidence summary. The legacy `use_llm` option is handled by the API. An absent configuration can yield a configuration error on that legacy path. A model cannot change risk, evidence, incident state or access controls. The investigator does not use containment tools.

### Routing reasons and citations

Every answer includes a `route` record. It shows the requested mode, the route used (`none`, `local` or `hosted`) and one fixed reason code: `evidence-requested`, `not-configured`, `no-valid-selection` or `model-selected`. Reason codes never include provider responses. The drawer states the route in plain words above the answer, for example that no local model is configured and the evidence summary is shown instead.

Each suggested step has a `basis` entry listing the evidence it rests on. Each entry is a reference into the evidence packet, such as `signals[0]`, `techniques[0]` or `window.failedSignIns`. The `citations` list gives the application-built label for each reference. A model reordering moves each step together with its basis. An empty basis marks a standard review step that applies to every alert. The drawer shows these sources under each step. Citations name only recorded signal titles, catalog techniques and counts, never raw event text.

A `sources` map lists the stored records behind each count citation, such as the events counted in `window.failedSignIns` or the alerts in `window.relatedAlerts`. It holds record IDs only, at most 10 per count, and is built after the evidence packet, so no model receives it. The drawer turns each listed ID into a link only when that record appears in the investigation's own timeline or related alerts.

## Offline Windows workflow

Save the alert's **evidence packet** as `evidence.json`, outside the repository. Never substitute a raw event or full report. Run the following commands from the working checkout. Node 22.13 or later and installed project dependencies are required. For `--offline`, install the optional runtime described below before running the second command. The repository excludes these dependencies and model weights.

```powershell
# Evidence summary only
node scripts/investigate-local.mjs "$HOME\Downloads\evidence.json"
# Local CPU inference with no model server or external API
node scripts/investigate-local.mjs "$HOME\Downloads\evidence.json" --offline
```

The offline runner uses the official [SmolLM2-135M-Instruct](https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/tree/12fd25f77366fa6b3b4b768ec3050bf629380bac) int8 ONNX export. It compares next-token scores for the digits corresponding to the available checks. Constraining decoding to these digits prevents model-generated content from entering the answer. The output is a priority suggestion. No calibrated measure of recommendation quality has been established. The local CLI accepts strict packets up to 16 KiB. Exit 0 indicates success, 1 indicates input or execution failure, and 2 means that deterministic results were returned after model failure. The offline model child process has a 30-second timeout.

### Reproducing the optional offline runtime in a fresh checkout

This one-time installation downloads public dependencies and two data files. It does not need event data. Tested on Windows x64 with Python 3.13, NumPy 2.2.3 and ONNX Runtime 1.23.2. Use a private checkout and an isolated Python environment. The model weights are approximately 137 MB. Neither model nor dependencies belong in the deployment archive. The local script verifies SHA-256 digests for both artifacts before loading them.

```powershell
$dir = '.sites-runtime/investigator'
New-Item -ItemType Directory -Force -Path "$dir/smol" | Out-Null
python -m pip install --target "$dir/deps" --only-binary=:all: onnxruntime==1.23.2 tokenizers==0.22.1 numpy==2.2.3 flatbuffers==25.9.23 protobuf==6.33.5
$base = 'https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/resolve/12fd25f77366fa6b3b4b768ec3050bf629380bac'
curl.exe --fail --location "$base/onnx/model_int8.onnx" --output "$dir/smol/model_int8.onnx"
curl.exe --fail --location "$base/tokenizer.json" --output "$dir/smol/tokenizer.json"
```

### Local-only synthetic check

```powershell
'{"version":1,"focus":"next","risk":90,"sample":true,"signals":["Successful login after repeated failures"],"techniques":["T1110"],"window":{"events":9,"failedSignIns":5,"successfulSignIns":1,"processes":1,"relatedAlerts":1}}' | Set-Content -Encoding ascii .sites-runtime/investigator/synthetic.json
node scripts/investigate-local.mjs .sites-runtime/investigator/synthetic.json --offline
```

A successful offline run returns `local-ai` and keeps the original five checks available. This synthetic check verifies integration only.

## Optional model servers

The bundled lab blocks outbound Worker requests. Use an exported evidence packet with the offline CLI for local testing. The server settings below apply to independently configured runtimes.

- For an operator-controlled local service, set `LOCAL_LLM_API_URL` to a loopback HTTP(S) URL with an explicit non-default port and the exact path `/api/chat` for [Ollama chat](https://docs.ollama.com/api/chat) or `/v1/chat/completions` for a compatible server. Set `LOCAL_LLM_MODEL` to an installed local model name. No hosted key is sent. Loopback alone cannot guarantee how another program processes data. Configure [Ollama local-only mode](https://docs.ollama.com/faq) with `OLLAMA_NO_CLOUD=1`, restart Ollama and verify the model operates locally. Models with “cloud” in their names are rejected.
- For the optional local Ollama CLI, use `node scripts/investigate-local.mjs evidence.json --model YOUR_LOCAL_MODEL`. It uses only `http://127.0.0.1:11434/api/chat`. Neither CLI path reads hosted credentials.
- For hosted mode, the owner configures `LLM_API_URL`, `LLM_API_KEY` and `LLM_MODEL` through the server's secret-management interface. Use a full HTTPS chat-completions endpoint without embedded credentials, query parameters or fragments. Never commit keys. Client requests cannot select an endpoint or set model credentials.
- The provider must return only a JSON object such as `{"choice":2}` inside the chat message, with a valid one-based index. Any other output is discarded. Configuration of a hosted endpoint and live Ollama service remain unverified. Adapter tests use synthetic mocked HTTP responses.
