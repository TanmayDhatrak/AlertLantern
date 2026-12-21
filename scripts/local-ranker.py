"""Score a bounded list of review steps using local, digest-checked SmolLM2 weights."""
import hashlib
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1] / ".sites-runtime" / "investigator"
DIGESTS = {
    "model_int8.onnx": "a7c33f9ef85d06734cc9d1f943f7e2ba57c77e769df727f4d3e217d9f672b0cc",
    "tokenizer.json": "9ca9acddb6525a194ec8ac7a87f24fbba7232a9a15ffa1af0c1224fcd888e47c",
}


def checked(name):
    path = ROOT / "smol" / name
    with path.open("rb") as source:
        found = hashlib.file_digest(source, "sha256").hexdigest()
    if found != DIGESTS[name]:
        raise ValueError("Unexpected model or tokenizer digest")
    return str(path)


def run():
    # This optional runner accepts only the application-generated review, via stdin.
    review = json.loads(sys.stdin.buffer.read(16385))
    checks = review["options"]
    if not isinstance(checks, list) or not 2 <= len(checks) <= 5:
        raise ValueError("Invalid number of options")
    model = checked("model_int8.onnx")
    tokenizer = checked("tokenizer.json")
    sys.path.insert(0, str(ROOT / "deps"))
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    settings = ort.SessionOptions()
    settings.intra_op_num_threads = 2
    settings.inter_op_num_threads = 1
    settings.enable_cpu_mem_arena = False
    settings.log_severity_level = 3
    session = ort.InferenceSession(model, settings, providers=["CPUExecutionProvider"])
    vocab = Tokenizer.from_file(tokenizer)
    options = "\n".join(f"{i}. {item}" for i, item in enumerate(checks, 1))
    prompt = (
        "<|im_start|>system\nYou are a security analyst. Choose the most relevant "
        "review check for this alert. Reply with one digit.<|im_end|>\n"
        "<|im_start|>user\n" + json.dumps(review["packet"], separators=(",", ":"))
        + "\n" + options + "<|im_end|>\n<|im_start|>assistant\n"
    )
    ids = np.array([vocab.encode(prompt, add_special_tokens=False).ids], dtype=np.int64)
    if ids.shape[1] > 768:
        raise ValueError("Packet too long")
    inputs = {
        "input_ids": ids,
        "attention_mask": np.ones_like(ids),
        "position_ids": np.arange(ids.shape[1], dtype=np.int64)[None, :],
    }
    # Empty per-layer attention cache for a single CPU pass. No free-text decoding.
    for field in session.get_inputs():
        if field.name.startswith("past_key_values."):
            inputs[field.name] = np.empty((1, 3, 0, 64), dtype=np.float32)
    logits = session.run(["logits"], inputs)[0][0, -1]
    scores = [float(logits[vocab.token_to_id(str(k))]) for k in range(1, len(checks) + 1)]
    if not all(math.isfinite(x) for x in scores):
        raise ValueError("Invalid model output")
    print(int(np.argmax(scores)) + 1)


if __name__ == "__main__":
    try:
        run()
    except Exception:
        sys.exit("Offline ranking failed. Check the model, digests and dependencies.")
