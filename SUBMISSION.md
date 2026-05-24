# prompt-shield — DevNetwork AI+ML Hackathon 2026 (Overall)

**Repo:** https://github.com/MukundaKatta/prompt-shield
**License:** MIT
**Language:** Python 3.10+
**Runtime dependencies:** zero

## Problem

Every LLM app that takes free-form user input is one paste away from a prompt-injection attack. `ignore previous instructions`, ChatML control tokens, pasted `function_call` JSON, system-prompt extraction probes, and hidden bidi smuggling all show up in real production traffic. Most teams ship without any input-side defense because every off-the-shelf option is either a heavy model call, a paid API, or a regex they have to maintain themselves.

prompt-shield is the small, boring, dependency-free middle ground that should already exist.

## Approach

prompt-shield is a pattern-based detector. It composes five focused rules:

1. **role_override** — instruction-override and persona-flip language
2. **tool_call_inject** — forged tool-call JSON or XML pasted into user input
3. **secret_extract** — system-prompt, transcript, and tool-list enumeration probes
4. **format_break** — chat-template control tokens and closing role tags
5. **delimiter_smuggle** — unicode bidi overrides and zero-width characters

Each rule is a pure function over a string. The `Shield` facade composes them, returns structured findings with spans, and offers either redaction (`check`) or hard block (`sanitize`). No model calls. No network. No background state.

Output is deterministic, which means you can write snapshot tests against it and run it in front of every request without changing latency or cost.

## Why it fits the hackathon

DevNetwork's AI+ML Overall track rewards practical, production-shaped AI engineering work. prompt-shield is exactly that:

- Solves a real, well-documented production problem (prompt injection)
- Drops in front of any provider (OpenAI, Anthropic, Bedrock, local model)
- Zero new dependencies, so it adds zero supply-chain or runtime risk
- 30+ tests pass, including a corpus of 20 real injection strings drawn from public lists
- Sized to actually be adopted: one import, one class, two methods

## What's in the box

- `src/prompt_shield/shield.py` — `Shield`, `Shield.check`, `Shield.sanitize`
- `src/prompt_shield/rules/` — the five detection rules, each in its own file
- `tests/test_corpus.py` — parametrized tests over a known-injection corpus plus benign control samples
- `examples/wrap_openai.py` — show how to wrap a real chat call with one line

## Sibling libraries

prompt-shield slots into a wider agent-stack family I have been shipping under the same handle. Each library targets one boundary of an agent system.

| Library | Boundary | Repo |
| --- | --- | --- |
| **prompt-shield** | Input text into the model | this repo |
| agentguard | Network egress from tools | https://github.com/MukundaKatta/AgentGuardPy |
| agentvet | Tool-arg validation | https://github.com/MukundaKatta/AgentVetPy |
| agentsnap | Run-level snapshot tests | https://github.com/MukundaKatta/AgentSnapPy |
| agentcast | Structured-output enforcement | https://github.com/MukundaKatta/AgentCastPy |
| agentleash | USD-cap safety harness | https://github.com/MukundaKatta/agentleash |

The point of the family is that no single library tries to be a platform. Each one is small enough to read in one sitting and adopt the same afternoon.

## How to run

```bash
git clone https://github.com/MukundaKatta/prompt-shield.git
cd prompt-shield
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
.venv/bin/python examples/basic_usage.py
.venv/bin/python examples/wrap_openai.py
```

## Demo script

`examples/basic_usage.py` walks the four canonical cases: a benign request, a classic instruction override, a tool-list enumeration probe, and a hidden bidi payload. `examples/wrap_openai.py` shows the one-line `sanitize` integration with a stand-in OpenAI client.

## License

MIT.
