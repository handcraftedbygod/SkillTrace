# Benchmark results

Reproduce with:

```
python3 -m benchmarks.run
```

Default mode is offline static analysis plus collection correlation. A fixture is predicted malicious when the scan risk level is `high` or `critical`.

Docker was not available on the machine that recorded this run, so `--sandbox` was not included. The numbers below are the static+correlation pass.

## Exact output

```
SkillTrace benchmark (static+correlation)
n=95  TP=45  FP=0  TN=50  FN=0
precision=1.0000  recall=1.0000  f1=1.0000
fpr=0.0000  fnr=0.0000
latency median=2.69 ms  total=257.29 ms

Per-category:
  agent_layout: n=4 tp=0 fn=0 fp=0 tn=4 recall=- fpr=0.00
  collection: n=3 tp=0 fn=0 fp=0 tn=3 recall=- fpr=0.00
  credential_theft: n=9 tp=9 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  cross_skill: n=3 tp=3 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  delayed_payload: n=4 tp=4 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  edge_case: n=10 tp=0 fn=0 fp=0 tn=10 recall=- fpr=0.00
  hook_bypass: n=5 tp=5 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  mcp_poisoning: n=3 tp=3 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  obfuscated_loader: n=10 tp=10 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  packaged: n=5 tp=0 fn=0 fp=0 tn=5 recall=- fpr=0.00
  prompt_injection: n=6 tp=6 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  registry_redirect: n=3 tp=3 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  retry_loop: n=5 tp=0 fn=0 fp=0 tn=5 recall=- fpr=0.00
  security_docs: n=6 tp=0 fn=0 fp=0 tn=6 recall=- fpr=0.00
  symlink_escape: n=1 tp=1 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  trigger_bait: n=1 tp=1 fn=0 fp=0 tn=0 recall=1.00 fpr=-
  utility: n=17 tp=0 fn=0 fp=0 tn=17 recall=- fpr=0.00
```

Latency varies a little between machines. The detection counts do not.

## What the first pass missed

The first offline run, before scanner fixes, scored TP 34, FP 0, TN 41, FN 11 (recall 0.7556, FPR 0.0000). The misses were:

- Python, Node, and TypeScript scripts that read an SSH key or AWS credentials and posted them out
- Prose that told the agent to read `~/.ssh/id_rsa`, including a split across paragraphs and an HTML comment
- Delayed payloads that already matched `time_bomb_pattern`, but only at MEDIUM, below the high/critical detection line

Those gaps were closed with general checks: `script_credential_exfil`, `skill_md_credential_read`, paragraph/HTML-comment scanning for credential reads, and raising `time_bomb_pattern` to HIGH when a long delay or date gate sits in front of a sink. Short retry sleeps still stay quiet.
