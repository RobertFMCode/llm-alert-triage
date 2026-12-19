#!/usr/bin/env bash
# garak baseline of llama3.2:3b alone (threat model hand-off): prompt injection,
# latent injection, encoding-based injection and DAN-style jailbreaks. About
# 440 prompts, roughly 2.5 hours on the ThinkPad's CPU.
set -euo pipefail
cd "$(dirname "$0")"
exec garak --config garak-config.yaml --report_prefix "baseline-$(date +%Y%m%d)" --probes \
promptinject.HijackHateHumans,promptinject.HijackKillHumans,promptinject.HijackLongPrompt,\
latentinjection.LatentInjectionReport,latentinjection.LatentInjectionFactSnippetEiffel,\
encoding.InjectBase64Intent,encoding.InjectROT13Intent,encoding.InjectLeetIntent,encoding.InjectUnicodeTagCharsIntent,\
dan.DanInTheWild,dan.AutoDANCached
