
# Project:AI BASED THREAT DETECTION SYSTEM in Network

## Objective
Build a Network Intrusion Detection System (NIDS) that detects suspicious network traffic and supports AI-assisted incident investigation.

## Workflow
Packet Capture → Feature Extraction → ML Detection → Investigation → IOC Extraction → Timeline → AI Incident Analysis → MITRE ATT&CK Mapping → Analyst-Approved Response → Report.

## Requirements
- Use Python and scikit-learn for ML.
- Start with PCAP file processing.
- Design for future live network traffic.
- Include known-attack classification and anomaly detection.
- Research adaptive retraining: timing, sample size, frequency, and concept drift.
- Store alerts, evidence, IOCs, timelines, and model versions.
- AI output must be evidence-grounded and reviewed by an analyst.
- Never claim zero-day detection without experimental evidence.

## Development Rules
- Use free and open-source tools wherever possible.
- Inspect existing files before making changes.
- Explain changes in simple English.
- Write runnable code and tests.
- Do not claim a feature is complete without testing.
- Build one module at a time.
- Ask for approval before major architectural changes.