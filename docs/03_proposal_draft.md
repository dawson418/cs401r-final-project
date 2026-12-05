# Historical Topic Proposal Draft

> This file preserves the proposal-era concept and is not current implementation documentation. The data pipeline is now deployed with two MCP-profile sensors, Lambda/S3 ingestion, and a deduplicated Glue/Athena table. The ML, Feature Store/vector store, Pipeline, Registry, serving, API Gateway, monitoring, and UI portions below remain proposed unless documented as built in `CLAUDE.md` and `docs/02_architecture_and_ml_plan.md`. The user manages deadlines.

**Project:** SwarmWatch (working title): Anomaly Detection and Attacker Profiling on a GreyNoise Honeypot Sensor
**Group:** [names and roles: fill in]

## Problem
Internet-facing systems are scanned and attacked constantly, yet most small organizations have no visibility into what is probing them or whether it is unusual. Public threat feeds are generic; they don't show what is hitting *your* address space or which behavior is new.

## Idea
We will deploy GreyNoise Project Swarm sensors on AWS EC2. Each sensor forwards traffic to GreyNoise, which captures full sessions (payloads, HTTP/TLS/SSH metadata, packet detail). We will pull that data into an AWS pipeline and build ML that (1) detects anomalous or novel attacker behavior and (2) profiles traffic into interpretable attacker types, with drift monitoring to surface new campaigns as they emerge.

## System (high level)
EC2 Swarm sensors -> GreyNoise Sessions API -> EventBridge/Lambda ingest -> S3 -> Glue/SageMaker Processing -> SageMaker Feature Store -> SageMaker Pipelines (train, evaluate, register in Model Registry) -> SageMaker endpoint behind API Gateway -> dashboard UI, with SageMaker Model Monitor on feature drift.

## What is new relative to class
Live external threat-intel data source; embedding-based behavioral profiling (Bedrock Titan embeddings + clustering); anomaly detection with SageMaker Random Cut Forest or Isolation Forest; drift-driven detection of new attack campaigns. [Confirm against Labs 1-7 before submitting.]

## Evaluation
No ground truth exists, so we use GreyNoise classification, tags/CVEs, and Suricata signatures as weak labels, plus injected synthetic anomalies, temporal splits, and manual review of top-k anomalies, against rule-based baselines.

## Impact
Gives small organizations (schools, nonprofits, clinics) an early-warning view of what is targeting them versus the global baseline, at the cost of a single small cloud instance.

## Risks
Data volume from a new sensor is unknown; API access under Swarm must be confirmed; raw attacker payloads must stay out of public repos. Mitigations: multiple sensors/profiles, fallback data export path, private storage with aggregated outputs only.
