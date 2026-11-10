# GreyNoise Swarm Honeypot on AWS: Architecture and ML Plan

Working title: **SwarmWatch** (placeholder; rename freely).
Status: DRAFT. Items marked **[VERIFY]** are unconfirmed and must be checked before they go into the charter.

## 1. Idea
Deploy one or more GreyNoise Project Swarm sensors on AWS EC2, collect the attacker traffic they capture, and build an ML system on AWS that (a) detects anomalous or novel attacker behavior and (b) profiles/clusters traffic into interpretable attacker "types".

## 2. How GreyNoise Swarm actually works (verified from docs)
- A Swarm sensor is a **lightweight forwarder** on a host we control. All traffic is sent over an encrypted WireGuard tunnel to GreyNoise's cloud, and the backend makes the sensor appear as whichever **device profile** we assign. The interactive honeypot services run in GreyNoise's cloud, not on our EC2 box. ([Sensor Installation Guide](https://docs.greynoise.io/docs/sensor-installation-guide))
- Project Swarm is free ("No subscription. No contract."). Access is requested through a Visualizer account. Captured data is described as full-fidelity session recordings, raw PCAPs, payloads, HTTP headers, TLS metadata and behavioral artifacts, comparable against GreyNoise's global baseline. ([Project Swarm](https://www.greynoise.io/project-swarm), [Use Cases](https://docs.greynoise.io/docs/swarm-use-cases))
- **Consequence for our design:** the data lives in GreyNoise. Our AWS ingest has to pull it out via the API (or exports), so the pipeline is *API -> S3*, not *honeypot logs on disk -> S3*.

### Host requirements (EC2)
- Ubuntu 22.04 / 24.04 or Debian 13, Linux kernel >= 5.6, >= 1 vCPU / 512 MB RAM / 8 GB disk, root, **static public IP** (use an Elastic IP).
- Dedicated to the sensor. Installer aborts if ports 80/443 are in use. **SSH is moved to a non-standard management port** and the session drops at the end of install, so record the port from the script output or the Sensor Details page.
- Outbound: UDP 45000 to the GreyNoise gateway (required); UDP 25000 only if a hardware profile is assigned; TCP 443 to api.greynoise.io; DNS. Tunnel keepalive is 25 s, so do not let stateful firewalls expire UDP flows early.
- A new sensor runs the **Default profile, which opens no ports**; assign a profile in the Visualizer or nothing is collected. GreyNoise recommends allowing all inbound ports for maximum visibility.
- Install: Visualizer -> Observe -> Sensors -> "I have a sensor ready" gives the install command.

### Data access
- `GET https://api.greynoise.io/v3/sessions` takes `start_time`, `end_time` (required), `scope` (`workspace` or `demo`), Lucene `query`, `page`, `page_size` (max 100), `sort_by`. Workspace scope requires the **Sensors entitlement**; `demo` scope requires the Swarm entitlement and is **not available on export endpoints**. A 403 can mean a plan limitation. ([Get Sessions](https://docs.greynoise.io/reference/sessions))
- The open-source [swarmnoise](https://github.com/fabs-net/swarmnoise) collector pulls Swarm sensor data through the GreyNoise API with a personal API key, workspace ID and sensor IDs, which is good evidence the API works for Swarm accounts. **[VERIFY on day 1 with our own key.]**
- Queryable fields include network (ports, bytes, packets, TCP flags, timing), HTTP (host, URI, method, user-agent, body), TLS (JA3/JA4), SSH (HASSH), TCP fingerprints (JA4T), `classification`, GreyNoise tag metadata (incl. CVEs), Suricata signatures, and source geo/ASN/VPN/Tor flags. ([Data Field Reference](https://docs.greynoise.io/docs/all-queryable-fields))
- Not documented: response schema, rate limits, a PCAP/export API for Swarm accounts. **[VERIFY]**

## 3. Proposed AWS architecture (mapped to the minimum requirements)

| Requirement | Proposed implementation |
|---|---|
| Data source / ingest | 1+ Swarm sensors on EC2 (isolated VPC, Elastic IP, no IAM instance role). EventBridge schedule -> Lambda calls `/v3/sessions` (paginated, watermark in DynamoDB/SSM) -> raw JSON to S3 (partitioned by date/sensor). API key in Secrets Manager. |
| Data preparation | Glue or SageMaker Processing job: flatten/clean sessions, derive features, write Parquet; Athena for exploration and for the dashboard. |
| Feature Store | SageMaker Feature Store keyed on source IP (and/or session ID): behavioral aggregates (ports touched, sessions/hr, payload entropy, credential attempts, fingerprints, ASN/datacenter/VPN flags). |
| Training | SageMaker Pipeline: (a) anomaly model (Isolation Forest baseline vs SageMaker Random Cut Forest), (b) profiling via embeddings + clustering. |
| Evaluation | Pipeline step with weak-label metrics (see section 4); gates promotion into the registry. |
| Model Registry | SageMaker Model Registry with approval status; pipeline registers each retrain. |
| Deployment | SageMaker real-time or serverless endpoint behind Lambda. |
| API Gateway | `POST /score` (session or IP -> anomaly score + cluster), `GET /profile/{ip}`, `GET /clusters`. |
| Monitoring | SageMaker Model Monitor for feature/data drift (attack traffic is naturally non-stationary, so drift is a feature, not a bug) + CloudWatch alarms/SNS. |
| UI | Streamlit (App Runner/ECS) or static dashboard on S3 + CloudFront: anomaly feed, cluster explorer, sensor-vs-baseline view. |

### Candidate "unique" extensions (pick >= 1 and confirm it is not covered in Labs 1-7)
- **Live external threat-intel source** (GreyNoise Swarm) feeding a continuously refreshed pipeline.
- **Embedding-based behavior profiling**: embed HTTP paths/user-agents/payload heads with Bedrock Titan Text Embeddings V2, then cluster (HDBSCAN/UMAP) per source IP.
- **LLM-written cluster descriptions** / analyst summaries with Bedrock (see quota risk below).
- **SageMaker Random Cut Forest** or streaming path (Kinesis Data Firehose) for the anomaly stage.

## 4. ML approach
**Unit of analysis:** session (one connection) and source-IP-per-day aggregate.

**Candidate questions (pick one headline, keep the rest as stretch):**
1. *Profiling:* what distinct attacker behavior types hit the sensor, and how do they differ (mass SSH brute force, web exploit scanners tied to specific CVEs, benign research scanners, one-off recon)?
2. *Anomaly:* which sessions/IPs deviate from the sensor's normal baseline, and are they genuinely novel?
3. *Early warning (stretch):* do high-anomaly sessions that GreyNoise classifies as "unknown" later become tagged/known? This gives a measurable "earlier than the tag" claim, if the data volume and time window allow.

**Features:** destination port, protocol, bytes/packets/duration, TCP flags, HTTP method/path/user-agent entropy, TLS JA3/JA4, SSH HASSH, credential-attempt counts, Suricata signature count, hour-of-day, distinct ports touched per IP, sensors hit, ASN/datacenter/VPN/Tor flags.

**Weak labels for evaluation (no ground truth exists):** GreyNoise `classification` (malicious/benign/unknown), tag metadata and CVEs, Suricata signatures. Also inject synthetic anomalies, use a temporal train/test split, and manually review the top-k anomalies.

**Baselines:** simple rules (e.g., rare-port or high-volume thresholds) versus Isolation Forest versus RCF/autoencoder, so the ML has something concrete to beat.

## 5. Scaling plan (for the required write-up)
- Ingest: more sensors/regions, Kinesis Data Firehose in place of scheduled polling, S3 partitioning, Glue/Athena partition projection.
- Features: Feature Store online store for low-latency lookups; batch offline store for training.
- Training: scheduled SageMaker Pipelines retraining; spot instances for cost.
- Serving: endpoint autoscaling or serverless inference, API Gateway throttling and usage plans, caching for `/profile`.
- Multi-tenant "SaaS" angle for the impact-for-good measure: small orgs (schools, nonprofits, clinics) deploy a sensor and get a per-tenant dashboard; compare their exposure to the global baseline.

## 6. Cost estimate (to complete in the charter)
Build it in the AWS Pricing Calculator. Line items: EC2 per sensor + Elastic IP (public IPv4 is billed hourly), S3, Lambda/EventBridge, Glue/Athena, SageMaker (processing, training, endpoint, Feature Store, Model Monitor), API Gateway, Bedrock embeddings, dashboard hosting, data transfer. **No prices were looked up here; fill them in from the calculator.**

## 7. Risks and open questions
| Risk | Mitigation |
|---|---|
| Swarm accounts may not get workspace API access (403) **[VERIFY]** | Test an API call the day the sensor is live. Fallbacks: manual Session Explorer exports, or the GreyNoise MCP server tools. Last resort: add a self-hosted Cowrie/T-Pot honeypot on EC2 as a second data source. |
| Data volume or diversity too low | Multiple sensors/regions and different device profiles (a natural experiment). Start collecting immediately. |
| Short collection window (~2 weeks before the Nov 24 pipeline milestone) | Deploy this week; build the pipeline against early data; keep the schema flexible; plan on a rolling dataset. |
| New AWS account quotas (SageMaker ml.m5.large training was 0 in Sept; Bedrock Claude Haiku 4.5 applied quota was 0 as of Oct 2) | Re-check and request increases now (the earlier requests took days). Prefer Processing jobs/serverless endpoints, spot fallback, and Titan embeddings (which worked) over Claude. |
| Sensor host hygiene and lockout (SSH port changes) | Dedicated, disposable instance in an isolated VPC with no IAM role; record the management port; keep Terraform/user-data to rebuild. |
| Sensitive data (captured payloads, credentials, attacker IPs) in the group GitHub | Keep raw data out of Git; S3 Block Public Access + encryption; commit only aggregates or sanitized samples. |
| Terms of use | Read GreyNoise Terms/Privacy for research use and the AWS Acceptable Use Policy before deploying. **[VERIFY]** |
| Group size (3-4 required) | Confirm members and roles for the charter. |

## 8. First actions (this week)
1. Create the GreyNoise Visualizer account and request Swarm access.
2. Launch the sensor host (Ubuntu 24.04, Elastic IP, wide-open inbound, required outbound), run the install command, note the SSH management port, assign a device profile.
3. Make one successful `/v3/sessions` API call with our key and inspect the real response schema.
4. Re-check/request SageMaker and Bedrock quotas.
5. Submit the <1 page proposal by Nov 12 (draft in `03_proposal_draft.md`).
6. Confirm group members and roles.
