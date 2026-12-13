# SwarmWatch abstract (draft, half a page)

Draft written December 13, 2026. Bracketed items need a decision or a final check before submission.

**SwarmWatch: learning from honeypots to protect MCP servers**

The Model Context Protocol (MCP) lets AI assistants call tools on remote servers, and attackers have started probing those servers. Nobody has a legitimate reason to touch a honeypot, so everything a honeypot sees is suspicious. SwarmWatch turns that traffic into a model and uses the model to protect a real MCP server.

We run two GreyNoise honeypot sensors on AWS that present a deliberately vulnerable MCP server. Every 15 minutes a Lambda function copies their sessions into a private S3 bucket, and every night a Step Functions workflow rebuilds a clean table with Glue, checks it, and builds one feature row per source address per day in a SageMaker Feature Store. About 2.2 million sessions have been collected since November 11. A SageMaker Pipeline then clusters the addresses into attacker groups with two-stage k-means, adds a classifier and an Isolation Forest for how unusual a source is, and has Claude on Amazon Bedrock name each group and rate its threat from 1 to 5. A new model is registered only if it beats the current one by a clear margin on the same days. The model never sees GreyNoise's own verdicts; they only grade the results. On 54,991 source-days collected after the model was finished, it blocked 82% of the malicious ones and 4% of the harmless ones, against targets of at least 70% and at most 10%. A daily monitoring job watches for new kinds of attacks and has Claude write a plain-English brief when one appears.

The same model protects a demo MCP server in real time. Our extension beyond the class labs is a custom packet-capture front end that replaces an off-the-shelf API gateway: because it sees the TCP handshake, it blocks scanners by their behavior and fingerprint, including ones that knock and never send a request, and it blocks a new address that behaves like a known attacker. A staged attack is stopped at its first reconnaissance request in about a quarter of a second; a legitimate authenticated client is never blocked. A web dashboard shows decisions as they happen, a review queue for a person, and the model's impact over time. The whole system costs about $54 a month to run [confirm after the first full month], and the write-up lists what would break first as traffic grows.

**Limits.** Most of the model's catch comes from port scanners that never complete a connection; on requests that do carry data it catches much less, so a payload check and authentication back it up. The attack types are named by an AI model and have not been confirmed by a person.

[Open: the review-queue scenario is waiting on a decision, and the model numbers should be re-checked if Hayden retrains.]
