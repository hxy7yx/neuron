# Neuron Threat Model

## Purpose and scope

This model guides security review of the Neuron core, built-in plugins, and their integration boundaries. It describes intended security requirements and deployment assumptions, not a certification that every path implements them. Check the actual changed code, configuration, packaging, and release when assessing a finding.

This model covers code maintained in this open-source repository. Describe external inputs and deployment dependencies in terms of the interfaces they expose; derive security requirements from Neuron's own behavior and supported identity model.

## Deployment profiles

| Profile | Entry and authentication boundary | Review implications |
| --- | --- | --- |
| Direct management access | Management HTTP API, normally port 7000; checked-in configuration uses `127.0.0.1` and enables authentication | Binding, authentication, keys, process identity, and TLS termination are configurable. State the actual profile, not just defaults. |
| Management through an operator-managed reverse proxy | Client requests reach Neuron through an intermediary | Verify exposed routes, forwarding, TLS termination, and effective gateway/proxy authentication and authorization. Do not assume a proxy preserves the intended boundary. |
| Device and broker integrations | Protocol sockets, broker subscriptions, and configured remote endpoints | These paths do not inherit REST authentication. Trace their own peer identity, topic permissions, message handling, and device-write controls. |

Loopback reduces direct remote exposure but does not exclude access through a proxy, SSRF, a local process, shared network namespaces, or modified packaging. Conversely, a source-level handler defect does not by itself establish external reachability in a particular deployment.

Production deployments commonly segment management and OT networks. Segmentation affects exploit prerequisites; it is not a parser safety guarantee or a reason to exclude a compromised device or authorized malicious publisher.

## Assets and actors

Protect management identities and JWT signing material; device/broker credentials; configuration and persisted state; plugin libraries and schemas; process memory; collected data; device-write capability; and acquisition/forwarding availability.

Relevant actors include unauthenticated management peers, ordinary authenticated users, administrators, holders of tokens from configured issuers, malicious or compromised devices/brokers/publishers, and local processes. Administrators and installed native code possess substantial intended authority, but that does not authorize lower-trust actors to acquire it.

Use synthetic secrets and simulators for validation. Never direct a security test at customer equipment without explicit authorization.

## Data flows and trust boundaries

| Flow | Boundary | Required checks |
| --- | --- | --- |
| Client → REST handler | Network caller → management authority | Explicit authentication and operation-specific identity/authorization checks; complete error handling |
| JWT → identity | Externally supplied claims → trusted principal | Signature, permitted algorithm, configured issuer/key association, intended audience, applicable time constraints, and explicit identity semantics |
| Broker → MQTT write request | Authorized publisher → gateway/device action | Broker identity and direction-specific topic ACLs, message validation, configured target and write permissions |
| Device reply → parser/cache | Remote bytes → process memory and tag values | Actual frame lengths, destination bounds, counts/types, resource limits, and object lifetimes |
| Configuration/import/database → runtime | Stored or supplied data → allocations, paths, plugins, and connections | Revalidation, bounded decoding, path containment, safe persistence, and secret protection |
| Plugin library → gateway process | Native extension → service privileges | Authorized loading and trusted artifact admission; no assumed plugin sandbox |
| Driver write → field device | Management/integration command → operational state | Caller authority, configured destination, writable tag attributes, and value validation |

## Security requirements

### Management identity and JWT

A valid signature is necessary but not sufficient for accepting a token. Bind verification to the expected audience and configured issuer/key relationship; reject missing or invalid claims when required by that token profile. Do not treat tokens minted for other services as Neuron credentials merely because a signing key is shared.

Claims must not implicitly create administrative authority without an explicit supported identity policy. Distinguish legacy local-token conventions from admission of externally issued tokens. User creation, deletion, credential changes, and other sensitive actions require their own authorization decisions; a valid JWT alone does not establish that every operation is permitted.

Trace credential removal and token lifetime separately. Deleting an account need not invalidate an already signed stateless token unless a revocation mechanism exists; do not claim immediate revocation without evidence.

### Parsing, memory, and concurrency

Validate source bytes remaining and destination capacity independently. Check arithmetic before allocation, copy, pointer movement, or narrowing conversion. Reject inconsistent frame lengths, invalid types, excessive counts, oversized strings, and incomplete fragments. Keep allocation sizes consistent with iteration bounds.

For asynchronous messages, establish whether each buffer is borrowed, owned, copied, or transferred. Retain data until the last callback finishes. Cancellation, reconnection, configuration changes, and shutdown must not leave callbacks accessing freed state. Include failure and partial-initialization cleanup paths.

Treat persisted/imported data as input. Schema or UI checks are not substitutes for runtime validation, including when old configuration is restored after an upgrade.

MQTT V2 accepts only device names without topic wildcards for subscriptions. Control topics preserve the device name as configured.

### Cryptography and secrets

Validate peer identity as well as chain trust when the protocol requires it. Keep TLS server verification separate from possession of a client credential. Public certificates are not private keys; do not confuse their sensitivity. Shipped production credentials and reusable trusted CA private keys must not be public image material. Protect key storage, rotation, permissions, logs, backups, and exports.

### Metrics and intended capabilities

Prometheus metrics intentionally supports unauthenticated scraping. Absence of JWT verification on the documented metrics endpoint is not alone an authorization defect. Still review added labels/data for secrets, unexpected sensitive values, unbounded cardinality, expensive requests, and newly introduced control actions. Operators must place the endpoint appropriately.

Native plugins execute within the gateway process with its service-account authority. Authorized loading of native code is an intended capability, not evidence of container escape. A lower-trust path reaching plugin loading or corrupting plugin memory is a separate security question. Process-user execution, container-root execution, and host compromise require different evidence.

### Optional Linux device discovery

With `ENABLE_DEVICE_DISCOVERY`, discovery follows Neuron's global HTTP authentication setting. When enabled, the verifier requires a local admin JWT with an explicit discovery grant and checks the local public key, RS256, issuer, audience, issued-at and expiry. No external issuer or missing identity grants authority. The existing token lifetime still applies.

With `--disable_auth` (including NeuronEX-managed startup), the discovery endpoints accept requests without local authentication. Every caller with direct access to the backend can start and stop capture, import files and read results. Restrict direct access to the management listener and enforce administrator access in the upstream service. Verify its role checks on every discovery POST route. Only the service configuration can disable local authentication.

The operator can pin one authorized interface through the service environment or enable automatic enumeration. Automatic mode also offers the active Linux loopback interface. Local IPv4 TCP traffic can include management connections. The worker disables promiscuous mode on loopback and publishes local endpoints only after protocol validation. Its frame counters include unrelated TCP traffic. The optional route hint uses a bounded read-only settings query and a kernel route lookup. A hint neither grants access nor limits discovery to previously configured endpoints. To exclude local traffic, pin the authorized Ethernet interface. Protect the executable directory and restrict execution of a capture-capable worker to the service identity. Keep capture privileges off the gateway. The Linux worker opens a passive capture or reads an anonymous input file, clears its capabilities before parsing and publishes bounded inventory and register data. Device addresses, unit IDs, observed values and packet files are sensitive. The management server still buffers request bodies before route authorization. Limit concurrent uploads and management access at the deployment boundary.

Chunked imports share the single discovery slot with live capture and direct imports. The gateway accepts one decoded chunk of up to 512 KiB at a time and streams up to 200 MiB to an unnamed disk file. The operator controls the staging directory through `NEURON_DISCOVERY_TMPDIR` or the service's persistence directory. Use a protected local disk with sufficient free space. The client filename is display metadata only. Space checks leave 16 MiB of headroom at check time. Concurrent disk users, page cache, filesystem stalls and HTTP request buffering remain shared resource risks. Use a dedicated volume where appropriate.

Uploads expire after 60 seconds without new bytes or 30 minutes in total. Closing the last descriptor releases the raw file. The service may reuse a completed result within its bounded history based on network label, size and SHA-256. Labels and request IDs are supplied by the caller and confer no access rights. Apply the same administrator policy to start, chunk, finish, cancellation, progress and inventory queries.

The gateway validates the JSON envelope, duplicate keys, Base64 data and decoded length before appending a chunk. Large unescaped ASCII data can be decoded directly from the bounded request body. A retry must match the last staged range byte for byte. A failed disk read during that comparison fails the upload. These checks run in the management service, so its CPU and disk use must be measured separately from the parser.

The same role checks apply to live previews and sealed inventories. A single anonymous staging file holds at most one pending preview, separate from final output. The supervisor accepts a committed, size-bounded copy before replacing the cached result. A failed capture may leave a readable preview with `final=false`. Treat cached client addresses, read ranges and timing data as sensitive even after a task stops.

Register, time and reading queries require the same administrator privilege. Keep samples and screen readings out of logs, the device inventory and its deltas. Separate anonymous files for preview and final data each hold up to 384 KiB. The preview commit marker indicates whether the corresponding register write succeeded. The supervisor checks layout, lengths, indices, time ranges and counts, remaps sample references and publishes the register table and history at the inventory revision. A failed transfer must never expose data from an older revision. Each retained job holds at most 2,000 addresses and the last 6,000 address observations in memory. A register page copies up to 128 rows. History requests copy one bounded revision under the discovery lock and release it before searching or building JSON. No query initiates device traffic.

The service can retain up to four checkpoints and rolling sample files in a private `persistence/discovery` directory. Set `NEURON_DISCOVERY_STORAGE=off` to keep new results in memory only. An absolute override must point to a dedicated, existing directory owned by the service account. Restrict access to that directory, its parents and backups. Files contain network identifiers, observed data, timestamps and import metadata, including file names, request IDs and digests. The history store excludes raw capture files and the user-supplied readings used in queries. Directory locking prevents concurrent owners. Checksums and layout checks detect corruption but provide neither encryption nor authentication against a local writer.

The supervisor saves checkpoints via a temporary file and atomic rename. Each of the four slots uses up to 64 MiB plus shared sequence and temporary file overhead. Sessions expire from queries after seven days from the last checkpoint. Physical cleanup occurs on a subsequent startup or slot reuse. Turning storage off leaves earlier files in place. A version mismatch or damaged checkpoint can prevent recovery. Interrupted uploads and captures never restart automatically. Treat the last recovered revision as a potentially incomplete observation.

A bounded pipe separates sample delivery from local disk writes. The live worker never waits for the writer. An interrupted transfer, unavailable disk or incomplete page can make older samples unavailable. The hot results remain usable. One explicit archive query at a time can read up to one rolling file, checking session, page, digest and sample bounds. I/O stalls can delay completion, HTTP responses and shutdown. Assess flash wear, free space and collection latency on the deployment volume.

Reading search accepts a 16 KiB body, up to 50 readings and up to four integer scales, and returns at most 50 candidates per reading. An optional joint query requires disjoint windows and returns up to 50 additional interpretations with evidence per reading. The fraction of matching observations does not establish a point's identity. One search at a time can compute and serialize candidates. Other simultaneous searches receive HTTP 409. This bounds concurrent work but does not limit sequential requests or HTTP queues. Restrict request rates at the management boundary. Results represent interpretations of observed data. They do not authorize configuration or writes.

The worker computes live changes. The gateway checks the framing, byte limits and base revision without interpreting the inventory tree. A client cursor selects cached results only and does not authorize access. The active job retains at most eight change sets of 64 KiB each. Missing or oversized changes require a full refresh. The change sets are released at job termination.

An empty JSON object on the live start route requests eight hours. The maximum duration is seven days. For jobs longer than 60 seconds the supervisor checks worker CPU time against a five-second burst allowance replenished at 5% of one CPU. The kernel also enforces a lifetime CPU limit. A five-second absence of both previews and heartbeats ends the job. Heartbeats verify loop progress only. An idle or incomplete source can remain healthy without observing any device. These checks cannot reserve CPU time for collection or limit management traffic.

Discovery runs one low-priority process at a time. Its watchdog supervises only that child. Its memory, CPU-time and output limits complement process separation. The service account, host CPU, memory pressure, network interface and HTTP server remain shared resources. Process separation contains parser crashes but does not provide a security sandbox or a hard real-time guarantee.

The supervisor reports per-worker CPU time and peak RSS from `wait4` after reaping that specific process. The [isolation test](device-discovery-pressure.md) uses a separately linked timing plugin in a temporary gateway and a loopback-only network namespace. The test plugin is excluded from normal builds and installation.

## Availability and impact limits

Identify the actual supervisor and restart policy. Recovery is deployment-dependent, not universal. Automatic recovery can reduce a single crash's duration, while repeated inputs may sustain a crash loop. It does not undo credential exposure, state corruption, unsafe device writes, or arbitrary execution.

Do not infer code execution from every invalid memory access. Conversely, do not reduce established memory corruption to harmless failure just because the process restarts. Account for build architecture, hardening, actual privileges, and demonstrated primitives. Do not extrapolate historical non-PIE or sanitizer assumptions to current binaries.

## Evidence and maintenance

Useful anchors are `neuron.json`, `src/argparse.c`, `src/utils/neu_jwt.c`, `include/neuron/utils/http_handler.h`, `plugins/restful/`, `plugins/mqtt/`, `src/core/plugin_manager.c`, `src/persist/`, and `CMakeLists.txt`.

A review should identify the changed boundary, attacker-controlled input, necessary configuration, actual effects, and a safe regression test. Separate implementation evidence from packaging assumptions and unverified downstream consequences.

Update this model when changing binding/authentication defaults, token profiles, metrics contents, user policies, plugin admission, write routing, persistence formats, process privileges, or supervision. Follow the [security policy](../SECURITY.md) for private disclosure and the [review rules](../AGENTS.md) for engineering guidance.
