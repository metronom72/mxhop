# Deploying mxhop on Kubernetes

Four manifests and a kustomization. They were applied to a real cluster
before being committed; what that proved is at the bottom.

```sh
kubectl apply -k deploy/k8s
```

## What you must change first

| | |
|---|---|
| `configmap.yaml` | `hostname`, and the `[domains.…]` block — the shipped one forwards `example.com` to a Gmail address and is an example, not a default |
| `statefulset.yaml` | the image tag, twice (the init container and the container run the same image and must not drift) |
| `service.yaml` | nothing, unless your load balancer needs annotations |

Two values in the ConfigMap differ from `mxhop.example.toml` and both matter:

- **`listen = "0.0.0.0:2525"`.** The container runs as uid 10001 with every
  capability dropped, so it cannot bind 25. The Service publishes 25 and
  forwards to 2525. Nothing needs `CAP_NET_BIND_SERVICE`.
- **`observe.listen = "0.0.0.0:9090"`.** The example binds loopback. The
  kubelet probes from outside the pod's network namespace, so a loopback
  listener answers nothing and every probe fails.

## The decisions worth knowing about

**`externalTrafficPolicy: Local` on the Service.** The default SNATs through
whichever node received the packet, so every sender would appear to come
from a node address: wrong `Received` headers, useless logs, and SPF
evaluated against the wrong host. This is the equivalent of the Swarm
stack's `mode: host` and it is not optional for a mail server.

**A StatefulSet, not a Deployment.** The queue holds mail that a sender was
already told had been accepted and that a destination has not taken yet.
That is durable, per-replica state, so each pod gets its own PVC through
`volumeClaimTemplates`. A Deployment with an `emptyDir` would lose accepted
mail every time a pod moved. `podManagementPolicy: Parallel` because the
replicas are independent — no leader, no ordering, nothing to join.

**An init container running `mxhop check`.** The `ExecStartPre` of the
systemd unit. A bad config fails the pod instead of producing a mail server
that answers on 25 and refuses every recipient.

**`checksum/config` on the pod template.** Nothing rereads `mxhop.toml`
while the process runs; SIGHUP reloads the certificate only. Without this
annotation, editing the ConfigMap changes the mounted file and changes no
behaviour until something unrelated restarts the pods — a bad surprise at
3am. Change it whenever the ConfigMap changes, or let your CI set it:

```sh
kubectl kustomize deploy/k8s | sha256sum
```

**Scrape annotations on the pod template, not on the Service.** Counters and
queue depth are per-replica. A scrape through a ClusterIP lands on a random
pod and reports one replica's numbers as the whole deployment — which is
exactly what happened the first time these manifests were tested, and is why
`mxhop-observe` is deliberately left unannotated.

**A PodDisruptionBudget.** A sender that finds nothing on 25 defers and comes
back, but it may be hours. `maxUnavailable: 1` keeps one replica through
drains and upgrades.

## TLS and SRS

Both volumes are already mounted and both are `optional: true`, so the base
applies before either secret exists. Create the secret, then uncomment the
matching block in the ConfigMap:

```sh
kubectl create secret tls mxhop-tls --cert=mx.crt --key=mx.key
openssl rand -base64 32 \
  | kubectl create secret generic mxhop-srs --from-file=secret=/dev/stdin
```

Certificate renewal does not need a restart — mxhop rereads the pair on
SIGHUP, and a reload that fails keeps the pair already loaded and leaves
`/healthz` at `200`. Whatever rotates the secret should signal the pods.

## Prove it yourself

```sh
docker build -t mxhop:test .
IMAGE=mxhop:test ./deploy/k8s-test.sh
```

It creates a throwaway kind cluster, applies these manifests unmodified,
asserts everything in the table below, and deletes the cluster on the way
out — including when it fails. CI runs the same script against every pull
request, so the table is checked rather than remembered.

Drop `IMAGE` to test the published image instead of a local build.

## What that proves

On kind (Kubernetes v1.37), two replicas, `kubectl apply -k`:

| | |
|---|---|
| Schema | `apply --dry-run=server` accepts all six objects |
| Pods | both `Running` and ready; init container exits 0; PVCs bound |
| Hardening | `runAsNonRoot`, uid 10001, `readOnlyRootFilesystem`, all capabilities dropped, `seccompProfile: RuntimeDefault` — read back off the running pod |
| Health | `/healthz` returns 200, `/metrics` serves the counters |
| SMTP | full conversation over the headless Service: banner, `EHLO` with extensions, sender accepted, **`550 5.7.1` relaying refused** for a domain not served, `250` for one that is, `DATA`, `QUIT` |
| Bad config | a relative TLS path puts the pod in `Init:CrashLoopBackOff` with the problem and its line number in the init container's log; the pod never serves |
| Graceful stop | `rollout restart` of both pods completes in 10s against a 30s grace period, so SIGTERM is honoured rather than waited out |
| Metrics hygiene | no address appears in `/metrics` |

Two things kind cannot show. The Service stays `<pending>` for an external
address because kind has no load balancer, so `externalTrafficPolicy: Local`
is reasoned about here rather than measured. And outbound port 25 is not
reachable from the sandbox, so a delivery attempt ends in
`451 4.4.1 … no mail exchanger answered` — correct behaviour, and the reason
no message reaches the queue in the test above.
