#!/usr/bin/env bash
# End to end against deploy/k8s on a throwaway kind cluster.
#
# Proves the manifests apply, the pods come up hardened, the probes answer,
# a real SMTP conversation is served, a bad config stops a pod from serving,
# and a rolling restart finishes well inside the grace period.
#
#   ./deploy/k8s-test.sh                    # uses the published image
#   IMAGE=mxhop:test ./deploy/k8s-test.sh   # loads a locally built image
#
# Needs kind and kubectl. Deletes its own cluster on the way out, including
# when it fails.
set -euo pipefail

CLUSTER="${CLUSTER:-mxhop-k8s-test}"
IMAGE="${IMAGE:-}"
KUBECTL=(kubectl --context "kind-${CLUSTER}")
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cleanup() { kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; }
trap cleanup EXIT

say() { printf '\n== %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

say "creating cluster $CLUSTER"
kind create cluster --name "$CLUSTER" --wait 120s >/dev/null

MANIFESTS="$HERE/k8s"
if [ -n "$IMAGE" ]; then
    say "loading $IMAGE into the cluster"
    kind load docker-image "$IMAGE" --name "$CLUSTER" >/dev/null
    WORK="$(mktemp -d)"
    trap 'cleanup; rm -rf "$WORK"' EXIT
    cp -R "$HERE/k8s/." "$WORK/"
    # Pin both the init container and the container to the local image, and
    # stop the kubelet reaching for a registry that will not have it.
    sed -i.bak -e "s|image: ghcr.io/metronom72/mxhop:[^ ]*|image: ${IMAGE}|g" \
               -e "s|args: \[\"check\"|imagePullPolicy: Never\n          args: [\"check\"|" \
               -e "s|args: \[\"run\"|imagePullPolicy: Never\n          args: [\"run\"|" \
               "$WORK/statefulset.yaml"
    rm -f "$WORK"/*.bak
    MANIFESTS="$WORK"
fi

say "schema"
"${KUBECTL[@]}" apply --dry-run=server -k "$MANIFESTS" >/dev/null \
    || fail "the manifests do not validate against the API server"

say "apply"
"${KUBECTL[@]}" apply -k "$MANIFESTS" >/dev/null
"${KUBECTL[@]}" rollout status statefulset/mxhop --timeout=180s \
    || fail "the StatefulSet never became ready"

say "pods are hardened"
sc="$("${KUBECTL[@]}" get pod mxhop-0 -o jsonpath='{.spec.securityContext.runAsUser}/{.spec.securityContext.runAsNonRoot}/{.spec.containers[0].securityContext.readOnlyRootFilesystem}')"
[ "$sc" = "10001/true/true" ] || fail "securityContext is $sc, expected 10001/true/true"
caps="$("${KUBECTL[@]}" get pod mxhop-0 -o jsonpath='{.spec.containers[0].securityContext.capabilities.drop[0]}')"
[ "$caps" = "ALL" ] || fail "capabilities.drop is $caps, expected ALL"
init="$("${KUBECTL[@]}" get pod mxhop-0 -o jsonpath='{.status.initContainerStatuses[0].state.terminated.exitCode}')"
[ "$init" = "0" ] || fail "the check init container exited $init"

say "health and metrics answer"
ip="$("${KUBECTL[@]}" get pod mxhop-0 -o jsonpath='{.status.podIP}')"
run_probe() {
    "${KUBECTL[@]}" delete pod k8stest-probe --ignore-not-found >/dev/null 2>&1
    "${KUBECTL[@]}" run k8stest-probe --restart=Never --image=curlimages/curl:8.11.1 \
        --command -- sh -c "$1" >/dev/null
    "${KUBECTL[@]}" wait --for=jsonpath='{.status.phase}'=Succeeded pod/k8stest-probe --timeout=90s >/dev/null 2>&1 || true
    "${KUBECTL[@]}" logs k8stest-probe
    "${KUBECTL[@]}" delete pod k8stest-probe --ignore-not-found >/dev/null 2>&1
}
out="$(run_probe "curl -s -o /dev/null -w '%{http_code}' http://${ip}:9090/healthz")"
[ "$out" = "200" ] || fail "/healthz returned '$out', expected 200"
out="$(run_probe "curl -s http://${ip}:9090/metrics | grep -c '^mxhop_'")"
[ "${out:-0}" -gt 0 ] || fail "/metrics served no mxhop_ counters"
out="$(run_probe "curl -s http://${ip}:9090/metrics")"
case "$out" in
    *@*) fail "an address appears in /metrics" ;;
esac

say "a full SMTP conversation"
"${KUBECTL[@]}" delete pod k8stest-smtp --ignore-not-found >/dev/null 2>&1
"${KUBECTL[@]}" run k8stest-smtp --restart=Never --image=busybox:1.36 --command -- sh -c '
{
 sleep 1; echo "EHLO k8s-test.invalid"
 sleep 1; echo "MAIL FROM:<someone@elsewhere.invalid>"
 sleep 1; echo "RCPT TO:<nobody@not-our-domain.invalid>"
 sleep 1; echo "RCPT TO:<hi@example.com>"
 sleep 1; echo "QUIT"
 sleep 1
} | nc mxhop-headless 2525' >/dev/null
"${KUBECTL[@]}" wait --for=jsonpath='{.status.phase}'=Succeeded pod/k8stest-smtp --timeout=120s >/dev/null 2>&1 || true
talk="$("${KUBECTL[@]}" logs k8stest-smtp)"
"${KUBECTL[@]}" delete pod k8stest-smtp --ignore-not-found >/dev/null 2>&1
printf '%s\n' "$talk"
grep -q '^220 .* mxhop ready'        <<<"$talk" || fail "no banner"
grep -q '^250-.* greets '            <<<"$talk" || fail "EHLO was not answered"
grep -q '^550 5.7.1 relaying'        <<<"$talk" || fail "a domain we do not serve was not refused"
grep -q '^250 2.1.5 recipient'       <<<"$talk" || fail "a domain we do serve was not accepted"
grep -q '^221 '                      <<<"$talk" || fail "QUIT was not answered"

say "a bad config stops a pod from serving"
"${KUBECTL[@]}" get cm mxhop -o jsonpath='{.data.mxhop\.toml}' > /tmp/mxhop-k8s-test.toml
printf '\n[tls]\ncertificate = "relative.crt"\nkey = "relative.key"\n' >> /tmp/mxhop-k8s-test.toml
"${KUBECTL[@]}" create cm mxhop --from-file=mxhop.toml=/tmp/mxhop-k8s-test.toml \
    --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
"${KUBECTL[@]}" delete pod mxhop-0 --wait=false >/dev/null
for _ in $(seq 1 40); do
    phase="$("${KUBECTL[@]}" get pod mxhop-0 -o jsonpath='{.status.initContainerStatuses[0].state.terminated.exitCode}' 2>/dev/null || true)"
    [ -n "$phase" ] && [ "$phase" != "0" ] && break
    sleep 3
done
[ -n "${phase:-}" ] && [ "$phase" != "0" ] \
    || fail "a relative TLS path did not stop the pod"
"${KUBECTL[@]}" logs mxhop-0 -c check | grep -q 'must be an absolute path' \
    || fail "the init container did not report the problem"
ready="$("${KUBECTL[@]}" get pod mxhop-0 -o jsonpath='{.status.containerStatuses[0].ready}' 2>/dev/null || echo false)"
[ "$ready" != "true" ] || fail "the pod is serving with a config that does not validate"
rm -f /tmp/mxhop-k8s-test.toml

say "it recovers, and a rolling restart is graceful"
"${KUBECTL[@]}" apply -k "$MANIFESTS" >/dev/null
"${KUBECTL[@]}" delete pod mxhop-0 --wait=false >/dev/null
"${KUBECTL[@]}" rollout status statefulset/mxhop --timeout=180s >/dev/null \
    || fail "the StatefulSet did not recover from the bad config"
start=$(date +%s)
"${KUBECTL[@]}" rollout restart statefulset/mxhop >/dev/null
"${KUBECTL[@]}" rollout status statefulset/mxhop --timeout=180s >/dev/null \
    || fail "the rolling restart never finished"
took=$(( $(date +%s) - start ))
grace="$("${KUBECTL[@]}" get statefulset mxhop -o jsonpath='{.spec.template.spec.terminationGracePeriodSeconds}')"
printf 'restart of 2 pods took %ss against a %ss grace period\n' "$took" "$grace"
[ "$took" -lt $(( grace * 2 )) ] \
    || fail "the pods were waited out rather than stopping on SIGTERM"

printf '\nall checks passed\n'
