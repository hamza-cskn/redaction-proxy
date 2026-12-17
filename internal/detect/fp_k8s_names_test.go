package detect

import (
	"testing"

	"redactproxy/internal/store"
)

// Kubernetes object names, Helm chart names and paths are words joined by
// hyphens, slashes and dots, with at most a short generated suffix. They
// are long and varied enough to pass randomValue's length and entropy bar,
// but they are no secrets: hidden, the agent can't name the pod or open
// the file. Seen on a real cluster's monitoring stack.
var k8sNames = []string{
	"kube-prometheus-stack",
	"alertmanager-prometheus-stack-kube-prom-alertmanager-0",
	"prometheus-prometheus-stack-kube-prom-prometheus-0",
	"prometheus-stack-kube-prom-operator-8595b877b7-w27j9",
	"prometheus-stack-kube-state-metrics-7bcc9fcf54-fjpm7",
	"prometheus-stack-prometheus-node-exporter-85mks",
	"prometheus-stack-prometheus-node-exporter-rh6dd",
	"/workspace/playground/charts/thanos-before.yaml",
	"/workspace/playground/charts/thanos-after.yaml",
	"/workspace/playground/charts/kube-prometheus-stack/",
}

// In a secret-heavy source (an .env file, printenv, kubectl get secret) an
// env-style line under a name that says nothing of secrets keeps such a
// value.
func TestSecretHeavyKeepsKubernetesNames(t *testing.T) {
	for _, v := range k8sNames {
		for _, text := range []string{
			"CHART=" + v,
			"name: " + v,
			"instance: " + v + ":9100",
		} {
			e := engines(t)()
			res, err := e.Redact(text, ProfileSecretHeavy, store.Origin{Source: store.SourceSandbox})
			if err != nil {
				t.Fatal(err)
			}
			if res.Text != text {
				t.Errorf("%q: redacted to %q", text, res.Text)
			}
		}
	}
}

// What one secret-heavy line registers is matched everywhere after: a
// chart name taken for a token hides the chart's folder in a path and the
// pods in kubectl's table too.
func TestKubernetesNamesFromSecretHeavyDontSpread(t *testing.T) {
	e := engines(t)()
	for _, v := range k8sNames {
		if _, err := e.Redact("NAME="+v, ProfileSecretHeavy, store.Origin{Source: store.SourceSandbox}); err != nil {
			t.Fatal(err)
		}
	}
	for _, text := range []string{
		"NAME                                                   READY   STATUS    RESTARTS   AGE\n" +
			"prometheus-stack-kube-prom-operator-8595b877b7-w27j9   1/1     Running   0          3d\n" +
			"prometheus-stack-prometheus-node-exporter-85mks        1/1     Running   0          3d\n",
		"ls /workspace/playground/charts/kube-prometheus-stack/",
		"diff /workspace/playground/charts/thanos-before.yaml /workspace/playground/charts/thanos-after.yaml",
	} {
		res, err := e.Redact(text, ProfileDefault, store.Origin{Source: store.SourceSandbox})
		if err != nil {
			t.Fatal(err)
		}
		if res.Text != text {
			t.Errorf("%q: redacted to %q", text, res.Text)
		}
	}
}

// Random values are no names, however they are split; and a name under a
// secret's key is still a secret.
func TestNameLikeRejectsRandom(t *testing.T) {
	for _, v := range []string{
		"aB3kQ9zX7mP2wL5n",                         // mixed-case random
		"ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", // a GitHub token
		"9f86d081884c7d659a2feaa0c55ad015",         // hex
		"dGhpcy1pcy1hLXNlY3JldA/x+Yz==",            // base64
	} {
		if nameLike(v) {
			t.Errorf("nameLike(%q) = true", v)
		}
	}
	e := engines(t)()
	text := "PASSWORD=kube-prometheus-stack-x"
	res, err := e.Redact(text, ProfileSecretHeavy, store.Origin{Source: store.SourceSandbox})
	if err != nil {
		t.Fatal(err)
	}
	if res.Text == text {
		t.Errorf("%q: kept", text)
	}
}
