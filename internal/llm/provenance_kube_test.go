package llm

import (
	"testing"

	"redactproxy/internal/detect"
	"redactproxy/internal/jsontree"
)

// Commands that print Kubernetes secrets get the stricter profile however
// they are written: flags before the verb, the resource after flags, a
// list of kinds, OpenShift's oc, a dry-run that prints a secret, Helm.
func TestKubeSecretCommandsAreSecretHeavy(t *testing.T) {
	for _, cmd := range []string{
		"kubectl get secret db -o yaml",
		"kubectl -n prod get secret db -o yaml",
		"kubectl --context staging get secrets -o json",
		"kubectl get -o yaml secret/db",
		"kubectl get sa,secret -n kube-system -o yaml",
		"kubectl describe secret db",
		"oc get secret db -o yaml",
		"kubectl create secret generic db --from-literal=password=x --dry-run=client -o yaml",
		"helm get values my-release",
		"helm get manifest my-release -n prod",
		"helm template ./chart -f values.yaml",
	} {
		if got := classifyTool("Bash", jsontree.Obj("command", cmd)); got != detect.ProfileSecretHeavy {
			t.Errorf("%q: %s", cmd, got)
		}
	}
	for _, cmd := range []string{"kubectl get pods -A", "kubectl logs deploy/web", "helm list"} {
		if got := classifyTool("Bash", jsontree.Obj("command", cmd)); got != detect.ProfileDefault {
			t.Errorf("%q: %s, want the default profile", cmd, got)
		}
	}
}
