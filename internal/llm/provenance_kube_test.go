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
		"helm -n prod get values db",
		"helm --kube-context prod get manifest db",
		"helm get hooks db",
		"helm upgrade db ./chart --dry-run --debug",
		"helm install web ./chart --dry-run",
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

// The authorship profile leaves every email as it is, so it fits a git
// command on its own only: anything else in the command (a query, a dump)
// would bring its emails out with it.
func TestAuthorshipOnlyForGitAlone(t *testing.T) {
	for cmd, want := range map[string]detect.Profile{
		"git log -5":             detect.ProfileAuthorship,
		"git -C repo log --stat": detect.ProfileAuthorship,
		"git blame main.go":      detect.ProfileAuthorship,
		"psql -c 'select email from users'; git log -1": detect.ProfileDefault,
		"git log -1 && cat customers.csv":               detect.ProfileDefault,
		"git log | head":                                detect.ProfileDefault,
	} {
		if got := classifyTool("Bash", jsontree.Obj("command", cmd)); got != want {
			t.Errorf("%q: %s, want %s", cmd, got, want)
		}
	}
}
