package detect

import (
	"strings"
	"testing"

	"redactproxy/internal/store"
)

// A Kubernetes container's environment is a list of name/value pairs: the
// secret's name sits in one member and its value in the next. The name is
// the value's key context, in the API's JSON and in kubectl's YAML, under
// the default profile (kubectl get pod -o yaml is no secret command).
func TestEnvNameValuePairs(t *testing.T) {
	yaml := `spec:
  containers:
  - env:
    - name: DB_PASSWORD
      value: hunter2hunter
    - name: API_TOKEN
      value: "Zq8LmW2pR7xT4vB9"
    - name: LOG_LEVEL
      value: debug
    - name: PASSWORD_RESET_URL
      value: https://example.com/reset
    - name: FROM_SECRET
      valueFrom:
        secretKeyRef:
          name: db
          key: password
    image: nginx
`
	json := `{"spec":{"containers":[{"env":[{"name":"DB_PASSWORD","value":"hunter2hunter"},{"name":"API_TOKEN","value":"Zq8LmW2pR7xT4vB9"},{"name":"LOG_LEVEL","value":"debug"},{"name":"PASSWORD_RESET_URL","value":"https://example.com/reset"}],"image":"nginx"}]}}`
	for name, text := range map[string]string{"yaml": yaml, "json": json} {
		eng, _ := newEngine(t, Config{})
		res, err := eng.Redact(text, ProfileDefault, store.Origin{Source: store.SourceResponse, Ref: "k8s"})
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"hunter2hunter", "Zq8LmW2pR7xT4vB9"} {
			if strings.Contains(res.Text, secret) {
				t.Errorf("%s: %q left in clear:\n%s", name, secret, res.Text)
			}
		}
		for _, keep := range []string{"debug", "https://example.com/reset", "nginx", "DB_PASSWORD"} {
			if !strings.Contains(res.Text, keep) {
				t.Errorf("%s: %q redacted:\n%s", name, keep, res.Text)
			}
		}
	}
}
